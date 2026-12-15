// Package httpx is the outbound proxy engine based on resty.dev/v3: hop-by-hop filtering, SSRF blocking, dual rate limits, controlled pool failover, and streaming responses.
package httpx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bytedance/sonic"
	"resty.dev/v3"

	"authz/pkg/auth"
	"authz/pkg/connector"
)

// RateLimiter is a dual token bucket (implemented by internal/store via Redis Lua).
type RateLimiter interface {
	// Allow returns whether the request may proceed; key examples: conn:{id} or proj:{pid}:{target}.
	Allow(ctx context.Context, key string, qps int) (bool, error)
}

// Cooldown records pool-member cooldown (briefly skip after 429/401).
type Cooldown interface {
	Cool(ctx context.Context, connID string, d time.Duration)
	IsCooling(ctx context.Context, connID string) bool
}

// Target describes an upstream connection.
type Target struct {
	ConnectionID string
	Slug         string
	ProviderID   string
	BaseURL      string
	StripPrefix  string
	AuthType     string
	AuthConfig   connector.AuthConfig
	AllowedHosts []string
	Status       string
	Credential   auth.Credentials
	ConnQPS      int
	Refreshable  bool
	// StreamRequest marks providers configured for large-file streaming passthrough:
	// no overall request timeout on the response body, and no pool failover.
	StreamRequest bool
}

// Request is a proxy request.
type Request struct {
	Method    string
	Path      string
	RawQuery  string
	Header    http.Header
	Body      []byte
	ProjectID string
	TargetID  string
	ProjQPS   int
	// BodyReader, when non-nil, is streamed to the upstream instead of Body (stream_request providers).
	// It can be read only once, so requests carrying it are never retried or failed over.
	BodyReader io.Reader
	// BodyLength is the length of BodyReader when known, otherwise -1.
	BodyLength int64
}

// Response is a streaming proxy response; callers must Close.
type Response struct {
	StatusCode   int
	Header       http.Header
	Body         io.ReadCloser
	ConnectionID string
	Attempts     int
}

func (r *Response) Close() error {
	if r.Body != nil {
		return r.Body.Close()
	}
	return nil
}

var (
	ErrRateLimited = errors.New("httpx: rate limited")
	ErrUpstream    = errors.New("httpx: upstream request failed")
)

// Engine is the proxy engine.
type Engine struct {
	client *resty.Client
	// streamClient is used for stream_request providers: no overall timeout (which would cut
	// long downloads), only dial/TLS/response-header timeouts.
	streamClient *resty.Client
	timeout      time.Duration
	guard        *SSRFGuard
	tokens       *auth.TokenManager
	limiter      RateLimiter
	cooldown     Cooldown
	rr           sync.Map // pool -> *atomic.Uint64
	CoolFor      time.Duration
}

type Options struct {
	EgressProxyURL string
	Timeout        time.Duration
	Guard          *SSRFGuard
	Tokens         *auth.TokenManager
	Limiter        RateLimiter
	Cooldown       Cooldown
}

// NewEngine creates the engine and configures resty v3 + sonic codecs per the design.
func NewEngine(o Options) *Engine {
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	client := resty.New().SetTimeout(timeout).SetLoggerWarnLevel(false)
	client.AddContentTypeEncoder("application/json", func(w io.Writer, v any) error {
		return sonic.ConfigDefault.NewEncoder(w).Encode(v)
	})
	client.AddContentTypeDecoder("application/json", func(r io.Reader, v any) error {
		return sonic.ConfigDefault.NewDecoder(r).Decode(v)
	})
	if o.EgressProxyURL != "" {
		client.SetProxy(o.EgressProxyURL)
	}
	client.SetRedirectPolicy(resty.RedirectNoPolicy())
	guard := o.Guard
	if guard == nil {
		guard = NewSSRFGuard(false, false)
	}
	e := &Engine{client: client, guard: guard, tokens: o.Tokens, limiter: o.Limiter, cooldown: o.Cooldown, CoolFor: 30 * time.Second, timeout: timeout}
	e.installDialGuard(client, false)
	stream := resty.New().SetLoggerWarnLevel(false)
	if o.EgressProxyURL != "" {
		stream.SetProxy(o.EgressProxyURL)
	}
	stream.SetRedirectPolicy(resty.RedirectNoPolicy())
	e.installDialGuard(stream, true)
	e.streamClient = stream
	return e
}

// installDialGuard pins DNS resolution at dial time so a DNS answer that changes between
// the SSRF check and the connection (DNS rebinding) cannot reach a restricted address.
// For the streaming client it also bounds waiting for response headers by the proxy timeout.
func (e *Engine) installDialGuard(c *resty.Client, streaming bool) {
	tr, err := c.HTTPTransport()
	if err != nil || tr == nil {
		return
	}
	base := tr.DialContext
	if base == nil {
		base = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	tr.DialContext = e.guard.dialContext(base, tr)
	if streaming {
		tr.ResponseHeaderTimeout = e.timeout
	}
}

// Close releases connections.
func (e *Engine) Close() error {
	err := e.client.Close()
	if e.streamClient != nil {
		if serr := e.streamClient.Close(); err == nil {
			err = serr
		}
	}
	return err
}

// Guard returns the SSRF checker.
func (e *Engine) Guard() *SSRFGuard { return e.guard }

func hasIdempotencyKey(h http.Header) bool {
	return h.Get("Idempotency-Key") != "" || h.Get("X-Idempotency-Key") != ""
}

func (e *Engine) checkLimits(ctx context.Context, req *Request, t *Target) error {
	if e.limiter == nil {
		return nil
	}
	if t.ConnQPS > 0 {
		ok, err := e.limiter.Allow(ctx, "conn:"+t.ConnectionID, t.ConnQPS)
		if err != nil {
			return err
		}
		if !ok {
			return ErrRateLimited
		}
	}
	if req.ProjQPS > 0 && req.ProjectID != "" {
		ok, err := e.limiter.Allow(ctx, "proj:"+req.ProjectID+":"+req.TargetID, req.ProjQPS)
		if err != nil {
			return err
		}
		if !ok {
			return ErrRateLimited
		}
	}
	return nil
}

// doOnce sends one upstream request (streaming response).
func (e *Engine) doOnce(ctx context.Context, req *Request, t *Target, cred auth.Credentials) (*Response, error) {
	u, err := BuildUpstreamURL(t.BaseURL, t.StripPrefix, req.Path, req.RawQuery)
	if err != nil {
		return nil, err
	}
	if err := e.guard.CheckURL(ctx, u, t.AllowedHosts); err != nil {
		return nil, err
	}
	client := e.client
	if t.StreamRequest && e.streamClient != nil {
		client = e.streamClient
	}
	r := client.R().SetContext(ctx).SetResponseDoNotParse(true)
	hdr := FilterRequestHeaders(req.Header)
	for k, vs := range hdr {
		for _, v := range vs {
			r.Header.Add(k, v)
		}
	}
	// Credentials are injected by authz and override client-supplied auth headers.
	if t.AuthType != "" {
		r.Header.Del("Authorization")
		if t.AuthConfig.InjectHeader != "" {
			r.Header.Del(t.AuthConfig.InjectHeader)
		}
		connector.Inject(r.Header, t.AuthType, t.AuthConfig, connector.Credential{
			AccessToken: cred.AccessToken, APIKey: cred.APIKey, Username: cred.Username, Password: cred.Password,
		})
	}
	if req.BodyReader != nil {
		r.SetBody(req.BodyReader)
		if req.BodyLength >= 0 {
			r.SetContentLength(req.BodyLength)
		}
	} else if len(req.Body) > 0 {
		r.SetBody(bytes.NewReader(req.Body))
	}
	resp, err := r.Execute(req.Method, u.String())
	if err != nil && (resp == nil || resp.RawResponse == nil) {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	raw := resp.RawResponse
	// Protection against redirects to private addresses: do not follow redirects, and validate Location.
	if raw.StatusCode >= 300 && raw.StatusCode < 400 {
		if loc := raw.Header.Get("Location"); loc != "" {
			if lu, perr := url.Parse(loc); perr == nil {
				abs := u.ResolveReference(lu)
				// Apply the same allowed_hosts and private-address rules as the original request.
				if cerr := e.guard.CheckURL(ctx, abs, t.AllowedHosts); cerr != nil {
					raw.Body.Close()
					return nil, cerr
				}
			}
		}
	}
	return &Response{StatusCode: raw.StatusCode, Header: FilterResponseHeaders(raw.Header), Body: raw.Body, ConnectionID: t.ConnectionID, Attempts: 1}, nil
}

func (e *Engine) credentialFor(ctx context.Context, t *Target) (auth.Credentials, error) {
	if t.Refreshable && e.tokens != nil {
		c, err := e.tokens.AccessToken(ctx, t.ConnectionID)
		if err != nil {
			return auth.Credentials{}, err
		}
		return *c, nil
	}
	return t.Credential, nil
}

// DoConnection proxies via a single connection; on 401 for oauth2, force-refresh passively and retry once.
func (e *Engine) DoConnection(ctx context.Context, req *Request, t *Target) (*Response, error) {
	if t.Status == auth.StatusDisabled {
		return nil, auth.ErrConnUnavailable
	}
	if err := e.checkLimits(ctx, req, t); err != nil {
		return nil, err
	}
	cred, err := e.credentialFor(ctx, t)
	if err != nil {
		return nil, err
	}
	resp, err := e.doOnce(ctx, req, t, cred)
	if err != nil {
		return nil, err
	}
	// A streamed request body has already been consumed and cannot be replayed.
	if resp.StatusCode == http.StatusUnauthorized && t.Refreshable && e.tokens != nil && req.BodyReader == nil {
		nc, rerr := e.tokens.ForceRefresh(ctx, t.ConnectionID, cred.AccessToken)
		if rerr != nil {
			return resp, nil
		}
		resp.Close()
		resp2, err := e.doOnce(ctx, req, t, *nc)
		if err != nil {
			return nil, err
		}
		resp2.Attempts = 2
		return resp2, nil
	}
	return resp, nil
}

// Order orders pool members by strategy.
func (e *Engine) Order(pool string, strategy string, members []*Target) []*Target {
	out := append([]*Target(nil), members...)
	if strategy == "round_robin" && len(out) > 1 {
		v, _ := e.rr.LoadOrStore(pool, &atomic.Uint64{})
		start := int(v.(*atomic.Uint64).Add(1)-1) % len(out)
		out = append(out[start:], out[:start]...)
	}
	return out
}

// DoPool proxies via an account pool and performs controlled failover.
func (e *Engine) DoPool(ctx context.Context, req *Request, pool, strategy string, members []*Target) (*Response, error) {
	ordered := e.Order(pool, strategy, members)
	idem := hasIdempotencyKey(req.Header)
	var last *Response
	var lastErr error
	attempts := 0
	for i, t := range ordered {
		if t.Status == auth.StatusDisabled {
			continue
		}
		if e.cooldown != nil && e.cooldown.IsCooling(ctx, t.ConnectionID) && i < len(ordered)-1 {
			continue
		}
		if err := e.checkLimits(ctx, req, t); err != nil {
			if errors.Is(err, ErrRateLimited) && i < len(ordered)-1 {
				lastErr = err
				continue
			}
			return nil, err
		}
		cred, err := e.credentialFor(ctx, t)
		if err != nil {
			lastErr = err
			continue
		}
		attempts++
		resp, err := e.doOnce(ctx, req, t, cred)
		if err == nil && resp.StatusCode == http.StatusUnauthorized && t.Refreshable && e.tokens != nil && req.BodyReader == nil {
			if nc, rerr := e.tokens.ForceRefresh(ctx, t.ConnectionID, cred.AccessToken); rerr == nil {
				resp.Close()
				attempts++
				resp, err = e.doOnce(ctx, req, t, *nc)
			}
		}
		// A streamed request body cannot be replayed on another member.
		if t.StreamRequest || req.BodyReader != nil {
			if err != nil {
				return nil, err
			}
			resp.Attempts = attempts
			if last != nil {
				last.Close()
			}
			return resp, nil
		}
		if err != nil {
			lastErr = err
			if i < len(ordered)-1 && CanFailover(req.Method, 0, err, idem) {
				continue
			}
			return nil, err
		}
		if i < len(ordered)-1 && CanFailover(req.Method, resp.StatusCode, nil, idem) {
			if e.cooldown != nil {
				e.cooldown.Cool(ctx, t.ConnectionID, e.CoolFor)
			}
			if last != nil {
				last.Close()
			}
			last = resp
			continue
		}
		resp.Attempts = attempts
		if last != nil {
			last.Close()
		}
		return resp, nil
	}
	if last != nil {
		last.Attempts = attempts
		return last, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrNoCandidate
}

// NormalizeTargetType normalizes connection/connections/pool/pools.
func NormalizeTargetType(s string) string {
	return strings.TrimSuffix(strings.ToLower(s), "s")
}
