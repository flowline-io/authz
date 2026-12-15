// Package httpx 为基于 resty.dev/v3 的出向代理引擎：Hop-by-Hop 过滤、SSRF 拦截、双层限流、受控 Pool Failover 与流式回传。
package httpx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bytedance/sonic"
	"resty.dev/v3"

	"appcenter/pkg/auth"
	"appcenter/pkg/connector"
)

// RateLimiter 双层令牌桶（由 internal/store 基于 Redis Lua 实现）。
type RateLimiter interface {
	// Allow 返回是否放行；key 例如 conn:{id} 或 proj:{pid}:{target}。
	Allow(ctx context.Context, key string, qps int) (bool, error)
}

// Cooldown 记录池成员冷却（429/401 后短期跳过）。
type Cooldown interface {
	Cool(ctx context.Context, connID string, d time.Duration)
	IsCooling(ctx context.Context, connID string) bool
}

// Target 描述一个上游连接。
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
}

// Request 为代理请求。
type Request struct {
	Method    string
	Path      string
	RawQuery  string
	Header    http.Header
	Body      []byte
	ProjectID string
	TargetID  string
	ProjQPS   int
}

// Response 为流式代理响应；调用方必须 Close。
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
	ErrRateLimited = errors.New("httpx: 触发限流")
	ErrUpstream    = errors.New("httpx: 上游请求失败")
)

// Engine 代理引擎。
type Engine struct {
	client   *resty.Client
	guard    *SSRFGuard
	tokens   *auth.TokenManager
	limiter  RateLimiter
	cooldown Cooldown
	rr       sync.Map // pool -> *atomic.Uint64
	CoolFor  time.Duration
}

type Options struct {
	EgressProxyURL string
	Timeout        time.Duration
	Guard          *SSRFGuard
	Tokens         *auth.TokenManager
	Limiter        RateLimiter
	Cooldown       Cooldown
}

// NewEngine 创建引擎并按方案配置 resty v3 + sonic 编解码。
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
	return &Engine{client: client, guard: guard, tokens: o.Tokens, limiter: o.Limiter, cooldown: o.Cooldown, CoolFor: 30 * time.Second}
}

// Close 释放连接。
func (e *Engine) Close() error { return e.client.Close() }

// Guard 返回 SSRF 校验器。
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

// doOnce 向上游发送一次请求（流式响应）。
func (e *Engine) doOnce(ctx context.Context, req *Request, t *Target, cred auth.Credentials) (*Response, error) {
	u, err := BuildUpstreamURL(t.BaseURL, t.StripPrefix, req.Path, req.RawQuery)
	if err != nil {
		return nil, err
	}
	if err := e.guard.CheckURL(ctx, u, t.AllowedHosts); err != nil {
		return nil, err
	}
	r := e.client.R().SetContext(ctx).SetResponseDoNotParse(true)
	hdr := FilterRequestHeaders(req.Header)
	for k, vs := range hdr {
		for _, v := range vs {
			r.Header.Add(k, v)
		}
	}
	// 由 AppCenter 注入凭证，覆盖客户端自带的认证头。
	if t.AuthType != "" {
		r.Header.Del("Authorization")
		if t.AuthConfig.InjectHeader != "" {
			r.Header.Del(t.AuthConfig.InjectHeader)
		}
		connector.Inject(r.Header, t.AuthType, t.AuthConfig, connector.Credential{
			AccessToken: cred.AccessToken, APIKey: cred.APIKey, Username: cred.Username, Password: cred.Password,
		})
	}
	if len(req.Body) > 0 {
		r.SetBody(bytes.NewReader(req.Body))
	}
	resp, err := r.Execute(req.Method, u.String())
	if err != nil && (resp == nil || resp.RawResponse == nil) {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	raw := resp.RawResponse
	// 重定向到内网地址的防护：不跟随重定向，且校验 Location。
	if raw.StatusCode >= 300 && raw.StatusCode < 400 {
		if loc := raw.Header.Get("Location"); loc != "" {
			if lu, perr := url.Parse(loc); perr == nil {
				abs := u.ResolveReference(lu)
				if cerr := e.guard.CheckURL(ctx, abs, nil); cerr != nil && len(t.AllowedHosts) == 0 {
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

// DoConnection 通过单个连接代理；oauth2 连接遇到 401 时被动强制刷新并重试 1 次。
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
	if resp.StatusCode == http.StatusUnauthorized && t.Refreshable && e.tokens != nil {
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

// Order 按策略排列池成员。
func (e *Engine) Order(pool string, strategy string, members []*Target) []*Target {
	out := append([]*Target(nil), members...)
	if strategy == "round_robin" && len(out) > 1 {
		v, _ := e.rr.LoadOrStore(pool, &atomic.Uint64{})
		start := int(v.(*atomic.Uint64).Add(1)-1) % len(out)
		out = append(out[start:], out[:start]...)
	}
	return out
}

// DoPool 通过账号池代理并执行受控 Failover。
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
		if err == nil && resp.StatusCode == http.StatusUnauthorized && t.Refreshable && e.tokens != nil {
			if nc, rerr := e.tokens.ForceRefresh(ctx, t.ConnectionID, cred.AccessToken); rerr == nil {
				resp.Close()
				attempts++
				resp, err = e.doOnce(ctx, req, t, *nc)
			}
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

// NormalizeTargetType 规范化 connection/connections/pool/pools。
func NormalizeTargetType(s string) string {
	return strings.TrimSuffix(strings.ToLower(s), "s")
}
