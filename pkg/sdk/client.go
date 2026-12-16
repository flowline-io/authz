// Package sdk is a lightweight SDK for business projects (Project A/B), depending only on the standard library + resty.dev/v3 + bytedance/sonic.
package sdk

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bytedance/sonic"
	"resty.dev/v3"
)

// Hub is the authz client.
type Hub struct {
	baseURL      string
	projectToken string
	client       *resty.Client
}

type Option func(*Hub)

// WithHTTPClient customizes the underlying *http.Client.
func WithTimeout(d time.Duration) Option {
	return func(h *Hub) { h.client.SetTimeout(d) }
}

// New creates a Hub. baseURL example: http://authz.internal:6246.
func New(baseURL, projectToken string, opts ...Option) *Hub {
	h := &Hub{baseURL: strings.TrimRight(baseURL, "/"), projectToken: projectToken}
	h.client = resty.New().SetTimeout(60 * time.Second).SetLoggerWarnLevel(false)
	h.client.AddContentTypeEncoder("application/json", func(w io.Writer, v any) error {
		return sonic.ConfigDefault.NewEncoder(w).Encode(v)
	})
	h.client.AddContentTypeDecoder("application/json", func(r io.Reader, v any) error {
		return sonic.ConfigDefault.NewDecoder(r).Decode(v)
	})
	for _, o := range opts {
		o(h)
	}
	return h
}

// Target points to a connection or pool.
type Target struct {
	hub  *Hub
	kind string
	slug string
}

func (h *Hub) Conn(slug string) *Target { return &Target{hub: h, kind: "connection", slug: slug} }
func (h *Hub) Pool(slug string) *Target { return &Target{hub: h, kind: "pool", slug: slug} }

// Request is a proxy request.
type Request struct {
	Method string
	Path   string
	Query  string
	Header http.Header
	Body   []byte
	JSON   any
}

// Response is a streaming response; Close after use.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       io.ReadCloser
}

func (r *Response) Close() error {
	if r.Body != nil {
		return r.Body.Close()
	}
	return nil
}

// Bytes reads the full response body and closes it.
func (r *Response) Bytes() ([]byte, error) {
	defer r.Close()
	return io.ReadAll(r.Body)
}

// Decode parses a JSON response with sonic.
func (r *Response) Decode(v any) error {
	b, err := r.Bytes()
	if err != nil {
		return err
	}
	return sonic.Unmarshal(b, v)
}

var ErrStatus = errors.New("authz sdk: proxy returned an error status")

func (t *Target) url(path, query string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u := t.hub.baseURL + "/v1/proxy/" + t.kind + "/" + t.slug + path
	if query != "" {
		u += "?" + strings.TrimPrefix(query, "?")
	}
	return u
}

// DoStream sends a proxy request and returns a streaming response.
func (t *Target) DoStream(ctx context.Context, req Request) (*Response, error) {
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	r := t.hub.client.R().SetContext(ctx).SetResponseDoNotParse(true)
	r.SetHeader("X-Project-Token", t.hub.projectToken)
	for k, vs := range req.Header {
		for _, v := range vs {
			r.Header.Add(k, v)
		}
	}
	if req.JSON != nil {
		b, err := sonic.Marshal(req.JSON)
		if err != nil {
			return nil, err
		}
		req.Body = b
		r.SetHeader("Content-Type", "application/json")
	}
	if len(req.Body) > 0 {
		r.SetBody(strings.NewReader(string(req.Body)))
	}
	resp, err := r.Execute(req.Method, t.url(req.Path, req.Query))
	if err != nil && (resp == nil || resp.RawResponse == nil) {
		return nil, err
	}
	raw := resp.RawResponse
	return &Response{StatusCode: raw.StatusCode, Header: raw.Header, Body: raw.Body}, nil
}

// Do sends a request and reads the full response.
func (t *Target) Do(ctx context.Context, req Request) (*Response, []byte, error) {
	resp, err := t.DoStream(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	b, err := resp.Bytes()
	if err != nil {
		return resp, nil, err
	}
	if resp.StatusCode >= 400 && resp.Header.Get("X-Authz-Error") != "" {
		return resp, b, fmt.Errorf("%w: %d", ErrStatus, resp.StatusCode)
	}
	return resp, b, nil
}

// Get is a convenience GET.
func (t *Target) Get(ctx context.Context, path string) (*Response, []byte, error) {
	return t.Do(ctx, Request{Method: http.MethodGet, Path: path})
}

// PostJSON is a convenience JSON POST.
func (t *Target) PostJSON(ctx context.Context, path string, body any) (*Response, []byte, error) {
	return t.Do(ctx, Request{Method: http.MethodPost, Path: path, JSON: body})
}
