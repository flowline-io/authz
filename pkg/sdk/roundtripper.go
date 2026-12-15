package sdk

import (
	"bytes"
	"io"
	"net/http"
	"strings"
)

// roundTripper rewrites standard *http.Client requests to go through the authz proxy.
type roundTripper struct {
	t    *Target
	base http.RoundTripper
}

// RoundTrip implements http.RoundTripper. The original URL path+query is forwarded as a relative path.
func (rt *roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		b, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, err
		}
		body = b
	}
	hdr := req.Header.Clone()
	hdr.Del("Authorization")
	resp, err := rt.t.DoStream(req.Context(), Request{
		Method: req.Method, Path: req.URL.EscapedPath(), Query: req.URL.RawQuery, Header: hdr, Body: body,
	})
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode:    resp.StatusCode,
		Status:        http.StatusText(resp.StatusCode),
		Header:        resp.Header,
		Body:          resp.Body,
		ContentLength: -1,
		Request:       req,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
	}, nil
}

var _ = bytes.MinRead
var _ = strings.TrimSpace

// HTTPClientForConn returns an *http.Client proxied via the given connection; injectable into go-github / openai-go and similar SDKs.
func (h *Hub) HTTPClientForConn(slug string) *http.Client {
	return &http.Client{Transport: &roundTripper{t: h.Conn(slug)}}
}

// HTTPClientForPool returns an *http.Client proxied via the given pool.
func (h *Hub) HTTPClientForPool(slug string) *http.Client {
	return &http.Client{Transport: &roundTripper{t: h.Pool(slug)}}
}

// RoundTripperForConn returns a RoundTripper.
func (h *Hub) RoundTripperForConn(slug string) http.RoundTripper {
	return &roundTripper{t: h.Conn(slug)}
}
