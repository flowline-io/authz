package sdk

import (
	"bytes"
	"io"
	"net/http"
	"strings"
)

// roundTripper 将标准 *http.Client 的请求改写为经 AppCenter 代理。
type roundTripper struct {
	t    *Target
	base http.RoundTripper
}

// RoundTrip 实现 http.RoundTripper。原始 URL 的 path+query 作为相对路径转发。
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

// HTTPClientForConn 返回经指定 connection 代理的 *http.Client，可直接注入 go-github / openai-go 等官方 SDK。
func (h *Hub) HTTPClientForConn(slug string) *http.Client {
	return &http.Client{Transport: &roundTripper{t: h.Conn(slug)}}
}

// HTTPClientForPool 返回经指定 pool 代理的 *http.Client。
func (h *Hub) HTTPClientForPool(slug string) *http.Client {
	return &http.Client{Transport: &roundTripper{t: h.Pool(slug)}}
}

// RoundTripperForConn 返回 RoundTripper。
func (h *Hub) RoundTripperForConn(slug string) http.RoundTripper {
	return &roundTripper{t: h.Conn(slug)}
}
