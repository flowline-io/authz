package httpx

import (
	"net/http"
	"strings"
)

var hopByHop = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true, "Proxy-Authorization": true,
	"Proxy-Connection": true, "Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
}

var internalHeaders = map[string]bool{
	"X-Project-Token": true, "Cookie": true, "X-Csrf-Token": true, "Host": true,
	"Remote-User": true, "Remote-Groups": true, "Remote-Name": true, "Remote-Email": true,
	"X-Forwarded-For": true, "X-Forwarded-Host": true, "X-Forwarded-Proto": true, "X-Real-Ip": true,
	"X-Original-Url": true, "X-Original-Method": true,
}

// FilterRequestHeaders strips hop-by-hop and internal auth headers (Accept-Encoding is passed through).
func FilterRequestHeaders(src http.Header) http.Header {
	dst := make(http.Header, len(src))
	connTokens := map[string]bool{}
	for _, v := range src.Values("Connection") {
		for _, t := range strings.Split(v, ",") {
			connTokens[http.CanonicalHeaderKey(strings.TrimSpace(t))] = true
		}
	}
	for k, vs := range src {
		ck := http.CanonicalHeaderKey(k)
		if hopByHop[ck] || internalHeaders[ck] || connTokens[ck] {
			continue
		}
		dst[ck] = append([]string(nil), vs...)
	}
	return dst
}

// FilterResponseHeaders strips hop-by-hop response headers and upstream Set-Cookie.
func FilterResponseHeaders(src http.Header) http.Header {
	dst := make(http.Header, len(src))
	for k, vs := range src {
		ck := http.CanonicalHeaderKey(k)
		if hopByHop[ck] || ck == "Set-Cookie" {
			continue
		}
		dst[ck] = append([]string(nil), vs...)
	}
	return dst
}
