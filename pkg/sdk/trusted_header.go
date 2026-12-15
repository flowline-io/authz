package sdk

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

type ctxKey struct{}

// Identity 为边缘网关注入的可信身份。
type Identity struct {
	User   string
	Groups []string
	Name   string
	Email  string
}

// IdentityFromContext 取出身份。
func IdentityFromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(ctxKey{}).(Identity)
	return id, ok
}

func remoteIP(r *http.Request) (netip.Addr, bool) {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func trusted(a netip.Addr, cidrs []string) bool {
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if !strings.Contains(c, "/") {
			if x, err := netip.ParseAddr(c); err == nil && x.Unmap() == a {
				return true
			}
			continue
		}
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// TrustedHeaderMiddleware 校验请求来自可信边缘网关 CIDR 后解析 Remote-* 头注入 context。
// 非可信来源携带的 Remote-* 头一律忽略。
func TrustedHeaderMiddleware(trustedProxyCIDRs []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip, ok := remoteIP(r)
			if ok && trusted(ip, trustedProxyCIDRs) && r.Header.Get("Remote-User") != "" {
				id := Identity{User: r.Header.Get("Remote-User"), Name: r.Header.Get("Remote-Name"), Email: r.Header.Get("Remote-Email")}
				for _, g := range strings.Split(r.Header.Get("Remote-Groups"), ",") {
					if g = strings.TrimSpace(g); g != "" {
						id.Groups = append(id.Groups, g)
					}
				}
				r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, id))
			}
			next.ServeHTTP(w, r)
		})
	}
}
