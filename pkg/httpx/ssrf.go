package httpx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
)

var (
	ErrSSRF          = errors.New("httpx: SSRF validation failed")
	ErrPathTraversal = errors.New("httpx: illegal relative path")
)

// Resolver is injectable for tests.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// SSRFGuard validates upstream targets.
type SSRFGuard struct {
	Resolver     Resolver
	AllowPrivate bool // only for private Providers in local/test environments
	AllowHTTP    bool
}

func NewSSRFGuard(allowPrivate, allowHTTP bool) *SSRFGuard {
	return &SSRFGuard{Resolver: net.DefaultResolver, AllowPrivate: allowPrivate, AllowHTTP: allowHTTP}
}

// CleanRelativePath sanitizes the proxy relative path and blocks ../, backslashes, encoding bypasses, and absolute URLs.
func CleanRelativePath(p string) (string, error) {
	if p == "" {
		return "/", nil
	}
	if strings.ContainsAny(p, "\\") || strings.Contains(p, "://") || strings.HasPrefix(p, "//") {
		return "", ErrPathTraversal
	}
	decoded := p
	for i := 0; i < 3; i++ {
		d, err := url.PathUnescape(decoded)
		if err != nil {
			return "", ErrPathTraversal
		}
		if d == decoded {
			break
		}
		decoded = d
	}
	if strings.Contains(decoded, "\\") || strings.Contains(decoded, "://") || strings.ContainsRune(decoded, 0) {
		return "", ErrPathTraversal
	}
	for _, seg := range strings.Split(decoded, "/") {
		if seg == ".." || seg == "." {
			return "", ErrPathTraversal
		}
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	cleaned := path.Clean(p)
	if strings.HasSuffix(p, "/") && !strings.HasSuffix(cleaned, "/") {
		cleaned += "/"
	}
	return cleaned, nil
}

// BuildUpstreamURL joins Origin + optional strip prefix + relative path + query.
func BuildUpstreamURL(baseURL, stripPrefix, relPath, rawQuery string) (*url.URL, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	if (base.Path != "" && base.Path != "/") || base.RawQuery != "" {
		return nil, fmt.Errorf("%w: base_url must be an origin only", ErrSSRF)
	}
	clean, err := CleanRelativePath(relPath)
	if err != nil {
		return nil, err
	}
	if stripPrefix != "" && strings.HasPrefix(clean, stripPrefix) {
		clean = strings.TrimPrefix(clean, stripPrefix)
		if !strings.HasPrefix(clean, "/") {
			clean = "/" + clean
		}
	}
	u := &url.URL{Scheme: base.Scheme, Host: base.Host, Path: clean, RawQuery: rawQuery}
	return u, nil
}

func hostAllowed(host string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	host = strings.ToLower(host)
	for _, a := range allowed {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == host {
			return true
		}
		if strings.HasPrefix(a, "*.") && strings.HasSuffix(host, a[1:]) {
			return true
		}
	}
	return false
}

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
}

// IsBlockedIP reports whether an address is private/loopback/link-local/metadata, etc.
func IsBlockedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// CheckURL validates scheme, allowed_hosts, and DNS resolution results.
func (g *SSRFGuard) CheckURL(ctx context.Context, u *url.URL, allowedHosts []string) error {
	if u.Scheme != "https" && !(u.Scheme == "http" && g.AllowHTTP) {
		return fmt.Errorf("%w: scheme %s is not allowed", ErrSSRF, u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("%w: missing host", ErrSSRF)
	}
	if !hostAllowed(host, allowedHosts) {
		return fmt.Errorf("%w: host %s is not in allowed_hosts", ErrSSRF, host)
	}
	if g.AllowPrivate {
		return nil
	}
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		r := g.Resolver
		if r == nil {
			r = net.DefaultResolver
		}
		var err error
		addrs, err = r.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return fmt.Errorf("%w: DNS resolution failed: %v", ErrSSRF, err)
		}
	}
	for _, a := range addrs {
		if IsBlockedIP(a) {
			return fmt.Errorf("%w: %s resolves to a restricted address %s", ErrSSRF, host, a)
		}
	}
	return nil
}

// dialContext wraps a dialer so the address actually connected to is validated.
// The host is resolved here and only a checked IP is dialed, which closes the gap between
// CheckURL and the connection. When the transport sends the request through an egress proxy,
// the dial target is the proxy itself (operator configuration) and is not checked.
func (g *SSRFGuard) dialContext(base func(context.Context, string, string) (net.Conn, error), tr *http.Transport) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid dial address", ErrSSRF)
		}
		if g.AllowPrivate || dialsProxy(tr, host, port) {
			return base(ctx, network, addr)
		}
		var addrs []netip.Addr
		if ip, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{ip}
		} else {
			r := g.Resolver
			if r == nil {
				r = net.DefaultResolver
			}
			addrs, err = r.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("%w: DNS resolution failed: %v", ErrSSRF, err)
			}
		}
		var lastErr error
		for _, a := range addrs {
			if IsBlockedIP(a) {
				return nil, fmt.Errorf("%w: %s resolves to a restricted address %s", ErrSSRF, host, a)
			}
		}
		for _, a := range addrs {
			conn, derr := base(ctx, network, net.JoinHostPort(a.Unmap().String(), port))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("%w: %s has no addresses", ErrSSRF, host)
		}
		return nil, lastErr
	}
}

// dialsProxy reports whether addr is the configured egress proxy rather than the upstream.
func dialsProxy(tr *http.Transport, host, port string) bool {
	if tr == nil || tr.Proxy == nil {
		return false
	}
	for _, scheme := range []string{"https", "http"} {
		pu, err := tr.Proxy(&http.Request{URL: &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port)}})
		if err != nil || pu == nil {
			continue
		}
		pp := pu.Port()
		if pp == "" {
			pp = "80"
			if pu.Scheme == "https" {
				pp = "443"
			}
		}
		if strings.EqualFold(pu.Hostname(), host) && pp == port {
			return true
		}
	}
	return false
}
