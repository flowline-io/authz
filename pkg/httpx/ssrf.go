package httpx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"strings"
)

var (
	ErrSSRF          = errors.New("httpx: SSRF 校验失败")
	ErrPathTraversal = errors.New("httpx: 非法相对路径")
)

// Resolver 便于测试注入。
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// SSRFGuard 校验上游目标。
type SSRFGuard struct {
	Resolver     Resolver
	AllowPrivate bool // 仅用于本地/测试环境的内网 Provider
	AllowHTTP    bool
}

func NewSSRFGuard(allowPrivate, allowHTTP bool) *SSRFGuard {
	return &SSRFGuard{Resolver: net.DefaultResolver, AllowPrivate: allowPrivate, AllowHTTP: allowHTTP}
}

// CleanRelativePath 清洗代理相对路径，拦截 ../、反斜杠、编码绕过与绝对 URL。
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

// BuildUpstreamURL 拼接 Origin + 可选 strip 前缀 + 相对路径 + query。
func BuildUpstreamURL(baseURL, stripPrefix, relPath, rawQuery string) (*url.URL, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	if (base.Path != "" && base.Path != "/") || base.RawQuery != "" {
		return nil, fmt.Errorf("%w: base_url 必须仅为 Origin", ErrSSRF)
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

// IsBlockedIP 判断是否为内网/回环/链路本地/元数据等地址。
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

// CheckURL 校验 scheme、allowed_hosts 与 DNS 解析结果。
func (g *SSRFGuard) CheckURL(ctx context.Context, u *url.URL, allowedHosts []string) error {
	if u.Scheme != "https" && !(u.Scheme == "http" && g.AllowHTTP) {
		return fmt.Errorf("%w: 不允许的协议 %s", ErrSSRF, u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("%w: 缺少 host", ErrSSRF)
	}
	if !hostAllowed(host, allowedHosts) {
		return fmt.Errorf("%w: host %s 不在 allowed_hosts 中", ErrSSRF, host)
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
			return fmt.Errorf("%w: DNS 解析失败: %v", ErrSSRF, err)
		}
	}
	for _, a := range addrs {
		if IsBlockedIP(a) {
			return fmt.Errorf("%w: %s 解析到受限地址 %s", ErrSSRF, host, a)
		}
	}
	return nil
}
