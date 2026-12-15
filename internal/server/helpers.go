package server

import (
	"net"
	"net/netip"
	"strings"

	"github.com/a-h/templ"
	"github.com/bytedance/sonic"
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"authz/internal/store"
	"authz/internal/views/viewmodel"
	"authz/pkg/iam/session"
)

func mustUUIDHelper(s string) uuid.UUID {
	id, _ := uuid.Parse(s)
	return id
}

const (
	localsSession   = "ac.session"
	localsSessionID = "ac.session_id"
	localsToken     = "ac.session_token"
	localsProject   = "ac.project"
	localsClientIP  = "ac.client_ip"
)

// Render renders a templ component.
func Render(c fiber.Ctx, status int, comp templ.Component) error {
	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
	c.Status(status)
	return comp.Render(c.Context(), c.Response().BodyWriter())
}

// JSON writes JSON via sonic.
func JSON(c fiber.Ctx, status int, v any) error {
	b, err := sonic.Marshal(v)
	if err != nil {
		return err
	}
	c.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	return c.Status(status).Send(b)
}

func jsonError(c fiber.Ctx, status int, code, msg string) error {
	return JSON(c, status, fiber.Map{"error": code, "message": msg})
}

func currentSession(c fiber.Ctx) *session.SessionState {
	s, _ := c.Locals(localsSession).(*session.SessionState)
	return s
}

func currentSessionID(c fiber.Ctx) string {
	s, _ := c.Locals(localsSessionID).(string)
	return s
}

func currentToken(c fiber.Ctx) string {
	s, _ := c.Locals(localsToken).(string)
	return s
}

func clientIP(c fiber.Ctx) string {
	if ip, ok := c.Locals(localsClientIP).(string); ok && ip != "" {
		return ip
	}
	return c.IP()
}

func (a *App) cookieName() string {
	if a.Cfg.Session.CookieName == "" {
		return "authz_session"
	}
	return a.Cfg.Session.CookieName
}

func (a *App) setSessionCookie(c fiber.Ctx, token string, remember bool) {
	ck := &fiber.Cookie{
		Name: a.cookieName(), Value: token, Path: "/", HTTPOnly: true,
		Secure: a.Cfg.Session.CookieSecure, SameSite: fiber.CookieSameSiteLaxMode,
		Domain: a.Cfg.Session.CookieDomain,
	}
	if remember {
		ck.MaxAge = int(a.Cfg.Session.RememberMeDuration.Seconds())
	}
	c.Cookie(ck)
}

func (a *App) clearSessionCookie(c fiber.Ctx) {
	c.Cookie(&fiber.Cookie{Name: a.cookieName(), Value: "", Path: "/", MaxAge: -1, HTTPOnly: true,
		Secure: a.Cfg.Session.CookieSecure, SameSite: fiber.CookieSameSiteLaxMode, Domain: a.Cfg.Session.CookieDomain})
}

// page builds base page data.
func (a *App) page(c fiber.Ctx, title, active string) viewmodel.Page {
	p := viewmodel.Page{Title: title, Active: active}
	if s := currentSession(c); s != nil {
		p.CSRF = s.CSRFToken
		p.Username = s.Username
	} else if t, ok := c.Locals("ac.anon_csrf").(string); ok {
		p.CSRF = t
	}
	if f := c.Query("flash"); f != "" {
		p.Flash = &viewmodel.Flash{Kind: "info", Message: f}
	}
	if f := c.Query("err"); f != "" {
		p.Flash = &viewmodel.Flash{Kind: "error", Message: f}
	}
	if f := c.Query("ok"); f != "" {
		p.Flash = &viewmodel.Flash{Kind: "success", Message: f}
	}
	if perm, ok := c.Locals(localsAdminPerm).(adminPerm); ok {
		p.Nav = perm.nav()
	}
	return p
}

func redirectWith(path, key, msg string) string {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + key + "=" + urlQueryEscape(msg)
}

func urlQueryEscape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(urlEncode(s), "+", "%20"), "#", "%23")
}

// ipInCIDRs reports whether an IP belongs to any CIDR.
func ipInCIDRs(ip string, cidrs []string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		if h, _, e := net.SplitHostPort(ip); e == nil {
			addr, err = netip.ParseAddr(h)
		}
		if err != nil {
			return false
		}
	}
	addr = addr.Unmap()
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !strings.Contains(c, "/") {
			if a, err := netip.ParseAddr(c); err == nil && a.Unmap() == addr {
				return true
			}
			continue
		}
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(addr) {
			return true
		}
	}
	return false
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == ';' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func auditAuthLevel(s *session.SessionState) string {
	if s == nil {
		return "none"
	}
	return s.AuthenticationLevel.String()
}

func (a *App) auditActor(c fiber.Ctx, e *store.AuditEntry) {
	if s := currentSession(c); s != nil {
		e.ActorUserID = s.UserID
		e.ActorUsername = s.Username
		e.AuthLevel = s.AuthenticationLevel.String()
	}
	e.ClientIP = clientIP(c)
}
