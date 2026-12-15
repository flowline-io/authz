// Package middleware provides project-token, session, RBAC, CSRF, trusted-proxy, and audit middleware.
package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/url"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"

	"authz/internal/ent/project"
	"authz/internal/store"
	"authz/pkg/iam/authn"
	"authz/pkg/iam/session"
)

const (
	LocalsSession   = "ac.session"
	LocalsSessionID = "ac.session_id"
	LocalsToken     = "ac.session_token"
	LocalsProject   = "ac.project"
	LocalsClientIP  = "ac.client_ip"
	LocalsAnonCSRF  = "ac.anon_csrf"
	anonCSRFCookie  = "authz_csrf"
)

var trustedHeaders = []string{"Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email"}

// TrustProxy strips Remote-* headers from untrusted sources and extracts the real ClientIP (only configured proxies are trusted).
func TrustProxy(trusted []string) fiber.Handler {
	return func(c fiber.Ctx) error {
		peer := c.Req().IP() // direct peer address (remote unaffected by X-Forwarded-For)
		if !ipTrusted(peer, trusted) {
			for _, h := range trustedHeaders {
				c.Request().Header.Del(h)
			}
			c.Locals(LocalsClientIP, peer)
		} else {
			ip := peer
			if xff := c.Get("X-Forwarded-For"); xff != "" {
				ip = strings.TrimSpace(strings.Split(xff, ",")[0])
			} else if xr := c.Get("X-Real-IP"); xr != "" {
				ip = xr
			}
			c.Locals(LocalsClientIP, ip)
		}
		return c.Next()
	}
}

func ipTrusted(ip string, trusted []string) bool {
	addr, err := parseIP(ip)
	if err != nil {
		return false
	}
	for _, t := range trusted {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if !strings.Contains(t, "/") {
			if a, err := parseIP(t); err == nil && a == addr {
				return true
			}
			continue
		}
		if p, err := parsePrefix(t); err == nil && prefixContains(p, addr) {
			return true
		}
	}
	return false
}

// Session parses the HttpOnly cookie session. When required=false, anonymous requests may continue.
func Session(a *App, required bool, loginPath string) fiber.Handler {
	return func(c fiber.Ctx) error {
		tok := c.Cookies(a.Cfg.Session.CookieName)
		if tok != "" {
			s, id, err := a.Sessions.Get(c.Context(), tok)
			if err == nil && s != nil {
				// Sessions become invalid immediately after the user is disabled/locked
				if u, uerr := a.IAM.GetUser(c.Context(), parseUUID(s.UserID)); uerr == nil && string(u.Status) != "active" {
					_, _ = a.Sessions.RevokeAll(c.Context(), s.UserID)
					s = nil
				}
				if s != nil {
					c.Locals(LocalsSession, s)
					c.Locals(LocalsSessionID, id)
					c.Locals(LocalsToken, tok)
					return c.Next()
				}
			}
		}
		if !required {
			return c.Next()
		}
		return Challenge(c, loginPath, c.OriginalURL())
	}
}

// Challenge is the unified unauthenticated response: HTMX requests get HX-Redirect, otherwise 302.
func Challenge(c fiber.Ctx, loginPath, rd string) error {
	target := loginPath + "?rd=" + url.QueryEscape(rd)
	if c.Get("HX-Request") == "true" {
		c.Set("HX-Redirect", target)
		return c.SendStatus(fiber.StatusUnauthorized)
	}
	if strings.HasPrefix(c.Path(), "/admin/api") {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthenticated"})
	}
	return c.Redirect().Status(fiber.StatusFound).To(target)
}

// RBAC checks staff identity and two_factor level (/admin/* double protection). external users are hard-isolated and blocked.
func RBAC(a *App) fiber.Handler {
	return func(c fiber.Ctx) error {
		s, _ := c.Locals(LocalsSession).(*session.SessionState)
		if s == nil {
			return Challenge(c, "/portal/login", c.OriginalURL())
		}
		if s.UserScope != "staff" {
			a.Audit.Write(store.AuditEntry{ActionType: "auth", Action: "admin_denied_external", ActorUserID: s.UserID, ActorUsername: s.Username, AuthLevel: s.AuthenticationLevel.String(), StatusCode: 403})
			return c.Status(fiber.StatusForbidden).SendString("403 Forbidden: external users are not allowed to access the admin console")
		}
		if s.AuthenticationLevel < session.LevelTwoFactor {
			return Challenge(c, "/portal/2fa", c.OriginalURL())
		}
		return c.Next()
	}
}

func randomToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// CSRF double-submit protection: the session CSRF token (or anonymous cookie) must match form _csrf / header X-CSRF-Token.
func CSRF(a *App) fiber.Handler {
	return func(c fiber.Ctx) error {
		s, _ := c.Locals(LocalsSession).(*session.SessionState)
		expected := ""
		if s != nil {
			expected = s.CSRFToken
		} else {
			expected = c.Cookies(anonCSRFCookie)
			if expected == "" {
				expected = randomToken()
				c.Cookie(&fiber.Cookie{Name: anonCSRFCookie, Value: expected, Path: "/", HTTPOnly: true,
					Secure: a.Cfg.Session.CookieSecure, SameSite: fiber.CookieSameSiteLaxMode})
			}
			c.Locals(LocalsAnonCSRF, expected)
		}
		switch c.Method() {
		case fiber.MethodGet, fiber.MethodHead, fiber.MethodOptions:
			return c.Next()
		}
		got := c.Get("X-CSRF-Token")
		if got == "" {
			got = c.FormValue("_csrf")
		}
		if expected == "" || got == "" || subtle.ConstantTimeCompare([]byte(expected), []byte(got)) != 1 {
			return c.Status(fiber.StatusForbidden).SendString("403 Forbidden: CSRF validation failed")
		}
		// Anonymous forms also accept the anonymous CSRF cookie
		if s == nil && c.Cookies(anonCSRFCookie) == "" {
			return c.Status(fiber.StatusForbidden).SendString("403 Forbidden: CSRF validation failed")
		}
		return c.Next()
	}
}

// ProjectPrincipal is the project identity.
type ProjectPrincipal struct {
	ID   string
	Name string
}

// ProjectToken validates X-Project-Token for /v1/proxy/*.
func ProjectToken(a *App) fiber.Handler {
	return func(c fiber.Ctx) error {
		tok := c.Get("X-Project-Token")
		if tok == "" {
			if h := c.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
				tok = strings.TrimPrefix(h, "Bearer ")
			}
		}
		if tok == "" {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "missing_project_token"})
		}
		p, err := a.Store.Ent.Project.Query().Where(project.APITokenHashEQ(authn.HashTokenSHA256(tok)), project.EnabledEQ(true)).Only(c.Context())
		if err != nil {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "invalid_project_token"})
		}
		c.Locals(LocalsProject, &ProjectPrincipal{ID: p.ID, Name: p.Name})
		return c.Next()
	}
}

// Audit records request latency and status code.
func Audit(a *App) fiber.Handler {
	return func(c fiber.Ctx) error {
		start := time.Now()
		err := c.Next()
		path := c.Path()
		if strings.HasPrefix(path, "/static/") || path == "/healthz" {
			return err
		}
		e := store.AuditEntry{
			Action: c.Method() + " " + path, StatusCode: c.Response().StatusCode(),
			LatencyMS: time.Since(start).Milliseconds(),
		}
		switch {
		case strings.HasPrefix(path, "/v1/proxy/"):
			e.ActionType = "proxy"
			if p, ok := c.Locals(LocalsProject).(*ProjectPrincipal); ok {
				e.ProjectID = p.ID
				e.AuthLevel = "api_token"
			}
		case strings.HasPrefix(path, "/admin"):
			e.ActionType = "admin_op"
		case strings.HasPrefix(path, "/oauth2"), strings.HasPrefix(path, "/.well-known"):
			e.ActionType = "oidc"
		default:
			e.ActionType = "auth"
		}
		if s, ok := c.Locals(LocalsSession).(*session.SessionState); ok && s != nil {
			e.ActorUserID, e.ActorUsername = s.UserID, s.Username
			e.AuthLevel = s.AuthenticationLevel.String()
		}
		if ip, ok := c.Locals(LocalsClientIP).(string); ok {
			e.ClientIP = ip
		}
		if rule, ok := c.Locals("ac.rule_id").(string); ok {
			e.MatchedRuleID = rule
		}
		e.Summary = map[string]any{"query": string(c.Request().URI().QueryString())}
		a.Audit.Write(e)
		return err
	}
}
