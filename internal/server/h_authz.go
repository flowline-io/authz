package server

import (
	"encoding/base64"
	"net/url"
	"strings"

	"github.com/gofiber/fiber/v3"

	entuser "authz/internal/ent/user"
	"authz/internal/store"
	"authz/pkg/iam/access"
	"authz/pkg/iam/authn"
	"authz/pkg/iam/session"
)

type Authz struct{ App *App }

func NewAuthz(a *App) *Authz { return &Authz{App: a} }

func originalRequest(c fiber.Ctx) (rawURL, method string) {
	method = c.Get("X-Original-Method")
	rawURL = c.Get("X-Original-URL")
	if rawURL == "" {
		// Traefik ForwardAuth style
		proto := c.Get("X-Forwarded-Proto")
		host := c.Get("X-Forwarded-Host")
		uri := c.Get("X-Forwarded-Uri")
		if proto == "" {
			proto = "https"
		}
		if host != "" {
			rawURL = proto + "://" + host + uri
		}
		if method == "" {
			method = c.Get("X-Forwarded-Method")
		}
	}
	if method == "" {
		method = "GET"
	}
	if rawURL != "" && !strings.Contains(rawURL, "://") {
		rawURL = "https://" + c.Get("X-Forwarded-Host") + rawURL
	}
	return rawURL, method
}

func clientIPOf(c fiber.Ctx) string {
	if ip, ok := c.Locals("ac.client_ip").(string); ok && ip != "" {
		return ip
	}
	return c.IP()
}

// basicAuth is stateless 1FA verification (CLI/scripts).
func (h *Authz) basicAuth(c fiber.Ctx) *session.SessionState {
	hdr := c.Get("Authorization")
	if !strings.HasPrefix(hdr, "Basic ") {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(hdr, "Basic "))
	if err != nil {
		return nil
	}
	parts := strings.SplitN(string(raw), ":", 2)
	if len(parts) != 2 {
		return nil
	}
	ip := clientIPOf(c)
	if locked, _ := h.App.Reg.IsLocked(c.Context(), ip, parts[0]); locked {
		return nil
	}
	u, err := h.App.IAM.FindUser(c.Context(), parts[0])
	if err != nil || u == nil {
		authn.DummyVerify(parts[1])
		_, _ = h.App.Reg.Fail(c.Context(), ip, parts[0])
		return nil
	}
	ok, _ := authn.VerifyPassword(parts[1], u.PasswordHash)
	if !ok || u.Status != entuser.StatusActive {
		_, _ = h.App.Reg.Fail(c.Context(), ip, parts[0])
		return nil
	}
	return &session.SessionState{UserID: u.ID.String(), Username: u.Username, Email: u.Email, DisplayName: u.DisplayName,
		UserScope: string(u.UserScope), Groups: store.GroupSlugs(u), AuthenticationLevel: session.LevelOneFactor, AuthMethods: []string{"pwd"}}
}

func (h *Authz) check(c fiber.Ctx) error {
	a := h.App
	rawURL, method := originalRequest(c)
	if rawURL == "" {
		return c.Status(400).JSON(fiber.Map{"error": "missing X-Original-URL"})
	}
	req, err := access.RequestFromURL(rawURL, method, clientIPOf(c))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "invalid original url"})
	}
	s := sess(c)
	res := a.Rules.Evaluate(req, s)
	if res.Decision != access.DecisionAllow && res.AllowHeader && (s == nil || s.AuthenticationLevel < session.LevelOneFactor) {
		if bs := h.basicAuth(c); bs != nil {
			s = bs
			res = a.Rules.Evaluate(req, s)
		}
	}
	c.Locals("ac.rule_id", res.RuleID)
	loginURL := strings.TrimRight(a.Cfg.Server.ExternalURL, "/")
	switch res.Decision {
	case access.DecisionAllow:
		if s != nil {
			c.Set("Remote-User", s.Username)
			c.Set("Remote-Groups", strings.Join(s.Groups, ","))
			c.Set("Remote-Name", s.DisplayName)
			c.Set("Remote-Email", s.Email)
			c.Set("Remote-Auth-Level", s.AuthenticationLevel.String())
		}
		c.Set("X-Authz-Rule", res.RuleID)
		return c.SendStatus(200)
	case access.DecisionUnauthenticated:
		c.Set("Location", loginURL+"/portal/login?rd="+url.QueryEscape(rawURL))
		return c.SendStatus(401)
	case access.DecisionStepUp:
		c.Set("Location", loginURL+"/portal/2fa?rd="+url.QueryEscape(rawURL))
		return c.SendStatus(401)
	default:
		return c.SendStatus(403)
	}
}

// AuthRequest handles the nginx auth_request subrequest.
func (h *Authz) AuthRequest(c fiber.Ctx) error { return h.check(c) }

// ForwardAuth handles Traefik/APISIX forward-auth.
func (h *Authz) ForwardAuth(c fiber.Ctx) error { return h.check(c) }
