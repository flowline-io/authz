package server

import (
	"net/url"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"authz/internal/views/viewmodel"
	"authz/pkg/iam/session"
)

type webauthnSession struct {
	webauthn.SessionData
}

func mustUUID(s string) uuid.UUID {
	id, _ := uuid.Parse(s)
	return id
}

func queryEscape(s string) string { return url.QueryEscape(s) }

func sess(c fiber.Ctx) *session.SessionState {
	s, _ := c.Locals("ac.session").(*session.SessionState)
	return s
}

func page(a *App, c fiber.Ctx, title, active string) viewmodel.Page {
	p := viewmodel.Page{Title: title, Active: active}
	if s := sess(c); s != nil {
		p.CSRF = s.CSRFToken
		p.Username = s.Username
		p.ShowAdmin = s.UserScope == "staff"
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

func setCookie(a *App, c fiber.Ctx, token string, remember bool) {
	ck := &fiber.Cookie{Name: a.Cfg.Session.CookieName, Value: token, Path: "/", HTTPOnly: true,
		Secure: a.Cfg.Session.CookieSecure, SameSite: fiber.CookieSameSiteLaxMode, Domain: a.Cfg.Session.CookieDomain}
	if remember {
		ck.MaxAge = int(a.Cfg.Session.RememberMeDuration.Seconds())
	}
	c.Cookie(ck)
}

func clearCookie(a *App, c fiber.Ctx) {
	c.Cookie(&fiber.Cookie{Name: a.Cfg.Session.CookieName, Value: "", Path: "/", MaxAge: -1, HTTPOnly: true,
		Secure: a.Cfg.Session.CookieSecure, SameSite: fiber.CookieSameSiteLaxMode, Domain: a.Cfg.Session.CookieDomain})
}
