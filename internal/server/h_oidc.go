package server

import (
	"encoding/base64"
	"net/url"
	"strings"

	"github.com/gofiber/fiber/v3"

	"authz/internal/views/portal"
	"authz/internal/views/viewmodel"
	"authz/pkg/iam/oidc"
	"authz/pkg/iam/session"
)

type OIDC struct{ App *App }

func NewOIDC(a *App) *OIDC { return &OIDC{App: a} }

func sendErr(c fiber.Ctx, e *oidc.Error) error {
	return JSON(c, e.Status, e)
}

func (h *OIDC) Discovery(c fiber.Ctx) error {
	return JSON(c, 200, h.App.OIDC.Discovery())
}

func (h *OIDC) JWKS(c fiber.Ctx) error {
	j, err := h.App.OIDC.JWKS(c.Context())
	if err != nil {
		return JSON(c, 500, fiber.Map{"error": "server_error"})
	}
	c.Set("Cache-Control", "public, max-age=300")
	return JSON(c, 200, j)
}

func authorizeRequest(c fiber.Ctx, src func(string) string) oidc.AuthorizeRequest {
	return oidc.AuthorizeRequest{
		ResponseType: src("response_type"), ClientID: src("client_id"), RedirectURI: src("redirect_uri"),
		Scope: src("scope"), State: src("state"), Nonce: src("nonce"),
		CodeChallenge: src("code_challenge"), CodeChallengeMethod: src("code_challenge_method"),
		ACRValues: src("acr_values"), Prompt: src("prompt"),
	}
}

func (h *OIDC) Authorize(c fiber.Ctx) error {
	a := h.App
	get := func(k string) string {
		if v := c.Query(k); v != "" {
			return v
		}
		return c.FormValue(k)
	}
	req := authorizeRequest(c, get)
	s := sess(c)
	sid, _ := c.Locals("ac.session_id").(string)
	consented := c.Method() == fiber.MethodPost && c.FormValue("consent") == "approve"
	res, oerr := a.OIDC.Authorize(c.Context(), req, s, sid, consented)
	if oerr != nil {
		return sendErr(c, oerr)
	}
	rawQuery := string(c.Request().URI().QueryString())
	if c.Method() == fiber.MethodPost {
		// On POST consent, parameters are in the query string
		rawQuery = string(c.Request().URI().QueryString())
	}
	self := "/oauth2/authorize"
	if rawQuery != "" {
		self += "?" + rawQuery
	}
	switch res.Outcome {
	case oidc.OutcomeLoginRequired:
		return c.Redirect().To("/portal/login?prompt=login&rd=" + url.QueryEscape(self))
	case oidc.OutcomeStepUpRequired:
		if s == nil {
			return c.Redirect().To("/portal/login?rd=" + url.QueryEscape(self))
		}
		return c.Redirect().To("/portal/2fa?rd=" + url.QueryEscape(self))
	case oidc.OutcomeConsentRequired:
		name := res.Client.ClientID
		return Render(c, 200, portal.Consent(viewmodel.ConsentData{Page: page(a, c, "Authorization confirmation", ""), ClientName: name, Scopes: strings.Fields(req.Scope), Query: rawQuery}))
	}
	if res.Redirect != "" && s != nil {
		a.Audit.Write(storeAudit("oidc", "authorize", s))
	}
	return c.Redirect().To(res.Redirect)
}

func clientCreds(c fiber.Ctx) (string, string) {
	if h := c.Get("Authorization"); strings.HasPrefix(h, "Basic ") {
		if raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "Basic ")); err == nil {
			parts := strings.SplitN(string(raw), ":", 2)
			if len(parts) == 2 {
				id, _ := url.QueryUnescape(parts[0])
				sec, _ := url.QueryUnescape(parts[1])
				return id, sec
			}
		}
	}
	return c.FormValue("client_id"), c.FormValue("client_secret")
}

func (h *OIDC) Token(c fiber.Ctx) error {
	a := h.App
	c.Set("Cache-Control", "no-store")
	id, secret := clientCreds(c)
	client, oerr := a.OIDC.AuthenticateClient(c.Context(), id, secret)
	if oerr != nil {
		c.Set("WWW-Authenticate", `Basic realm="oidc"`)
		return sendErr(c, oerr)
	}
	resp, oerr := a.OIDC.Token(c.Context(), client, oidc.TokenRequest{
		GrantType: c.FormValue("grant_type"), Code: c.FormValue("code"), RedirectURI: c.FormValue("redirect_uri"),
		CodeVerifier: c.FormValue("code_verifier"), RefreshToken: c.FormValue("refresh_token"), Scope: c.FormValue("scope"),
	})
	if oerr != nil {
		return sendErr(c, oerr)
	}
	return JSON(c, 200, resp)
}

func bearer(c fiber.Ctx) string {
	if h := c.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	return c.FormValue("access_token")
}

func (h *OIDC) UserInfo(c fiber.Ctx) error {
	info, oerr := h.App.OIDC.UserInfo(c.Context(), bearer(c))
	if oerr != nil {
		c.Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		return sendErr(c, oerr)
	}
	return JSON(c, 200, info)
}

func (h *OIDC) Introspect(c fiber.Ctx) error {
	id, secret := clientCreds(c)
	if _, oerr := h.App.OIDC.AuthenticateClient(c.Context(), id, secret); oerr != nil {
		return sendErr(c, oerr)
	}
	return JSON(c, 200, h.App.OIDC.Introspect(c.Context(), c.FormValue("token")))
}

func (h *OIDC) Revoke(c fiber.Ctx) error {
	id, secret := clientCreds(c)
	if _, oerr := h.App.OIDC.AuthenticateClient(c.Context(), id, secret); oerr != nil {
		return sendErr(c, oerr)
	}
	_ = h.App.OIDC.Revoke(c.Context(), c.FormValue("token"))
	return c.SendStatus(200)
}

// Logout handles RP-initiated logout (SLO).
func (h *OIDC) Logout(c fiber.Ctx) error {
	a := h.App
	if s := sess(c); s != nil {
		_, _ = a.RevokeAllSessions(c.Context(), s.UserID, "oidc_logout")
		a.Audit.Write(storeAudit("oidc", "slo", s))
	}
	if tok := c.Cookies(a.Cfg.Session.CookieName); tok != "" {
		_ = a.Sessions.Destroy(c.Context(), tok)
	}
	clearCookie(a, c)
	post := c.Query("post_logout_redirect_uri")
	if post != "" && a.OIDC.ValidatePostLogoutRedirect(c.Context(), c.Query("client_id"), post) {
		if st := c.Query("state"); st != "" {
			sep := "?"
			if strings.Contains(post, "?") {
				sep = "&"
			}
			post += sep + "state=" + url.QueryEscape(st)
		}
		return c.Redirect().To(post)
	}
	return c.Redirect().To("/portal/login")
}

var _ = session.LevelNone
