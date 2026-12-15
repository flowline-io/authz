package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gofiber/fiber/v3"
	"golang.org/x/oauth2"

	"authz/internal/ent"
	entuser "authz/internal/ent/user"
	"authz/pkg/auth"
	"authz/pkg/config"
	"authz/pkg/iam/session"
	"authz/pkg/notify"
)

const extLoginCookie = "authz_extlogin"

type extLoginState struct {
	Provider string `json:"provider"`
	Verifier string `json:"verifier"`
	RD       string `json:"rd"`
	Remember bool   `json:"remember"`
	Browser  string `json:"browser"`
}

func (h *Portal) externalProvider(id string) *config.ExternalProviderConfig {
	for i := range h.App.Cfg.ExternalLogin.Providers {
		if h.App.Cfg.ExternalLogin.Providers[i].ID == id {
			return &h.App.Cfg.ExternalLogin.Providers[i]
		}
	}
	return nil
}

func (h *Portal) externalRedirectURI(id string) string {
	return strings.TrimRight(h.App.Cfg.Server.ExternalURL, "/") + "/portal/oauth/" + url.PathEscape(id) + "/callback"
}

func externalOAuth2Config(p *config.ExternalProviderConfig, redirect string) *oauth2.Config {
	return &oauth2.Config{
		ClientID: p.ClientID, ClientSecret: p.ClientSecret, Scopes: p.Scopes, RedirectURL: redirect,
		Endpoint: oauth2.Endpoint{AuthURL: p.AuthURL, TokenURL: p.TokenURL},
	}
}

func (h *Portal) loginFail(c fiber.Ctx, rd, msg string) error {
	return c.Redirect().To(withRD("/portal/login", rd) + sep(rd) + "err=" + queryEscape(msg))
}

func sep(rd string) string {
	if rd == "" {
		return "?"
	}
	return "&"
}

// ExternalLoginStart redirects the browser to an external identity provider (1FA via external OAuth).
func (h *Portal) ExternalLoginStart(c fiber.Ctx) error {
	a := h.App
	p := h.externalProvider(c.Params("provider"))
	rd := c.Query("rd")
	if p == nil {
		return h.loginFail(c, rd, "Unknown external login provider")
	}
	state, _ := auth.RandomToken(24)
	browser, _ := auth.RandomToken(24)
	st := extLoginState{Provider: p.ID, RD: rd, Remember: c.Query("remember") == "1", Browser: browser}
	var opts []oauth2.AuthCodeOption
	if !p.DisablePKCE {
		v, _ := auth.GenerateCodeVerifier()
		st.Verifier = v
		opts = append(opts, oauth2.S256ChallengeOption(v))
	}
	b, _ := sonic.Marshal(st)
	if err := a.Store.Redis.PutKV(c.Context(), "extlogin:state:"+state, b, 10*time.Minute); err != nil {
		return err
	}
	// Bind the state to this browser to prevent login CSRF.
	c.Cookie(&fiber.Cookie{Name: extLoginCookie, Value: browser, Path: "/portal/oauth", HTTPOnly: true,
		Secure: a.Cfg.Session.CookieSecure, SameSite: fiber.CookieSameSiteLaxMode, MaxAge: 600})
	oc := externalOAuth2Config(p, h.externalRedirectURI(p.ID))
	return c.Redirect().To(oc.AuthCodeURL(state, opts...))
}

// ExternalLoginCallback completes the external OAuth login and creates a 1FA session.
func (h *Portal) ExternalLoginCallback(c fiber.Ctx) error {
	a := h.App
	p := h.externalProvider(c.Params("provider"))
	if p == nil {
		return c.Status(404).SendString("unknown external login provider")
	}
	state := c.Query("state")
	raw, err := a.Store.Redis.TakeKV(c.Context(), "extlogin:state:"+state)
	if err != nil || raw == nil || state == "" {
		return h.loginFail(c, "", "External login state is invalid or has expired")
	}
	var st extLoginState
	if err := sonic.Unmarshal(raw, &st); err != nil || st.Provider != p.ID {
		return h.loginFail(c, "", "External login state mismatch")
	}
	if subtle.ConstantTimeCompare([]byte(c.Cookies(extLoginCookie)), []byte(st.Browser)) != 1 || st.Browser == "" {
		return h.loginFail(c, st.RD, "External login was not started by this browser")
	}
	c.Cookie(&fiber.Cookie{Name: extLoginCookie, Value: "", Path: "/portal/oauth", MaxAge: -1, HTTPOnly: true})
	if e := c.Query("error"); e != "" {
		h.audit(c, "login_external_failed", nil, p.ID, 401)
		return h.loginFail(c, st.RD, "External login was cancelled or failed")
	}
	code := c.Query("code")
	if code == "" {
		return h.loginFail(c, st.RD, "External login did not return a code")
	}
	var opts []oauth2.AuthCodeOption
	if st.Verifier != "" {
		opts = append(opts, oauth2.VerifierOption(st.Verifier))
	}
	ctx, cancel := context.WithTimeout(c.Context(), 15*time.Second)
	defer cancel()
	tok, err := externalOAuth2Config(p, h.externalRedirectURI(p.ID)).Exchange(ctx, code, opts...)
	if err != nil {
		h.audit(c, "login_external_failed", nil, p.ID, 401)
		return h.loginFail(c, st.RD, "External login token exchange failed")
	}
	info, err := fetchUserinfo(ctx, p.UserinfoURL, tok.AccessToken)
	if err != nil {
		h.audit(c, "login_external_failed", nil, p.ID, 401)
		return h.loginFail(c, st.RD, "External login could not read the user profile")
	}
	u, identity, err := h.matchExternalUser(ctx, p, info)
	if err != nil || u == nil || u.Status != entuser.StatusActive {
		h.audit(c, "login_external_failed", nil, identity, 401)
		return h.loginFail(c, st.RD, "No active local account matches this external identity")
	}
	ip := h.ip(c)
	if locked, lerr := a.Reg.IsLocked(c.Context(), ip, u.Username); lerr == nil && locked {
		h.audit(c, "login_locked", nil, u.Username, 429)
		return h.loginFail(c, st.RD, "Too many attempts. The account is temporarily locked; please try again later")
	}
	_ = a.Reg.Success(c.Context(), ip, u.Username)
	return h.completeFirstFactor(c, u, "oauth:"+p.ID, st.Remember, st.RD)
}

func fetchUserinfo(ctx context.Context, endpoint, accessToken string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errors.New("userinfo request failed")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := sonic.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func claimString(m map[string]any, key string) string {
	if key == "" {
		return ""
	}
	cur := any(m)
	for _, part := range strings.Split(key, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = mm[part]
	}
	s, _ := cur.(string)
	return strings.TrimSpace(s)
}

// matchExternalUser maps an external identity to an existing local user.
func (h *Portal) matchExternalUser(ctx context.Context, p *config.ExternalProviderConfig, info map[string]any) (*ent.User, string, error) {
	a := h.App
	if p.UsernameClaim != "" {
		name := claimString(info, p.UsernameClaim)
		if name == "" {
			return nil, "", errors.New("username claim missing")
		}
		u, err := a.Store.Ent.User.Query().Where(entuser.UsernameEQ(name)).WithGroups().Only(ctx)
		return u, name, err
	}
	email := strings.ToLower(claimString(info, p.EmailClaim))
	if email == "" || !strings.Contains(email, "@") {
		return nil, "", errors.New("email claim missing")
	}
	if v, ok := info["email_verified"]; ok {
		if b, isBool := v.(bool); isBool && !b {
			return nil, email, errors.New("email not verified")
		}
	}
	if len(p.AllowedEmailDomains) > 0 {
		domain := email[strings.LastIndex(email, "@")+1:]
		ok := false
		for _, d := range p.AllowedEmailDomains {
			if strings.EqualFold(strings.TrimSpace(d), domain) {
				ok = true
			}
		}
		if !ok {
			return nil, email, errors.New("email domain not allowed")
		}
	}
	u, err := a.Store.Ent.User.Query().Where(entuser.EmailEqualFold(email)).WithGroups().Only(ctx)
	return u, email, err
}

var _ = session.LevelOneFactor
var _ = notify.Event{}
