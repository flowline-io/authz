// Package server is the Fiber v3 ingress layer and route orchestration.
package server

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"authz/internal/store"
	"authz/pkg/auth"
	"authz/pkg/config"
	"authz/pkg/connector"
	"authz/pkg/event"
	"authz/pkg/httpx"
	"authz/pkg/iam/access"
	"authz/pkg/iam/authn"
	"authz/pkg/iam/oidc"
	"authz/pkg/iam/session"
	"authz/pkg/notify"
)

// App aggregates all dependencies.
type App struct {
	Cfg      *config.Config
	Store    *store.Store
	Cipher   *store.Cipher
	Keys     *auth.Keyring
	Tokens   *store.TokenRepo
	IAM      *store.IAMRepo
	Webhooks *store.WebhookRepo
	Audit    *store.AuditRepo
	TM       *auth.TokenManager
	Engine   *httpx.Engine
	Sessions *session.Manager
	Rules    *access.Engine
	Reg      *authn.Regulation
	WebAuthn *authn.WebAuthnService
	OIDC     *oidc.Provider
	Bus      *event.Bus
	Notify   *notify.Multi

	oauthStates sync.Map // state -> oauthState
}

type oauthState struct {
	AppID     string
	Verifier  string
	CreatedAt time.Time
	ReturnTo  string
}

// New builds an App.
func New(ctx context.Context, cfg *config.Config, st *store.Store, kr *auth.Keyring) (*App, error) {
	cipher := &store.Cipher{KR: kr}
	a := &App{Cfg: cfg, Store: st, Cipher: cipher, Keys: kr}
	a.Tokens = store.NewTokenRepo(st.Ent, cipher)
	a.IAM = store.NewIAMRepo(st.Ent, cipher)
	a.Webhooks = store.NewWebhookRepo(st.Ent, cipher)
	a.Audit = store.NewAuditRepo(st.Ent)

	var targets []notify.Notifier
	if cfg.Notify.WebhookURL != "" {
		targets = append(targets, notify.NewWebhook(cfg.Notify.WebhookURL))
	}
	if cfg.Notify.SMTPHost != "" && cfg.Notify.SMTPFrom != "" && len(cfg.Notify.SMTPTo) > 0 {
		targets = append(targets, notify.NewSMTP(notify.SMTPConfig{
			Host: cfg.Notify.SMTPHost, Port: cfg.Notify.SMTPPort, Username: cfg.Notify.SMTPUsername,
			Password: cfg.Notify.SMTPPassword, From: cfg.Notify.SMTPFrom, To: cfg.Notify.SMTPTo, TLS: cfg.Notify.SMTPTLS,
		}))
	}
	if cfg.Notify.WeComWebhookURL != "" {
		targets = append(targets, notify.NewWeCom(cfg.Notify.WeComWebhookURL))
	}
	if cfg.Notify.FeishuWebhookURL != "" {
		targets = append(targets, notify.NewFeishu(cfg.Notify.FeishuWebhookURL, cfg.Notify.FeishuSecret))
	}
	a.Notify = notify.NewMulti(nil, targets...)

	refresher := &auth.OAuth2Refresher{Resolve: a.resolveOAuthConfig}
	a.TM = auth.NewTokenManager(a.Tokens, st.Redis, st.Redis, refresher, auth.TokenManagerOptions{
		OnFailure: func(ctx context.Context, connID, reason string) {
			_ = a.Notify.Notify(ctx, notify.Event{Type: "token_refresh_failed", Severity: "error", Title: "OAuth token refresh failed", Fields: map[string]any{"connection_id": connID}})
		},
	})
	a.Engine = httpx.NewEngine(httpx.Options{
		EgressProxyURL: cfg.Proxy.EgressProxyURL,
		Timeout:        cfg.Proxy.Timeout,
		Guard:          httpx.NewSSRFGuard(cfg.Proxy.AllowPrivateUpstream, cfg.Proxy.AllowInsecureHTTP),
		Tokens:         a.TM,
		Limiter:        st.Redis,
		Cooldown:       st.Redis,
	})
	a.Sessions = session.NewManager(st.Redis.Sessions(), session.Options{
		Inactivity: cfg.Session.Inactivity, Expiration: cfg.Session.Expiration, RememberMeDuration: cfg.Session.RememberMeDuration,
	})
	a.Rules = access.NewEngine()
	a.Reg = authn.NewRegulation(st.Redis, cfg.Security.RegulationMaxRetries, cfg.Security.RegulationFindTime, cfg.Security.RegulationBanTime)
	wa, err := authn.NewWebAuthnService(cfg.WebAuthn.RPID, cfg.WebAuthn.RPDisplayName, cfg.WebAuthn.RPOrigins)
	if err != nil {
		return nil, err
	}
	a.WebAuthn = wa
	a.OIDC = oidc.NewProvider(oidc.Config{
		Issuer: cfg.OIDC.Issuer, AccessTokenTTL: cfg.OIDC.AccessTokenTTL, IDTokenTTL: cfg.OIDC.IDTokenTTL,
		RefreshTTL: cfg.OIDC.RefreshTTL, AuthCodeTTL: cfg.OIDC.AuthCodeTTL,
	}, a.IAM, a.IAM, st.Redis.Grants(), a.IAM)
	bus, err := event.NewBus(st.Redis.Client)
	if err != nil {
		return nil, err
	}
	a.Bus = bus
	if err := a.ReloadRules(ctx); err != nil {
		return nil, err
	}
	return a, nil
}

// ReloadRules reloads and compiles the access-rules snapshot.
func (a *App) ReloadRules(ctx context.Context) error {
	rules, err := a.IAM.LoadRules(ctx)
	if err != nil {
		return err
	}
	return a.Rules.Load(rules)
}

// resolveOAuthConfig resolves the OAuth2 config of the connection's App.
func (a *App) resolveOAuthConfig(ctx context.Context, conn *auth.Connection) (*oauth2.Config, error) {
	prov, err := a.Store.Ent.Provider.Get(ctx, conn.ProviderID)
	if err != nil {
		return nil, err
	}
	ac, err := connector.ParseAuthConfig(prov.AuthConfig)
	if err != nil {
		return nil, err
	}
	cfg := &oauth2.Config{Endpoint: oauth2.Endpoint{AuthURL: ac.AuthURL, TokenURL: ac.TokenURL}}
	if ac.AuthStyle == "in_params" {
		cfg.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	} else if ac.AuthStyle == "in_header" {
		cfg.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
	}
	if conn.AppID != "" {
		ap, err := a.Webhooks.App(ctx, mustUUID(conn.AppID))
		if err != nil {
			return nil, err
		}
		sec, err := a.Webhooks.AppSecrets(ap)
		if err != nil {
			return nil, err
		}
		cfg.ClientID = ap.ClientID
		cfg.ClientSecret = sec.ClientSecret
	}
	return cfg, nil
}

// SafeRedirect validates the rd redirect target against open redirects. Allowed: same-site relative paths, or absolute URLs on whitelisted domains.
func (a *App) SafeRedirect(rd, fallback string) string {
	if rd == "" {
		return fallback
	}
	if strings.ContainsAny(rd, "\\\r\n\t") {
		return fallback
	}
	if strings.HasPrefix(rd, "/") && !strings.HasPrefix(rd, "//") && !strings.HasPrefix(rd, "/\\") {
		u, err := url.Parse(rd)
		if err != nil || u.Scheme != "" || u.Host != "" {
			return fallback
		}
		return rd
	}
	u, err := url.Parse(rd)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return fallback
	}
	host := strings.ToLower(u.Hostname())
	allowed := append([]string{}, a.Cfg.Security.AllowedRedirectHosts...)
	if eu, err := url.Parse(a.Cfg.Server.ExternalURL); err == nil && eu.Hostname() != "" {
		allowed = append(allowed, eu.Hostname())
	}
	for _, h := range allowed {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if h == host || (strings.HasPrefix(h, "*.") && strings.HasSuffix(host, h[1:])) {
			return rd
		}
	}
	return fallback
}

// Close releases resources.
func (a *App) Close() {
	a.Audit.Close()
	_ = a.Engine.Close()
	// Note: watermill-redisstream Publisher.Close closes the shared Redis client,
	// The Redis client is owned by Store and closed in Store.Close.
}
