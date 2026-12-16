package server

import (
	"io/fs"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/recover"

	"authz/public"
)

// NewFiber creates a Fiber v3 app and mounts routes.
func NewFiber(a *App) *fiber.App {
	limit := a.Cfg.Server.BodyLimitMB
	if limit <= 0 {
		limit = 64
	}
	f := fiber.New(fiber.Config{
		AppName:   "authz",
		BodyLimit: limit * 1024 * 1024,
		// Request bodies are left on the connection stream so the proxy can pass large
		// uploads through for stream_request providers. Handlers that read the body
		// (Body, FormValue, binders) still buffer it within BodyLimit.
		StreamRequestBody: true,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      0, // allow streaming responses
		ErrorHandler: func(c fiber.Ctx, err error) error {
			code := fiber.StatusInternalServerError
			if e, ok := err.(*fiber.Error); ok {
				code = e.Code
			}
			return c.Status(code).JSON(fiber.Map{"error": http_status_text(code)})
		},
	})
	f.Use(recover.New())
	f.Use(TrustProxy(a.Cfg.Server.TrustedProxies))
	f.Use(Audit(a))

	sub, _ := fs.Sub(public.FS, ".")
	f.Get("/static/*", staticHandler(sub))
	f.Get("/healthz", func(c fiber.Ctx) error {
		if err := a.Store.Ping(c.Context()); err != nil {
			return c.Status(503).JSON(fiber.Map{"status": "unhealthy"})
		}
		return c.JSON(fiber.Map{"status": "ok"})
	})

	mountPublic(f, a)
	mountPortal(f, a)
	mountOIDC(f, a)
	mountAuthz(f, a)
	mountProxy(f, a)
	mountAdmin(f, a)

	f.Get("/", func(c fiber.Ctx) error { return c.Redirect().To("/portal/") })
	return f
}

func mountPublic(f *fiber.App, a *App) {
	pub := NewPublic(a)
	f.Post("/public/webhooks/:app_id", pub.Webhook)
	f.Get("/public/oauth/callback/:app_id", pub.OAuthCallback)
}

func mountPortal(f *fiber.App, a *App) {
	p := NewPortal(a)
	portal := f.Group("/portal", Session(a, false, "/portal/login"), CSRF(a))
	portal.Get("/", p.Index)
	portal.Get("/login", p.LoginPage)
	portal.Post("/login", p.Login)
	portal.Get("/oauth/:provider/start", p.ExternalLoginStart)
	portal.Get("/oauth/:provider/callback", p.ExternalLoginCallback)
	portal.Post("/webauthn/passwordless/begin", p.PasswordlessBegin)
	portal.Post("/webauthn/passwordless/finish", p.PasswordlessFinish)
	portal.Post("/logout", p.Logout)
	portal.Get("/2fa", p.StepUpPage)
	portal.Post("/2fa/totp", p.TOTP)
	portal.Post("/2fa/recovery", p.Recovery)
	portal.Post("/webauthn/login/begin", p.WebAuthnLoginBegin)
	portal.Post("/webauthn/login/finish", p.WebAuthnLoginFinish)
	portal.Post("/webauthn/register/begin", p.WebAuthnRegisterBegin)
	portal.Post("/webauthn/register/finish", p.WebAuthnRegisterFinish)
	portal.Get("/reset", p.ResetPage)
	portal.Post("/reset", p.Reset)
	portal.Get("/reset/confirm", p.ResetConfirmPage)
	portal.Post("/reset/confirm", p.ResetConfirm)
	sec := portal.Group("/security", Session(a, true, "/portal/login"))
	sec.Get("/", p.Security)
	sec.Post("/password", p.ChangePassword)
	sec.Post("/totp/begin", p.TOTPBegin)
	sec.Post("/totp/confirm", p.TOTPConfirm)
	sec.Post("/totp/disable", p.TOTPDisable)
	sec.Post("/passkeys/:id/delete", p.PasskeyDelete)
	sec.Post("/sessions/:id/revoke", p.SessionRevoke)
	sec.Post("/sessions/revoke-all", p.SessionsRevokeAll)
}

func mountOIDC(f *fiber.App, a *App) {
	o := NewOIDC(a)
	f.Get("/.well-known/openid-configuration", o.Discovery)
	f.Get("/.well-known/jwks.json", o.JWKS)
	oa := f.Group("/oauth2", Session(a, false, "/portal/login"))
	oa.Get("/authorize", o.Authorize)
	oa.Post("/authorize", CSRF(a), o.Authorize)
	oa.Post("/token", o.Token)
	oa.Get("/userinfo", o.UserInfo)
	oa.Post("/userinfo", o.UserInfo)
	oa.Post("/introspect", o.Introspect)
	oa.Post("/revoke", o.Revoke)
	oa.Get("/logout", o.Logout)
}

func mountAuthz(f *fiber.App, a *App) {
	az := NewAuthz(a)
	authz := f.Group("/api/authz", Session(a, false, "/portal/login"))
	authz.Get("/auth-request", az.AuthRequest)
	authz.Get("/forward-auth", az.ForwardAuth)
	authz.All("/auth-request", az.AuthRequest)
}

func mountProxy(f *fiber.App, a *App) {
	px := NewProxy(a)
	f.All("/v1/proxy/:target_type/:slug/*", ProjectToken(a), px.Handle)
}

func mountAdmin(f *fiber.App, a *App) {
	ad := NewAdmin(a)
	admin := f.Group("/admin", Session(a, true, "/portal/login"), RBAC(a), ProjectRBAC(a), CSRF(a))
	admin.Get("/", ad.Dashboard)
	admin.Get("/providers", ad.Providers)
	admin.Post("/providers", ad.ProviderCreate)
	admin.Get("/providers/:id/edit", ad.ProviderEditPage)
	admin.Post("/providers/:id/edit", ad.ProviderUpdate)
	admin.Post("/providers/:id/delete", ad.ProviderDelete)
	admin.Get("/apps", ad.Apps)
	admin.Post("/apps", ad.AppCreate)
	admin.Post("/apps/:id/delete", ad.AppDelete)
	admin.Post("/apps/:id/authorize", ad.AppAuthorize)
	admin.Get("/connections", ad.Connections)
	admin.Post("/connections", ad.ConnectionCreate)
	admin.Post("/connections/:id/delete", ad.ConnectionDelete)
	admin.Post("/connections/:id/refresh", ad.ConnectionRefresh)
	admin.Get("/connections/:id/credentials", ad.ConnectionCredentialsPage)
	admin.Post("/connections/:id/credentials", ad.ConnectionRotateCredentials)
	admin.Get("/pools", ad.Pools)
	admin.Post("/pools", ad.PoolCreate)
	admin.Post("/pools/:id/delete", ad.PoolDelete)
	admin.Get("/pools/:id/edit", ad.PoolEditPage)
	admin.Post("/pools/:id/members", ad.PoolUpdateMembers)
	admin.Get("/projects", ad.Projects)
	admin.Post("/projects", ad.ProjectCreate)
	admin.Post("/projects/:id/rotate-token", ad.ProjectRotateToken)
	admin.Post("/bindings", ad.BindingCreate)
	admin.Post("/bindings/:id/delete", ad.BindingDelete)
	admin.Post("/subscriptions", ad.SubscriptionCreate)
	admin.Post("/subscriptions/:id/delete", ad.SubscriptionDelete)
	admin.Get("/users", ad.Users)
	admin.Post("/users", ad.UserCreate)
	admin.Post("/users/:id/kick", ad.UserKick)
	admin.Post("/users/:id/disable", ad.UserDisable)
	admin.Post("/users/:id/enable", ad.UserEnable)
	admin.Get("/users/:id/edit", ad.UserEditPage)
	admin.Post("/users/:id/edit", ad.UserUpdate)
	admin.Post("/users/:id/delete", ad.UserDelete)
	admin.Post("/groups", ad.GroupCreate)
	admin.Get("/groups/:id/edit", ad.GroupEditPage)
	admin.Post("/groups/:id/edit", ad.GroupUpdate)
	admin.Post("/groups/:id/delete", ad.GroupDelete)
	admin.Get("/rules", ad.Rules)
	admin.Post("/rules", ad.RuleCreate)
	admin.Post("/rules/simulate", ad.RuleSimulate)
	admin.Post("/rules/reorder", ad.RuleReorder)
	admin.Get("/rules/:id/edit", ad.RuleEditPage)
	admin.Post("/rules/:id/edit", ad.RuleUpdate)
	admin.Post("/rules/:id/:op", ad.RuleAction)
	admin.Get("/oidc-clients", ad.OIDCClients)
	admin.Post("/oidc-clients", ad.OIDCClientCreate)
	admin.Post("/oidc-clients/rotate-keys", ad.RotateKeys)
	admin.Post("/oidc-clients/:id/delete", ad.OIDCClientDelete)
	admin.Get("/webhooks", ad.Webhooks)
	admin.Post("/webhooks/:id/replay", ad.WebhookReplay)
	admin.Get("/audit", ad.Audit)
	admin.Get("/playground", ad.Playground)
	admin.Post("/playground", ad.PlaygroundRun)
}
