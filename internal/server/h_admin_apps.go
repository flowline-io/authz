package server

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"authz/internal/ent/app"
	"authz/internal/ent/connection"
	"authz/internal/store"
	"authz/internal/views/admin"
	"authz/internal/views/viewmodel"
	"authz/pkg/auth"
	"authz/pkg/connector"
	"authz/pkg/iam/authn"
)

var _ = authn.HashTokenSHA256

// ---------- Apps ----------

func (h *Admin) Apps(c fiber.Ctx) error {
	a := h.App
	rows, err := a.Store.Ent.App.Query().Order(app.BySlug()).All(c.Context())
	if err != nil {
		return err
	}
	ext := strings.TrimRight(a.Cfg.Server.ExternalURL, "/")
	p := viewmodel.ResourcePage{Page: page(a, c, "Apps", "apps"),
		Columns: []string{"Slug", "Provider", "Client ID", "Callback URL", "Webhook URL", "Secrets"},
		Note:    "client_secret and webhook_secret are stored with envelope encryption and are never shown in plaintext."}
	for _, r := range rows {
		secretState := "Not configured"
		if len(r.EncryptedSecrets) > 0 {
			secretState = "Stored encrypted"
		}
		cb := ext + "/public/oauth/callback/" + r.ID.String()
		wh := ext + "/public/webhooks/" + r.ID.String()
		p.Rows = append(p.Rows, viewmodel.AdminRow{
			Cells: []string{r.Slug, r.ProviderID, r.ClientID, cb, wh, secretState},
			Actions: []viewmodel.Action{
				{Label: "Start OAuth authorization", URL: "/admin/apps/" + r.ID.String() + "/authorize", Kind: "secondary"},
				{Label: "Delete", URL: "/admin/apps/" + r.ID.String() + "/delete", Kind: "danger"},
			},
		})
	}
	p.CreateURL = "/admin/apps"
	p.Fields = []viewmodel.Field{
		h.providerSelectField(c.Context()),
		{Name: "slug", Label: "Slug", Required: true, Placeholder: "github-prod"},
		{Name: "display_name", Label: "Display name"},
		{Name: "client_id", Label: "Client ID"},
		{Name: "client_secret", Label: "Client Secret", Type: "password"},
		{Name: "webhook_secret", Label: "Webhook Secret", Type: "password"},
		{Name: "custom_scopes", Label: "Scopes (comma-separated)"},
	}
	return Render(c, 200, admin.Resource(p))
}

func (h *Admin) AppCreate(c fiber.Ctx) error {
	a := h.App
	providerID := strings.TrimSpace(c.FormValue("provider_id"))
	if err := h.requireProvider(c.Context(), providerID); err != nil {
		return back(c, "/admin/apps", "err", err.Error())
	}
	id := uuid.New()
	cr := a.Store.Ent.App.Create().SetID(id).SetProviderID(providerID).
		SetSlug(strings.TrimSpace(c.FormValue("slug"))).SetDisplayName(c.FormValue("display_name")).
		SetClientID(c.FormValue("client_id")).SetCustomScopes(splitList(c.FormValue("custom_scopes")))
	sec := store.AppSecrets{ClientSecret: c.FormValue("client_secret"), WebhookSecret: c.FormValue("webhook_secret")}
	if sec.ClientSecret != "" || sec.WebhookSecret != "" {
		env, err := a.Cipher.SealJSON(id.String(), sec)
		if err != nil {
			return err
		}
		cr.SetEncryptedSecrets(env.Ciphertext).SetDekEncrypted(env.EncryptedDEK).SetKeyVersion(env.KeyVersion)
	}
	if _, err := cr.Save(c.Context()); err != nil {
		return back(c, "/admin/apps", "err", "Save failed: "+err.Error())
	}
	h.auditOp(c, "app_create")
	return back(c, "/admin/apps", "ok", "Created")
}

func (h *Admin) AppDelete(c fiber.Ctx) error {
	id, err := uuid.Parse(c.Params("id"))
	if err == nil {
		_ = h.App.Store.Ent.App.DeleteOneID(id).Exec(c.Context())
	}
	h.auditOp(c, "app_delete")
	return back(c, "/admin/apps", "ok", "Deleted")
}

// AppAuthorize builds the upstream OAuth authorize URL and redirects.
func (h *Admin) AppAuthorize(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/apps", "err", "Invalid ID")
	}
	ap, err := a.Store.Ent.App.Get(c.Context(), id)
	if err != nil {
		return back(c, "/admin/apps", "err", "App not found")
	}
	prov, err := a.Store.Ent.Provider.Get(c.Context(), ap.ProviderID)
	if err != nil {
		return err
	}
	ac, _ := connector.ParseAuthConfig(prov.AuthConfig)
	if ac.AuthURL == "" {
		return back(c, "/admin/apps", "err", "This provider has no auth_url configured")
	}
	state, _ := auth.RandomToken(24)
	st := oauthStateData{AppID: ap.ID.String(), ConnectionID: c.FormValue("connection_id"), ReturnTo: "/admin/connections"}
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", ap.ClientID)
	q.Set("redirect_uri", strings.TrimRight(a.Cfg.Server.ExternalURL, "/")+"/public/oauth/callback/"+ap.ID.String())
	q.Set("state", state)
	scopes := ap.CustomScopes
	if len(scopes) == 0 {
		scopes = ac.DefaultScopes
	}
	if len(scopes) > 0 {
		q.Set("scope", strings.Join(scopes, " "))
	}
	if ac.PKCEEnabled {
		v, _ := auth.GenerateCodeVerifier()
		st.Verifier = v
		q.Set("code_challenge", auth.CodeChallengeS256(v))
		q.Set("code_challenge_method", "S256")
	}
	for k, v := range ac.ExtraAuthParams {
		q.Set(k, v)
	}
	b, _ := sonic.Marshal(st)
	if err := a.Store.Redis.PutKV(c.Context(), "oauth:state:"+state, b, 10*time.Minute); err != nil {
		return err
	}
	sep := "?"
	if strings.Contains(ac.AuthURL, "?") {
		sep = "&"
	}
	h.auditOp(c, "app_oauth_authorize")
	return c.Redirect().To(ac.AuthURL + sep + q.Encode())
}

// ---------- Connections ----------

func (h *Admin) Connections(c fiber.Ctx) error {
	a := h.App
	rows, err := a.Store.Ent.Connection.Query().Order(connection.BySlug()).All(c.Context())
	if err != nil {
		return err
	}
	p := viewmodel.ResourcePage{Page: page(a, c, "Connections", "connections"),
		Columns: []string{"Slug", "Provider", "App", "external_account_id", "Status", "Expires at", "version", "Credentials"},
		Note:    "Credentials are never shown in plaintext; static keys can be overwritten via credential rotation."}
	apps, _ := a.Store.Ent.App.Query().All(c.Context())
	appSlug := map[uuid.UUID]string{}
	for _, ap := range apps {
		appSlug[ap.ID] = ap.Slug
	}
	visConns, _, allVisible := h.visibleTargets(c)
	for _, r := range rows {
		if !allVisible && !visConns[r.Slug] {
			continue
		}
		as := "-"
		if r.AppID != nil {
			as = appSlug[*r.AppID]
		}
		cred := "Not configured"
		if len(r.EncryptedCredentials) > 0 {
			cred = "Stored encrypted"
		}
		status := string(r.Status)
		if r.LastError != "" {
			status += " (" + r.LastError + ")"
		}
		p.Rows = append(p.Rows, viewmodel.AdminRow{
			Cells: []string{r.Slug, r.ProviderID, as, r.ExternalAccountID, status, ftp(r.ExpiresAt), strconv.FormatInt(r.Version, 10), cred},
			Links: []viewmodel.LinkAction{{Label: "Rotate credentials", URL: "/admin/connections/" + r.ID.String() + "/credentials"}},
			Actions: []viewmodel.Action{
				{Label: "Force refresh", URL: "/admin/connections/" + r.ID.String() + "/refresh", Kind: "secondary"},
				{Label: "Delete", URL: "/admin/connections/" + r.ID.String() + "/delete", Kind: "danger"},
			},
		})
	}
	p.CreateURL = "/admin/connections"
	p.Fields = []viewmodel.Field{
		{Name: "slug", Label: "Slug", Required: true, Placeholder: "openai-key-01"},
		h.providerSelectField(c.Context()),
		{Name: "app_slug", Label: "Owning App slug (may be empty for plain API keys)"},
		{Name: "external_account_id", Label: "external_account_id (webhook routing)"},
		{Name: "display_name", Label: "Display name"},
		{Name: "api_key", Label: "API Key / static token", Type: "password"},
		{Name: "username", Label: "Basic username"},
		{Name: "password", Label: "Basic password", Type: "password"},
	}
	if !h.perm(c).Super {
		p.CreateURL = ""
		for i := range p.Rows {
			p.Rows[i].Actions, p.Rows[i].Links = nil, nil
		}
	}
	return Render(c, 200, admin.Resource(p))
}

func (h *Admin) ConnectionCreate(c fiber.Ctx) error {
	a := h.App
	providerID := strings.TrimSpace(c.FormValue("provider_id"))
	if err := h.requireProvider(c.Context(), providerID); err != nil {
		return back(c, "/admin/connections", "err", err.Error())
	}
	id := uuid.New()
	cr := a.Store.Ent.Connection.Create().SetID(id).SetSlug(strings.TrimSpace(c.FormValue("slug"))).
		SetProviderID(providerID).
		SetExternalAccountID(strings.TrimSpace(c.FormValue("external_account_id"))).SetDisplayName(c.FormValue("display_name"))
	if as := strings.TrimSpace(c.FormValue("app_slug")); as != "" {
		ap, err := a.Store.Ent.App.Query().Where(app.SlugEQ(as)).Only(c.Context())
		if err != nil {
			return back(c, "/admin/connections", "err", "App not found: "+as)
		}
		cr.SetAppID(ap.ID)
	}
	if _, err := cr.Save(c.Context()); err != nil {
		return back(c, "/admin/connections", "err", "Save failed: "+err.Error())
	}
	creds := auth.Credentials{APIKey: c.FormValue("api_key"), Username: c.FormValue("username"), Password: c.FormValue("password")}
	if creds.APIKey != "" || creds.Username != "" {
		if err := a.Tokens.SetCredentials(c.Context(), id, creds); err != nil {
			return err
		}
	}
	h.auditOp(c, "connection_create")
	return back(c, "/admin/connections", "ok", "Created")
}

func (h *Admin) ConnectionDelete(c fiber.Ctx) error {
	if id, err := uuid.Parse(c.Params("id")); err == nil {
		_ = h.App.Store.Ent.Connection.DeleteOneID(id).Exec(c.Context())
		_ = h.App.Store.Redis.DeleteToken(c.Context(), id.String())
	}
	h.auditOp(c, "connection_delete")
	return back(c, "/admin/connections", "ok", "Deleted")
}

func (h *Admin) ConnectionRefresh(c fiber.Ctx) error {
	id := c.Params("id")
	conn, err := h.App.Tokens.GetConnection(c.Context(), id)
	if err != nil {
		return back(c, "/admin/connections", "err", "Connection not found")
	}
	if _, err := h.App.TM.ForceRefresh(c.Context(), conn.ID, conn.Credentials.AccessToken); err != nil {
		return back(c, "/admin/connections", "err", "Refresh failed: "+err.Error())
	}
	h.auditOp(c, "connection_force_refresh")
	return back(c, "/admin/connections", "ok", "Force refresh completed")
}
