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
	p := viewmodel.ResourcePage{Page: page(a, c, "应用 Apps", "apps"),
		Columns: []string{"Slug", "Provider", "Client ID", "Callback URL", "Webhook URL", "密钥"},
		Note:    "client_secret 与 webhook_secret 采用信封加密存储，永不回显明文。"}
	for _, r := range rows {
		secretState := "未配置"
		if len(r.EncryptedSecrets) > 0 {
			secretState = "已加密存储"
		}
		cb := ext + "/public/oauth/callback/" + r.ID.String()
		wh := ext + "/public/webhooks/" + r.ID.String()
		p.Rows = append(p.Rows, viewmodel.AdminRow{
			Cells: []string{r.Slug, r.ProviderID, r.ClientID, cb, wh, secretState},
			Actions: []viewmodel.Action{
				{Label: "发起 OAuth 授权", URL: "/admin/apps/" + r.ID.String() + "/authorize", Kind: "secondary"},
				{Label: "删除", URL: "/admin/apps/" + r.ID.String() + "/delete", Kind: "danger"},
			},
		})
	}
	p.CreateURL = "/admin/apps"
	p.Fields = []viewmodel.Field{
		{Name: "provider_id", Label: "Provider ID", Required: true},
		{Name: "slug", Label: "Slug", Required: true, Placeholder: "github-prod"},
		{Name: "display_name", Label: "显示名"},
		{Name: "client_id", Label: "Client ID"},
		{Name: "client_secret", Label: "Client Secret", Type: "password"},
		{Name: "webhook_secret", Label: "Webhook Secret", Type: "password"},
		{Name: "custom_scopes", Label: "Scopes（逗号分隔）"},
	}
	return Render(c, 200, admin.Resource(p))
}

func (h *Admin) AppCreate(c fiber.Ctx) error {
	a := h.App
	id := uuid.New()
	cr := a.Store.Ent.App.Create().SetID(id).SetProviderID(strings.TrimSpace(c.FormValue("provider_id"))).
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
		return back(c, "/admin/apps", "err", "保存失败: "+err.Error())
	}
	h.auditOp(c, "app_create")
	return back(c, "/admin/apps", "ok", "已创建")
}

func (h *Admin) AppDelete(c fiber.Ctx) error {
	id, err := uuid.Parse(c.Params("id"))
	if err == nil {
		_ = h.App.Store.Ent.App.DeleteOneID(id).Exec(c.Context())
	}
	h.auditOp(c, "app_delete")
	return back(c, "/admin/apps", "ok", "已删除")
}

// AppAuthorize builds the upstream OAuth authorize URL and redirects.
func (h *Admin) AppAuthorize(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/apps", "err", "无效 ID")
	}
	ap, err := a.Store.Ent.App.Get(c.Context(), id)
	if err != nil {
		return back(c, "/admin/apps", "err", "应用不存在")
	}
	prov, err := a.Store.Ent.Provider.Get(c.Context(), ap.ProviderID)
	if err != nil {
		return err
	}
	ac, _ := connector.ParseAuthConfig(prov.AuthConfig)
	if ac.AuthURL == "" {
		return back(c, "/admin/apps", "err", "该 Provider 未配置 auth_url")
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
	p := viewmodel.ResourcePage{Page: page(a, c, "连接 Connections", "connections"),
		Columns: []string{"Slug", "Provider", "App", "external_account_id", "状态", "过期时间", "version", "凭证"},
		Note:    "凭证永不回显明文；可通过“轮换凭证”覆盖静态 Key。"}
	apps, _ := a.Store.Ent.App.Query().All(c.Context())
	appSlug := map[uuid.UUID]string{}
	for _, ap := range apps {
		appSlug[ap.ID] = ap.Slug
	}
	for _, r := range rows {
		as := "-"
		if r.AppID != nil {
			as = appSlug[*r.AppID]
		}
		cred := "未配置"
		if len(r.EncryptedCredentials) > 0 {
			cred = "已加密存储"
		}
		status := string(r.Status)
		if r.LastError != "" {
			status += " (" + r.LastError + ")"
		}
		p.Rows = append(p.Rows, viewmodel.AdminRow{
			Cells: []string{r.Slug, r.ProviderID, as, r.ExternalAccountID, status, ftp(r.ExpiresAt), strconv.FormatInt(r.Version, 10), cred},
			Actions: []viewmodel.Action{
				{Label: "强制刷新", URL: "/admin/connections/" + r.ID.String() + "/refresh", Kind: "secondary"},
				{Label: "删除", URL: "/admin/connections/" + r.ID.String() + "/delete", Kind: "danger"},
			},
		})
	}
	p.CreateURL = "/admin/connections"
	p.Fields = []viewmodel.Field{
		{Name: "slug", Label: "Slug", Required: true, Placeholder: "openai-key-01"},
		{Name: "provider_id", Label: "Provider ID", Required: true},
		{Name: "app_slug", Label: "所属 App Slug（纯 API Key 可空）"},
		{Name: "external_account_id", Label: "external_account_id（Webhook 路由）"},
		{Name: "display_name", Label: "显示名"},
		{Name: "api_key", Label: "API Key / 静态 Token", Type: "password"},
		{Name: "username", Label: "Basic 用户名"},
		{Name: "password", Label: "Basic 密码", Type: "password"},
	}
	return Render(c, 200, admin.Resource(p))
}

func (h *Admin) ConnectionCreate(c fiber.Ctx) error {
	a := h.App
	id := uuid.New()
	cr := a.Store.Ent.Connection.Create().SetID(id).SetSlug(strings.TrimSpace(c.FormValue("slug"))).
		SetProviderID(strings.TrimSpace(c.FormValue("provider_id"))).
		SetExternalAccountID(strings.TrimSpace(c.FormValue("external_account_id"))).SetDisplayName(c.FormValue("display_name"))
	if as := strings.TrimSpace(c.FormValue("app_slug")); as != "" {
		ap, err := a.Store.Ent.App.Query().Where(app.SlugEQ(as)).Only(c.Context())
		if err != nil {
			return back(c, "/admin/connections", "err", "App 不存在: "+as)
		}
		cr.SetAppID(ap.ID)
	}
	if _, err := cr.Save(c.Context()); err != nil {
		return back(c, "/admin/connections", "err", "保存失败: "+err.Error())
	}
	creds := auth.Credentials{APIKey: c.FormValue("api_key"), Username: c.FormValue("username"), Password: c.FormValue("password")}
	if creds.APIKey != "" || creds.Username != "" {
		if err := a.Tokens.SetCredentials(c.Context(), id, creds); err != nil {
			return err
		}
	}
	h.auditOp(c, "connection_create")
	return back(c, "/admin/connections", "ok", "已创建")
}

func (h *Admin) ConnectionDelete(c fiber.Ctx) error {
	if id, err := uuid.Parse(c.Params("id")); err == nil {
		_ = h.App.Store.Ent.Connection.DeleteOneID(id).Exec(c.Context())
		_ = h.App.Store.Redis.DeleteToken(c.Context(), id.String())
	}
	h.auditOp(c, "connection_delete")
	return back(c, "/admin/connections", "ok", "已删除")
}

func (h *Admin) ConnectionRefresh(c fiber.Ctx) error {
	id := c.Params("id")
	conn, err := h.App.Tokens.GetConnection(c.Context(), id)
	if err != nil {
		return back(c, "/admin/connections", "err", "连接不存在")
	}
	if _, err := h.App.TM.ForceRefresh(c.Context(), conn.ID, conn.Credentials.AccessToken); err != nil {
		return back(c, "/admin/connections", "err", "刷新失败: "+err.Error())
	}
	h.auditOp(c, "connection_force_refresh")
	return back(c, "/admin/connections", "ok", "已强制刷新")
}
