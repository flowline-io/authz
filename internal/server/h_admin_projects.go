package server

import (
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"appcenter/internal/ent/connection"
	"appcenter/internal/ent/connectionpool"
	"appcenter/internal/ent/connectionpoolmember"
	"appcenter/internal/ent/group"
	"appcenter/internal/ent/project"
	"appcenter/internal/ent/projectbinding"
	entuser "appcenter/internal/ent/user"
	"appcenter/internal/store"
	"appcenter/internal/views/admin"
	"appcenter/internal/views/viewmodel"
	"appcenter/pkg/iam/authn"
)

// ---------- Pools ----------

func (h *Admin) Pools(c fiber.Ctx) error {
	a := h.App
	pools, err := a.Store.Ent.ConnectionPool.Query().Order(connectionpool.BySlug()).All(c.Context())
	if err != nil {
		return err
	}
	p := viewmodel.ResourcePage{Page: page(a, c, "账号池 Pools", "pools"),
		Columns: []string{"Slug", "Provider", "策略", "成员", "启用"},
		Note:    "仅将等价的无状态凭证聚合为池；Failover 遵守幂等红线。"}
	for _, pl := range pools {
		ms, _ := a.Store.Ent.ConnectionPoolMember.Query().Where(connectionpoolmember.PoolIDEQ(pl.ID)).All(c.Context())
		var names []string
		for _, m := range ms {
			if cn, err := a.Store.Ent.Connection.Get(c.Context(), m.ConnectionID); err == nil {
				names = append(names, cn.Slug)
			}
		}
		p.Rows = append(p.Rows, viewmodel.AdminRow{
			Cells:   []string{pl.Slug, pl.ProviderID, string(pl.Strategy), strings.Join(names, ", "), strconv.FormatBool(pl.Enabled)},
			Actions: []viewmodel.Action{{Label: "删除", URL: "/admin/pools/" + pl.ID.String() + "/delete", Kind: "danger"}},
		})
	}
	p.CreateURL = "/admin/pools"
	p.Fields = []viewmodel.Field{
		{Name: "slug", Label: "Slug", Required: true, Placeholder: "openai-prod-pool"},
		{Name: "provider_id", Label: "Provider ID", Required: true},
		{Name: "strategy", Label: "策略", Type: "select", Options: []string{"round_robin", "failover"}},
		{Name: "members", Label: "成员连接 Slug（逗号分隔，按顺序）"},
	}
	return Render(c, 200, admin.Resource(p))
}

func (h *Admin) PoolCreate(c fiber.Ctx) error {
	a := h.App
	pl, err := a.Store.Ent.ConnectionPool.Create().SetSlug(strings.TrimSpace(c.FormValue("slug"))).
		SetProviderID(strings.TrimSpace(c.FormValue("provider_id"))).
		SetStrategy(connectionpool.Strategy(c.FormValue("strategy"))).Save(c.Context())
	if err != nil {
		return back(c, "/admin/pools", "err", "保存失败: "+err.Error())
	}
	for i, slug := range splitList(c.FormValue("members")) {
		cn, err := a.Store.Ent.Connection.Query().Where(connection.SlugEQ(slug)).Only(c.Context())
		if err != nil {
			continue
		}
		_ = a.Store.Ent.ConnectionPoolMember.Create().SetPoolID(pl.ID).SetConnectionID(cn.ID).SetPriority(i).Exec(c.Context())
	}
	h.auditOp(c, "pool_create")
	return back(c, "/admin/pools", "ok", "已创建")
}

func (h *Admin) PoolDelete(c fiber.Ctx) error {
	if id, err := uuid.Parse(c.Params("id")); err == nil {
		_, _ = h.App.Store.Ent.ConnectionPoolMember.Delete().Where(connectionpoolmember.PoolIDEQ(id)).Exec(c.Context())
		_ = h.App.Store.Ent.ConnectionPool.DeleteOneID(id).Exec(c.Context())
	}
	h.auditOp(c, "pool_delete")
	return back(c, "/admin/pools", "ok", "已删除")
}

// ---------- Projects ----------

func (h *Admin) Projects(c fiber.Ctx) error {
	a := h.App
	ps, err := a.Store.Ent.Project.Query().Order(project.ByID()).All(c.Context())
	if err != nil {
		return err
	}
	p := viewmodel.ResourcePage{Page: page(a, c, "项目授权 Projects", "projects"),
		Columns: []string{"类型", "项目", "目标/地址", "方法/事件", "QPS/状态"}}
	for _, pr := range ps {
		p.Rows = append(p.Rows, viewmodel.AdminRow{Cells: []string{"项目", pr.ID, pr.Name, "-", strconv.FormatBool(pr.Enabled)},
			Actions: []viewmodel.Action{{Label: "轮换项目令牌", URL: "/admin/projects/" + pr.ID + "/rotate-token", Kind: "secondary"}}})
	}
	bs, _ := a.Store.Ent.ProjectBinding.Query().All(c.Context())
	for _, b := range bs {
		p.Rows = append(p.Rows, viewmodel.AdminRow{Cells: []string{"出向绑定", b.ProjectID, string(b.TargetType) + ":" + b.TargetID, strings.Join(b.AllowedMethods, ","), strconv.Itoa(b.RateLimitQPS)},
			Actions: []viewmodel.Action{{Label: "删除", URL: "/admin/bindings/" + b.ID.String() + "/delete", Kind: "danger"}}})
	}
	subs, _ := a.Store.Ent.WebhookSubscription.Query().All(c.Context())
	for _, s := range subs {
		slug := s.ConnectionID.String()
		if cn, err := a.Store.Ent.Connection.Get(c.Context(), s.ConnectionID); err == nil {
			slug = cn.Slug
		}
		p.Rows = append(p.Rows, viewmodel.AdminRow{Cells: []string{"Webhook 订阅", s.ProjectID, slug + " → " + s.ForwardURL, strings.Join(s.EventTypes, ","), strconv.FormatBool(s.Enabled)},
			Actions: []viewmodel.Action{{Label: "删除", URL: "/admin/subscriptions/" + s.ID.String() + "/delete", Kind: "danger"}}})
	}
	return Render(c, 200, admin.Projects(p))
}

func (h *Admin) ProjectCreate(c fiber.Ctx) error {
	a := h.App
	id := strings.TrimSpace(c.FormValue("id"))
	tok, _ := authn.RandomSecret(32)
	whsec, _ := authn.RandomSecret(32)
	env, err := a.Cipher.Seal(id, []byte(whsec))
	if err != nil {
		return err
	}
	_, err = a.Store.Ent.Project.Create().SetID(id).SetName(c.FormValue("name")).SetAPITokenHash(authn.HashTokenSHA256(tok)).
		SetWebhookSigningSecretEncrypted(env.Ciphertext).SetDekEncrypted(env.EncryptedDEK).SetKeyVersion(env.KeyVersion).Save(c.Context())
	if err != nil {
		return back(c, "/admin/projects", "err", "保存失败: "+err.Error())
	}
	h.auditOp(c, "project_create")
	return Render(c, 200, admin.Secret(viewmodel.SecretNotice{Page: page(a, c, "项目已创建", "projects"), Title: "项目 " + id + " 的凭据",
		Items: map[string]string{"X-Project-Token": tok, "Webhook 签名密钥": whsec}, Back: "/admin/projects"}))
}

func (h *Admin) ProjectRotateToken(c fiber.Ctx) error {
	a := h.App
	id := c.Params("id")
	tok, _ := authn.RandomSecret(32)
	if err := a.Store.Ent.Project.UpdateOneID(id).SetAPITokenHash(authn.HashTokenSHA256(tok)).Exec(c.Context()); err != nil {
		return back(c, "/admin/projects", "err", "项目不存在")
	}
	h.auditOp(c, "project_rotate_token")
	return Render(c, 200, admin.Secret(viewmodel.SecretNotice{Page: page(a, c, "令牌已轮换", "projects"), Title: "项目 " + id + " 的新令牌",
		Items: map[string]string{"X-Project-Token": tok}, Back: "/admin/projects"}))
}

func (h *Admin) BindingCreate(c fiber.Ctx) error {
	a := h.App
	_, err := a.Store.Ent.ProjectBinding.Create().SetProjectID(strings.TrimSpace(c.FormValue("project_id"))).
		SetTargetType(projectbinding.TargetType(c.FormValue("target_type"))).SetTargetID(strings.TrimSpace(c.FormValue("target_id"))).
		SetAllowedMethods(splitList(strings.ToUpper(c.FormValue("allowed_methods")))).SetRateLimitQPS(atoi(c.FormValue("rate_limit_qps"), 0)).Save(c.Context())
	if err != nil {
		return back(c, "/admin/projects", "err", "保存失败: "+err.Error())
	}
	h.auditOp(c, "binding_create")
	return back(c, "/admin/projects", "ok", "已添加绑定")
}

func (h *Admin) BindingDelete(c fiber.Ctx) error {
	if id, err := uuid.Parse(c.Params("id")); err == nil {
		_ = h.App.Store.Ent.ProjectBinding.DeleteOneID(id).Exec(c.Context())
	}
	return back(c, "/admin/projects", "ok", "已删除")
}

func (h *Admin) SubscriptionCreate(c fiber.Ctx) error {
	a := h.App
	cn, err := a.Store.Ent.Connection.Query().Where(connection.SlugEQ(strings.TrimSpace(c.FormValue("connection_slug")))).Only(c.Context())
	if err != nil {
		return back(c, "/admin/projects", "err", "连接不存在")
	}
	_, err = a.Store.Ent.WebhookSubscription.Create().SetProjectID(strings.TrimSpace(c.FormValue("project_id"))).SetConnectionID(cn.ID).
		SetForwardURL(strings.TrimSpace(c.FormValue("forward_url"))).SetEventTypes(splitList(c.FormValue("event_types"))).Save(c.Context())
	if err != nil {
		return back(c, "/admin/projects", "err", "保存失败: "+err.Error())
	}
	h.auditOp(c, "subscription_create")
	return back(c, "/admin/projects", "ok", "已添加订阅")
}

func (h *Admin) SubscriptionDelete(c fiber.Ctx) error {
	if id, err := uuid.Parse(c.Params("id")); err == nil {
		_ = h.App.Store.Ent.WebhookSubscription.DeleteOneID(id).Exec(c.Context())
	}
	return back(c, "/admin/projects", "ok", "已删除")
}

// ---------- Users & Groups ----------

func (h *Admin) Users(c fiber.Ctx) error {
	a := h.App
	us, err := a.Store.Ent.User.Query().WithGroups().Order(entuser.ByUsername()).All(c.Context())
	if err != nil {
		return err
	}
	p := viewmodel.ResourcePage{Page: page(a, c, "用户与用户组", "users"),
		Columns: []string{"用户名", "邮箱", "范围", "状态", "MFA", "用户组"}}
	for _, u := range us {
		p.Rows = append(p.Rows, viewmodel.AdminRow{
			Cells: []string{u.Username, u.Email, string(u.UserScope), string(u.Status), strconv.FormatBool(u.MfaEnabled), strings.Join(store.GroupSlugs(u), ", ")},
			Actions: []viewmodel.Action{
				{Label: "强制下线", URL: "/admin/users/" + u.ID.String() + "/kick", Kind: "secondary"},
				{Label: "禁用", URL: "/admin/users/" + u.ID.String() + "/disable", Kind: "danger"},
				{Label: "启用", URL: "/admin/users/" + u.ID.String() + "/enable", Kind: "secondary"},
			},
		})
	}
	gs, _ := a.Store.Ent.Group.Query().Order(group.BySlug()).All(c.Context())
	for _, g := range gs {
		pid := ""
		if g.ProjectID != nil {
			pid = *g.ProjectID
		}
		p.Rows = append(p.Rows, viewmodel.AdminRow{Cells: []string{"[组] " + g.Slug, g.DisplayName, pid, "", "", ""}})
	}
	p.CreateURL = "/admin/users"
	p.Fields = []viewmodel.Field{
		{Name: "username", Label: "用户名", Required: true},
		{Name: "email", Label: "邮箱", Required: true},
		{Name: "display_name", Label: "显示名"},
		{Name: "password", Label: "初始密码（至少 12 位，留空自动生成）", Type: "password"},
		{Name: "user_scope", Label: "用户范围", Type: "select", Options: []string{"staff", "external"}},
		{Name: "groups", Label: "用户组（逗号分隔）", Placeholder: "project_a_devs"},
	}
	return Render(c, 200, admin.Users(p))
}

func (h *Admin) UserCreate(c fiber.Ctx) error {
	a := h.App
	pw := c.FormValue("password")
	generated := false
	if pw == "" {
		pw, _ = authn.RandomSecret(15)
		generated = true
	}
	if len(pw) < 12 {
		return back(c, "/admin/users", "err", "密码至少 12 位")
	}
	hash, err := authn.HashPassword(pw)
	if err != nil {
		return err
	}
	scope := entuser.UserScopeStaff
	if c.FormValue("user_scope") == "external" {
		scope = entuser.UserScopeExternal
	}
	cr := a.Store.Ent.User.Create().SetUsername(strings.TrimSpace(c.FormValue("username"))).SetEmail(strings.TrimSpace(c.FormValue("email"))).
		SetDisplayName(c.FormValue("display_name")).SetPasswordHash(hash).SetUserScope(scope).SetMustChangePassword(true)
	for _, g := range splitList(c.FormValue("groups")) {
		if err := a.IAM.EnsureGroups(c.Context(), g); err != nil {
			return err
		}
		gr, err := a.Store.Ent.Group.Query().Where(group.SlugEQ(g)).Only(c.Context())
		if err == nil {
			cr.AddGroups(gr)
		}
	}
	u, err := cr.Save(c.Context())
	if err != nil {
		return back(c, "/admin/users", "err", "保存失败: "+err.Error())
	}
	h.auditOp(c, "user_create")
	if generated {
		return Render(c, 200, admin.Secret(viewmodel.SecretNotice{Page: page(a, c, "用户已创建", "users"), Title: "用户 " + u.Username + " 的初始密码",
			Items: map[string]string{"初始密码": pw}, Back: "/admin/users"}))
	}
	return back(c, "/admin/users", "ok", "已创建")
}

func (h *Admin) UserKick(c fiber.Ctx) error {
	n, _ := h.App.Sessions.RevokeAll(c.Context(), c.Params("id"))
	h.auditOp(c, "user_kick")
	return back(c, "/admin/users", "ok", "已强制下线 "+strconv.Itoa(n)+" 个会话")
}

func (h *Admin) UserDisable(c fiber.Ctx) error {
	id, err := uuid.Parse(c.Params("id"))
	if err == nil {
		_ = h.App.Store.Ent.User.UpdateOneID(id).SetStatus(entuser.StatusDisabled).Exec(c.Context())
		_, _ = h.App.Sessions.RevokeAll(c.Context(), id.String()) // 禁用后所有会话瞬时失效
	}
	h.auditOp(c, "user_disable")
	return back(c, "/admin/users", "ok", "已禁用")
}

func (h *Admin) UserEnable(c fiber.Ctx) error {
	if id, err := uuid.Parse(c.Params("id")); err == nil {
		_ = h.App.Store.Ent.User.UpdateOneID(id).SetStatus(entuser.StatusActive).Exec(c.Context())
	}
	h.auditOp(c, "user_enable")
	return back(c, "/admin/users", "ok", "已启用")
}

func (h *Admin) GroupCreate(c fiber.Ctx) error {
	cr := h.App.Store.Ent.Group.Create().SetSlug(strings.TrimSpace(c.FormValue("slug"))).SetDisplayName(c.FormValue("display_name"))
	if pid := strings.TrimSpace(c.FormValue("project_id")); pid != "" {
		cr.SetProjectID(pid)
	}
	if _, err := cr.Save(c.Context()); err != nil {
		return back(c, "/admin/users", "err", "保存失败: "+err.Error())
	}
	h.auditOp(c, "group_create")
	return back(c, "/admin/users", "ok", "已创建用户组")
}
