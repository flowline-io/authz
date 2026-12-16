package server

import (
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"authz/internal/ent/connection"
	"authz/internal/ent/connectionpool"
	"authz/internal/ent/connectionpoolmember"
	"authz/internal/ent/group"
	"authz/internal/ent/project"
	"authz/internal/ent/projectbinding"
	entuser "authz/internal/ent/user"
	"authz/internal/store"
	"authz/internal/views/admin"
	"authz/internal/views/viewmodel"
	"authz/pkg/iam/authn"
)

// ---------- Pools ----------

func (h *Admin) Pools(c fiber.Ctx) error {
	a := h.App
	pools, err := a.Store.Ent.ConnectionPool.Query().Order(connectionpool.BySlug()).All(c.Context())
	if err != nil {
		return err
	}
	p := viewmodel.ResourcePage{Page: page(a, c, "Account Pools", "pools"),
		Columns: []string{"Slug", "Provider", "Policy", "Members", "Enabled"},
		Note:    "Only equivalent stateless credentials are grouped into a pool; failover follows the idempotency rule."}
	_, visPools, allVisible := h.visibleTargets(c)
	for _, pl := range pools {
		if !allVisible && !visPools[pl.Slug] {
			continue
		}
		ms, _ := a.Store.Ent.ConnectionPoolMember.Query().Where(connectionpoolmember.PoolIDEQ(pl.ID)).All(c.Context())
		var names []string
		for _, m := range ms {
			if cn, err := a.Store.Ent.Connection.Get(c.Context(), m.ConnectionID); err == nil {
				names = append(names, cn.Slug+" (w="+strconv.Itoa(m.Weight)+", p="+strconv.Itoa(m.Priority)+")")
			}
		}
		p.Rows = append(p.Rows, viewmodel.AdminRow{
			Cells:   []string{pl.Slug, pl.ProviderID, string(pl.Strategy), strings.Join(names, ", "), strconv.FormatBool(pl.Enabled)},
			Links:   []viewmodel.LinkAction{{Label: "Edit", URL: "/admin/pools/" + pl.ID.String() + "/edit"}},
			Actions: []viewmodel.Action{{Label: "Delete", URL: "/admin/pools/" + pl.ID.String() + "/delete", Kind: "danger"}},
		})
	}
	p.CreateURL = "/admin/pools"
	if !h.perm(c).Super {
		p.CreateURL = ""
		for i := range p.Rows {
			p.Rows[i].Actions, p.Rows[i].Links = nil, nil
		}
	}
	p.Fields = []viewmodel.Field{
		{Name: "slug", Label: "Slug", Required: true, Placeholder: "openai-prod-pool"},
		h.providerSelectField(c.Context()),
		{Name: "strategy", Label: "Policy", Type: "select", Options: []string{"round_robin", "failover"}},
		{Name: "members", Label: "Members (comma-separated: slug, slug:weight or slug:weight:priority; in order)"},
	}
	return Render(c, 200, admin.Resource(p))
}

func (h *Admin) PoolCreate(c fiber.Ctx) error {
	a := h.App
	providerID := strings.TrimSpace(c.FormValue("provider_id"))
	if err := h.requireProvider(c.Context(), providerID); err != nil {
		return back(c, "/admin/pools", "err", err.Error())
	}
	pl, err := a.Store.Ent.ConnectionPool.Create().SetSlug(strings.TrimSpace(c.FormValue("slug"))).
		SetProviderID(providerID).
		SetStrategy(connectionpool.Strategy(c.FormValue("strategy"))).Save(c.Context())
	if err != nil {
		return back(c, "/admin/pools", "err", "Save failed: "+err.Error())
	}
	specs := parseMembers(c.FormValue("members"))
	for _, m := range specs {
		if _, err := a.Store.Ent.Connection.Query().Where(connection.SlugEQ(m.Slug)).Only(c.Context()); err != nil {
			_ = a.Store.Ent.ConnectionPool.DeleteOneID(pl.ID).Exec(c.Context())
			return back(c, "/admin/pools", "err", "Connection not found: "+m.Slug)
		}
	}
	h.savePoolMembers(c, pl.ID, specs)
	h.auditOp(c, "pool_create")
	return back(c, "/admin/pools", "ok", "Created")
}

func (h *Admin) PoolDelete(c fiber.Ctx) error {
	if id, err := uuid.Parse(c.Params("id")); err == nil {
		_, _ = h.App.Store.Ent.ConnectionPoolMember.Delete().Where(connectionpoolmember.PoolIDEQ(id)).Exec(c.Context())
		_ = h.App.Store.Ent.ConnectionPool.DeleteOneID(id).Exec(c.Context())
	}
	h.auditOp(c, "pool_delete")
	return back(c, "/admin/pools", "ok", "Deleted")
}

// ---------- Projects ----------

func (h *Admin) Projects(c fiber.Ctx) error {
	a := h.App
	ps, err := a.Store.Ent.Project.Query().Order(project.ByID()).All(c.Context())
	if err != nil {
		return err
	}
	perm := h.perm(c)
	p := viewmodel.ProjectsPage{Page: page(a, c, "Project Authorization", "projects"),
		Columns: []string{"Type", "Project", "Target/address", "Method/event", "QPS/status"},
		Note:    "Bindings authorize a project to call a connection or pool. Subscriptions forward webhooks from a connection to your URL."}
	for _, pr := range ps {
		if !perm.seesProject(pr.ID) {
			continue
		}
		row := viewmodel.AdminRow{Cells: []string{"Project", pr.ID, pr.Name, "-", strconv.FormatBool(pr.Enabled)}}
		if perm.Super || perm.AdminOf[pr.ID] {
			row.Actions = []viewmodel.Action{{Label: "Rotate project token", URL: "/admin/projects/" + pr.ID + "/rotate-token", Kind: "secondary"}}
		}
		p.Rows = append(p.Rows, row)
	}
	bs, _ := a.Store.Ent.ProjectBinding.Query().All(c.Context())
	for _, b := range bs {
		if !perm.seesProject(b.ProjectID) {
			continue
		}
		row := viewmodel.AdminRow{Cells: []string{"Outbound binding", b.ProjectID, string(b.TargetType) + ":" + b.TargetID, strings.Join(b.AllowedMethods, ","), strconv.Itoa(b.RateLimitQPS)}}
		if perm.Super || perm.AdminOf[b.ProjectID] {
			row.Actions = []viewmodel.Action{{Label: "Delete", URL: "/admin/bindings/" + b.ID.String() + "/delete", Kind: "danger"}}
		}
		p.Rows = append(p.Rows, row)
	}
	subs, _ := a.Store.Ent.WebhookSubscription.Query().All(c.Context())
	for _, s := range subs {
		if !perm.seesProject(s.ProjectID) {
			continue
		}
		slug := s.ConnectionID.String()
		if cn, err := a.Store.Ent.Connection.Get(c.Context(), s.ConnectionID); err == nil {
			slug = cn.Slug
		}
		row := viewmodel.AdminRow{Cells: []string{"Webhook subscription", s.ProjectID, slug + " → " + s.ForwardURL, strings.Join(s.EventTypes, ","), strconv.FormatBool(s.Enabled)}}
		if perm.Super || perm.AdminOf[s.ProjectID] {
			row.Actions = []viewmodel.Action{{Label: "Delete", URL: "/admin/subscriptions/" + s.ID.String() + "/delete", Kind: "danger"}}
		}
		p.Rows = append(p.Rows, row)
	}
	ctx := c.Context()
	if perm.Super {
		p.Forms = append(p.Forms, viewmodel.FormBlock{Title: "New project", Action: "/admin/projects", Fields: []viewmodel.Field{
			{Name: "id", Label: "Project ID", Required: true, Placeholder: "project_a"},
			{Name: "name", Label: "Name", Required: true},
		}})
	}
	if perm.Super || len(perm.AdminOf) > 0 {
		allow := perm.AdminOf
		if perm.Super {
			allow = nil
		}
		p.Forms = append(p.Forms,
			viewmodel.FormBlock{Title: "Add outbound binding", Action: "/admin/bindings", Fields: []viewmodel.Field{
				h.projectSelectField(ctx, "project_id", "Project", "", true, allow),
				{Name: "target_type", Label: "Target type", Type: "select", Required: true, Options: []string{"connection", "pool"}, Value: "connection"},
				h.bindingTargetSelectField(ctx),
				{Name: "allowed_methods", Label: "Allowed methods (comma-separated)", Placeholder: "GET, POST"},
				{Name: "rate_limit_qps", Label: "QPS (0 = unlimited)", Type: "number", Value: "0"},
			}},
			viewmodel.FormBlock{Title: "Add webhook subscription", Action: "/admin/subscriptions", Fields: []viewmodel.Field{
				h.projectSelectField(ctx, "project_id", "Project", "", true, allow),
				h.connectionSelectField(ctx, "connection_slug", "Connection", true),
				{Name: "forward_url", Label: "Forward URL", Required: true, Placeholder: "https://example.com/hooks"},
				{Name: "event_types", Label: "Event types (comma-separated)", Placeholder: "*"},
			}},
		)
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
		return back(c, "/admin/projects", "err", "Save failed: "+err.Error())
	}
	h.auditOp(c, "project_create")
	return Render(c, 200, admin.Secret(viewmodel.SecretNotice{Page: page(a, c, "Project created", "projects"), Title: "Project " + id + " credentials",
		Items: map[string]string{"X-Project-Token": tok, "Webhook signing secret": whsec}, Back: "/admin/projects"}))
}

func (h *Admin) ProjectRotateToken(c fiber.Ctx) error {
	a := h.App
	id := c.Params("id")
	tok, _ := authn.RandomSecret(32)
	if err := a.Store.Ent.Project.UpdateOneID(id).SetAPITokenHash(authn.HashTokenSHA256(tok)).Exec(c.Context()); err != nil {
		return back(c, "/admin/projects", "err", "Project not found")
	}
	h.auditOp(c, "project_rotate_token")
	return Render(c, 200, admin.Secret(viewmodel.SecretNotice{Page: page(a, c, "Token rotated", "projects"), Title: "Project " + id + " new token",
		Items: map[string]string{"X-Project-Token": tok}, Back: "/admin/projects"}))
}

func (h *Admin) BindingCreate(c fiber.Ctx) error {
	a := h.App
	projectID := strings.TrimSpace(c.FormValue("project_id"))
	if err := h.requireProject(c.Context(), projectID, true); err != nil {
		return back(c, "/admin/projects", "err", err.Error())
	}
	tt := projectbinding.TargetType(c.FormValue("target_type"))
	if tt != projectbinding.TargetTypeConnection && tt != projectbinding.TargetTypePool {
		return back(c, "/admin/projects", "err", "Invalid target type")
	}
	targetID := strings.TrimSpace(c.FormValue("target_id"))
	if targetID == "" {
		return back(c, "/admin/projects", "err", "Target slug is required")
	}
	_, err := a.Store.Ent.ProjectBinding.Create().SetProjectID(projectID).
		SetTargetType(tt).SetTargetID(targetID).
		SetAllowedMethods(splitList(strings.ToUpper(c.FormValue("allowed_methods")))).SetRateLimitQPS(atoi(c.FormValue("rate_limit_qps"), 0)).Save(c.Context())
	if err != nil {
		return back(c, "/admin/projects", "err", "Save failed: "+err.Error())
	}
	h.auditOp(c, "binding_create")
	return back(c, "/admin/projects", "ok", "Binding added")
}

func (h *Admin) BindingDelete(c fiber.Ctx) error {
	if id, err := uuid.Parse(c.Params("id")); err == nil {
		_ = h.App.Store.Ent.ProjectBinding.DeleteOneID(id).Exec(c.Context())
	}
	return back(c, "/admin/projects", "ok", "Deleted")
}

func (h *Admin) SubscriptionCreate(c fiber.Ctx) error {
	a := h.App
	projectID := strings.TrimSpace(c.FormValue("project_id"))
	if err := h.requireProject(c.Context(), projectID, true); err != nil {
		return back(c, "/admin/projects", "err", err.Error())
	}
	cn, err := a.Store.Ent.Connection.Query().Where(connection.SlugEQ(strings.TrimSpace(c.FormValue("connection_slug")))).Only(c.Context())
	if err != nil {
		return back(c, "/admin/projects", "err", "Connection not found")
	}
	_, err = a.Store.Ent.WebhookSubscription.Create().SetProjectID(projectID).SetConnectionID(cn.ID).
		SetForwardURL(strings.TrimSpace(c.FormValue("forward_url"))).SetEventTypes(splitList(c.FormValue("event_types"))).Save(c.Context())
	if err != nil {
		return back(c, "/admin/projects", "err", "Save failed: "+err.Error())
	}
	h.auditOp(c, "subscription_create")
	return back(c, "/admin/projects", "ok", "Subscription added")
}

func (h *Admin) SubscriptionDelete(c fiber.Ctx) error {
	if id, err := uuid.Parse(c.Params("id")); err == nil {
		_ = h.App.Store.Ent.WebhookSubscription.DeleteOneID(id).Exec(c.Context())
	}
	return back(c, "/admin/projects", "ok", "Deleted")
}

// ---------- Users & Groups ----------

func (h *Admin) Users(c fiber.Ctx) error {
	a := h.App
	us, err := a.Store.Ent.User.Query().WithGroups().Order(entuser.ByUsername()).All(c.Context())
	if err != nil {
		return err
	}
	p := viewmodel.ResourcePage{Page: page(a, c, "Users and Groups", "users"),
		Columns: []string{"Username", "Email", "Scope", "Status", "MFA", "Groups"}}
	for _, u := range us {
		p.Rows = append(p.Rows, viewmodel.AdminRow{
			Cells: []string{u.Username, u.Email, string(u.UserScope), string(u.Status), strconv.FormatBool(u.MfaEnabled), strings.Join(store.GroupSlugs(u), ", ")},
			Links: []viewmodel.LinkAction{{Label: "Edit", URL: "/admin/users/" + u.ID.String() + "/edit"}},
			Actions: []viewmodel.Action{
				{Label: "Force logout", URL: "/admin/users/" + u.ID.String() + "/kick", Kind: "secondary"},
				{Label: "Disable", URL: "/admin/users/" + u.ID.String() + "/disable", Kind: "danger"},
				{Label: "Enable", URL: "/admin/users/" + u.ID.String() + "/enable", Kind: "secondary"},
				{Label: "Delete", URL: "/admin/users/" + u.ID.String() + "/delete", Kind: "danger"},
			},
		})
	}
	gs, _ := a.Store.Ent.Group.Query().Order(group.BySlug()).All(c.Context())
	for _, g := range gs {
		pid := ""
		if g.ProjectID != nil {
			pid = *g.ProjectID
		}
		grow := viewmodel.AdminRow{Cells: []string{"[Group] " + g.Slug, g.DisplayName, pid, "", "", ""},
			Links: []viewmodel.LinkAction{{Label: "Edit", URL: "/admin/groups/" + g.ID.String() + "/edit"}}}
		if g.Slug != "super_admins" && g.Slug != "security_auditors" {
			grow.Actions = []viewmodel.Action{{Label: "Delete", URL: "/admin/groups/" + g.ID.String() + "/delete", Kind: "danger"}}
		}
		p.Rows = append(p.Rows, grow)
	}
	p.CreateURL = "/admin/users"
	p.Fields = []viewmodel.Field{
		{Name: "username", Label: "Username", Required: true},
		{Name: "email", Label: "Email", Required: true},
		{Name: "display_name", Label: "Display name"},
		{Name: "password", Label: "Initial password (at least 12 characters; leave empty to generate automatically)", Type: "password"},
		{Name: "user_scope", Label: "User scope", Type: "select", Options: []string{"staff", "external"}},
		h.groupsMultiselectField(c.Context(), nil),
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
		return back(c, "/admin/users", "err", "Password must be at least 12 characters")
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
	for _, g := range splitForm(c, "groups") {
		if err := a.IAM.EnsureGroups(c.Context(), g); err != nil {
			return err
		}
		gr, err := a.Store.Ent.Group.Query().Where(group.SlugEQ(g)).Only(c.Context())
		if err != nil {
			return back(c, "/admin/users", "err", "Unknown group: "+g)
		}
		cr.AddGroups(gr)
	}
	u, err := cr.Save(c.Context())
	if err != nil {
		return back(c, "/admin/users", "err", "Save failed: "+err.Error())
	}
	h.auditOp(c, "user_create")
	if generated {
		return Render(c, 200, admin.Secret(viewmodel.SecretNotice{Page: page(a, c, "User created", "users"), Title: "Initial password for user " + u.Username,
			Items: map[string]string{"Initial password": pw}, Back: "/admin/users"}))
	}
	return back(c, "/admin/users", "ok", "Created")
}

func (h *Admin) UserKick(c fiber.Ctx) error {
	n, _ := h.App.RevokeAllSessions(c.Context(), c.Params("id"), "admin_kick")
	h.auditOp(c, "user_kick")
	return back(c, "/admin/users", "ok", "Forced logout of "+strconv.Itoa(n)+" sessions")
}

func (h *Admin) UserDisable(c fiber.Ctx) error {
	id, err := uuid.Parse(c.Params("id"))
	if err == nil {
		_ = h.App.Store.Ent.User.UpdateOneID(id).SetStatus(entuser.StatusDisabled).Exec(c.Context())
		_, _ = h.App.RevokeAllSessions(c.Context(), id.String(), "admin_disable") // all sessions become invalid immediately after disable
	}
	h.auditOp(c, "user_disable")
	return back(c, "/admin/users", "ok", "Disabled")
}

func (h *Admin) UserEnable(c fiber.Ctx) error {
	if id, err := uuid.Parse(c.Params("id")); err == nil {
		_ = h.App.Store.Ent.User.UpdateOneID(id).SetStatus(entuser.StatusActive).Exec(c.Context())
	}
	h.auditOp(c, "user_enable")
	return back(c, "/admin/users", "ok", "Enabled")
}

func (h *Admin) GroupCreate(c fiber.Ctx) error {
	pid := strings.TrimSpace(c.FormValue("project_id"))
	if err := h.requireProject(c.Context(), pid, false); err != nil {
		return back(c, "/admin/users", "err", err.Error())
	}
	cr := h.App.Store.Ent.Group.Create().SetSlug(strings.TrimSpace(c.FormValue("slug"))).SetDisplayName(c.FormValue("display_name"))
	if pid != "" {
		cr.SetProjectID(pid)
	}
	if _, err := cr.Save(c.Context()); err != nil {
		return back(c, "/admin/users", "err", "Save failed: "+err.Error())
	}
	h.auditOp(c, "group_create")
	return back(c, "/admin/users", "ok", "Group created")
}
