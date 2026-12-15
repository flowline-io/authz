package server

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gofiber/fiber/v3"

	"authz/internal/ent"
	"authz/internal/ent/auditlog"
	"authz/internal/ent/connection"
	"authz/internal/ent/project"
	"authz/internal/ent/provider"
	"authz/internal/ent/webhookevent"
	"authz/internal/store"
	"authz/internal/views/admin"
	"authz/internal/views/viewmodel"
	"authz/pkg/connector"
	"authz/pkg/iam/session"
)

type Admin struct {
	App   *App
	Proxy *Proxy
}

func NewAdmin(a *App) *Admin { return &Admin{App: a, Proxy: NewProxy(a)} }

func ft(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func ftp(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return ft(*t)
}

func (h *Admin) auditOp(c fiber.Ctx, action string) {
	s := sess(c)
	e := store.AuditEntry{ActionType: "admin_op", Action: action, StatusCode: 200}
	if s != nil {
		e.ActorUserID, e.ActorUsername, e.AuthLevel = s.UserID, s.Username, s.AuthenticationLevel.String()
	}
	if ip, ok := c.Locals("ac.client_ip").(string); ok {
		e.ClientIP = ip
	}
	h.App.Audit.Write(e)
}

func back(c fiber.Ctx, path, key, msg string) error {
	return c.Redirect().To(path + "?" + key + "=" + url.QueryEscape(msg))
}

func atoi(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return n
}

func checked(c fiber.Ctx, name string) bool { return c.FormValue(name) == "1" }

// superAdmin reports whether the user is a super admin.
func superAdmin(s *session.SessionState) bool { return s != nil && s.InGroup("super_admins") }

// allowedProjects returns projects the user may manage; nil means all.
func allowedProjects(s *session.SessionState) map[string]bool {
	if s == nil {
		return map[string]bool{}
	}
	if s.InGroup("super_admins") || s.InGroup("security_auditors") {
		return nil
	}
	out := map[string]bool{}
	for _, g := range s.Groups {
		if strings.HasPrefix(g, "project_") {
			p := strings.TrimSuffix(strings.TrimSuffix(g, "_admins"), "_devs")
			out[p] = true
		}
	}
	return out
}

// ---------- Dashboard ----------

func (h *Admin) Dashboard(c fiber.Ctx) error {
	a := h.App
	ctx := c.Context()
	total, _ := a.Store.Ent.Connection.Query().Count(ctx)
	active, _ := a.Store.Ent.Connection.Query().Where(connection.StatusEQ(connection.StatusActive)).Count(ctx)
	failed, _ := a.Store.Ent.Connection.Query().Where(connection.StatusEQ(connection.StatusRefreshFailed)).Count(ctx)
	users, _ := a.Store.Ent.User.Query().Count(ctx)
	dead, _ := a.Store.Ent.WebhookEvent.Query().Where(webhookevent.DeliveryStatusEQ(webhookevent.DeliveryStatusDead)).Count(ctx)
	d := viewmodel.DashboardData{Page: page(a, c, "Dashboard", "dashboard")}
	perm := h.perm(c)
	d.Stats = []viewmodel.Stat{
		{Label: "Total connections", Value: strconv.Itoa(total)},
		{Label: "Active connections", Value: strconv.Itoa(active)},
		{Label: "Refresh failed", Value: strconv.Itoa(failed)},
		{Label: "Users", Value: strconv.Itoa(users)},
	}
	// Per-project request and 429 counters for every project the viewer may see.
	projects, _ := a.Store.Ent.Project.Query().Order(ent.Asc(project.FieldID)).All(ctx)
	for _, pr := range projects {
		if !perm.seesProject(pr.ID) {
			continue
		}
		d.Stats = append(d.Stats,
			viewmodel.Stat{Label: pr.ID + " requests this hour", Value: strconv.FormatInt(a.Store.Redis.GetStat(ctx, "qps:"+pr.ID), 10)},
			viewmodel.Stat{Label: pr.ID + " 429s this hour", Value: strconv.FormatInt(a.Store.Redis.GetStat(ctx, "429:"+pr.ID), 10)},
		)
	}
	d.Stats = append(d.Stats, viewmodel.Stat{Label: "Dead-letter webhooks", Value: strconv.Itoa(dead)})
	rows, _ := a.Store.Ent.Connection.Query().Where(connection.StatusEQ(connection.StatusRefreshFailed)).Limit(20).All(ctx)
	for _, r := range rows {
		d.FailedConns = append(d.FailedConns, viewmodel.Row{Cells: []string{r.Slug, r.ProviderID, string(r.Status), r.LastError}})
	}
	// Recent risk-control blocks: blocked or challenged authentication requests and failed/locked logins,
	// taken from the audit log rather than from the notification feed.
	risks, _ := a.Store.Ent.AuditLog.Query().Where(
		auditlog.Or(
			auditlog.And(auditlog.ActionTypeEQ(auditlog.ActionTypeAuth), auditlog.StatusCodeIn(401, 403, 429)),
			auditlog.And(auditlog.ActionTypeEQ(auditlog.ActionTypeOidc), auditlog.StatusCodeIn(401, 403)),
			auditlog.ActionHasPrefix("admin_denied"),
		),
	).Order(ent.Desc(auditlog.FieldCreatedAt)).Limit(20).All(ctx)
	for _, r := range risks {
		who := r.ActorUsername
		if who == "" {
			who = "anonymous"
		}
		d.RecentNotices = append(d.RecentNotices, viewmodel.Row{Cells: []string{ft(r.CreatedAt), r.Action, who, r.ClientIP, strconv.Itoa(r.StatusCode), r.MatchedRuleID}})
	}
	return Render(c, 200, admin.Dashboard(d))
}

// ---------- Providers ----------

func (h *Admin) Providers(c fiber.Ctx) error {
	rows, err := h.App.Store.Ent.Provider.Query().All(c.Context())
	if err != nil {
		return err
	}
	p := viewmodel.ResourcePage{Page: page(h.App, c, "Provider Templates", "providers"),
		Columns: []string{"ID", "Name", "Base URL (Origin)", "Auth type", "allowed_hosts", "Streaming"},
		Note:    "base_url must be an origin only (e.g. https://api.openai.com), without a path."}
	for _, r := range rows {
		p.Rows = append(p.Rows, viewmodel.AdminRow{
			Cells:   []string{r.ID, r.Name, r.BaseURL, string(r.AuthType), strings.Join(r.AllowedHosts, ", "), strconv.FormatBool(r.StreamRequest)},
			Actions: []viewmodel.Action{{Label: "Delete", URL: "/admin/providers/" + r.ID + "/delete", Kind: "danger"}},
		})
	}
	p.CreateURL = "/admin/providers"
	p.Fields = []viewmodel.Field{
		{Name: "id", Label: "ID", Required: true, Placeholder: "github"},
		{Name: "name", Label: "Name", Required: true},
		{Name: "base_url", Label: "Base URL (Origin)", Required: true, Placeholder: "https://api.github.com"},
		{Name: "auth_type", Label: "Auth type", Type: "select", Options: []string{"oauth2", "bearer", "api_key_header", "basic"}},
		{Name: "auth_config", Label: "auth_config (JSON)", Type: "textarea", Placeholder: `{"auth_url":"...","token_url":"...","webhook_account_id_path":"$.account.id"}`},
		{Name: "allowed_hosts", Label: "allowed_hosts (comma-separated)"},
		{Name: "strip_path_prefix", Label: "strip_path_prefix (optional)"},
		{Name: "rate_limit_qps", Label: "Account-level total QPS (0 = unlimited)", Type: "number"},
		{Name: "stream_request", Label: "Stream passthrough", Type: "checkbox"},
	}
	return Render(c, 200, admin.Resource(p))
}

func (h *Admin) ProviderCreate(c fiber.Ctx) error {
	base := strings.TrimSpace(c.FormValue("base_url"))
	if err := connector.ValidateOrigin(base); err != nil {
		return back(c, "/admin/providers", "err", err.Error())
	}
	var cfg map[string]any
	if raw := strings.TrimSpace(c.FormValue("auth_config")); raw != "" {
		if err := sonic.Unmarshal([]byte(raw), &cfg); err != nil {
			return back(c, "/admin/providers", "err", "auth_config is not valid JSON")
		}
	}
	cr := h.App.Store.Ent.Provider.Create().
		SetID(strings.TrimSpace(c.FormValue("id"))).SetName(c.FormValue("name")).SetBaseURL(strings.TrimRight(base, "/")).
		SetAuthType(provider.AuthType(c.FormValue("auth_type"))).
		SetAllowedHosts(splitList(c.FormValue("allowed_hosts"))).SetStripPathPrefix(c.FormValue("strip_path_prefix")).
		SetRateLimitQPS(atoi(c.FormValue("rate_limit_qps"), 0)).SetStreamRequest(checked(c, "stream_request"))
	if cfg != nil {
		cr.SetAuthConfig(cfg)
	}
	if _, err := cr.Save(c.Context()); err != nil {
		return back(c, "/admin/providers", "err", "Save failed: "+err.Error())
	}
	h.auditOp(c, "provider_create")
	return back(c, "/admin/providers", "ok", "Created")
}
