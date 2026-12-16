package server

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bytedance/sonic"
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"authz/internal/ent"
	"authz/internal/ent/accessrule"
	"authz/internal/ent/auditlog"
	"authz/internal/ent/connection"
	"authz/internal/ent/oidcclient"
	"authz/internal/ent/projectbinding"
	"authz/internal/ent/signingkey"
	"authz/internal/ent/webhookevent"
	"authz/internal/store"
	"authz/internal/views/admin"
	"authz/internal/views/viewmodel"
	"authz/pkg/event"
	"authz/pkg/httpx"
	"authz/pkg/iam/access"
	"authz/pkg/iam/authn"
	"authz/pkg/iam/session"
	"authz/pkg/redact"
	"authz/pkg/webhook"
)

// ---------- Access rules ----------

func (h *Admin) Rules(c fiber.Ctx) error {
	a := h.App
	rows, err := a.Store.Ent.AccessRule.Query().Order(ent.Asc(accessrule.FieldPriority)).All(c.Context())
	if err != nil {
		return err
	}
	d := viewmodel.RulesData{SimURL: "/admin/rules/simulate"}
	d.ResourcePage = viewmodel.ResourcePage{Page: page(a, c, "Access Control Rules", "rules"),
		Columns: []string{"Priority", "Enabled", "Description", "domains", "resources", "methods", "networks", "subjects", "Policy"}}
	for _, r := range rows {
		toggle := "Disable"
		if !r.Enabled {
			toggle = "Enable"
		}
		d.Rows = append(d.Rows, viewmodel.AdminRow{
			Cells: []string{strconv.Itoa(r.Priority), strconv.FormatBool(r.Enabled), r.Description, strings.Join(r.Domains, ", "), strings.Join(r.Resources, ", "),
				strings.Join(r.Methods, ", "), strings.Join(r.Networks, ", "), strings.Join(r.Subjects, ", "), string(r.Policy)},
			ID:    r.ID.String(),
			Links: []viewmodel.LinkAction{{Label: "Edit", URL: "/admin/rules/" + r.ID.String() + "/edit"}},
			Actions: []viewmodel.Action{
				{Label: "Move up", URL: "/admin/rules/" + r.ID.String() + "/up", Kind: "secondary"},
				{Label: "Move down", URL: "/admin/rules/" + r.ID.String() + "/down", Kind: "secondary"},
				{Label: toggle, URL: "/admin/rules/" + r.ID.String() + "/toggle", Kind: "secondary"},
				{Label: "Delete", URL: "/admin/rules/" + r.ID.String() + "/delete", Kind: "danger"},
			},
		})
	}
	d.CreateURL = "/admin/rules"
	d.CreateText = "New rule"
	d.Fields = []viewmodel.Field{
		{Name: "priority", Label: "Priority (lower values match first)", Type: "number", Value: "100"},
		{Name: "description", Label: "Description"},
		{Name: "domains", Label: "domains (supports * wildcard)"},
		{Name: "resources", Label: "resources (URI path regex)", Placeholder: "^/admin/.*"},
		{Name: "methods", Label: "methods"},
		{Name: "networks", Label: "networks (CIDR)"},
		{Name: "subjects", Label: "subjects", Placeholder: "group:project_a_admins, user:alice"},
		{Name: "policy", Label: "Policy", Type: "select", Options: []string{"two_factor", "one_factor", "bypass", "deny"}},
		{Name: "allow_header_authorization", Label: "Allow stateless 1FA via Basic header", Type: "checkbox"},
		{Name: "enabled", Label: "Enabled", Type: "checkbox", Value: "1"},
	}
	return Render(c, 200, admin.Rules(d))
}

func (h *Admin) RuleCreate(c fiber.Ctx) error {
	a := h.App
	rule := access.Rule{Resources: splitList(c.FormValue("resources")), Networks: splitList(c.FormValue("networks"))}
	if _, err := access.Compile([]access.Rule{{Enabled: true, Resources: rule.Resources, Networks: rule.Networks}}); err != nil {
		return back(c, "/admin/rules", "err", err.Error())
	}
	_, err := a.Store.Ent.AccessRule.Create().SetPriority(atoi(c.FormValue("priority"), 100)).SetDescription(c.FormValue("description")).
		SetDomains(splitList(c.FormValue("domains"))).SetResources(rule.Resources).SetMethods(splitList(strings.ToUpper(c.FormValue("methods")))).
		SetNetworks(rule.Networks).SetSubjects(splitList(c.FormValue("subjects"))).SetPolicy(accessrule.Policy(c.FormValue("policy"))).
		SetAllowHeaderAuthorization(checked(c, "allow_header_authorization")).SetEnabled(checked(c, "enabled")).Save(c.Context())
	if err != nil {
		return back(c, "/admin/rules", "err", "Save failed: "+err.Error())
	}
	_ = a.ReloadRules(c.Context())
	h.auditOp(c, "rule_create")
	return back(c, "/admin/rules", "ok", "Created")
}

func (h *Admin) RuleAction(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/rules", "err", "Invalid ID")
	}
	switch c.Params("op") {
	case "delete":
		_ = a.Store.Ent.AccessRule.DeleteOneID(id).Exec(c.Context())
	case "toggle":
		if r, err := a.Store.Ent.AccessRule.Get(c.Context(), id); err == nil {
			_ = a.Store.Ent.AccessRule.UpdateOneID(id).SetEnabled(!r.Enabled).Exec(c.Context())
		}
	case "up", "down":
		if r, err := a.Store.Ent.AccessRule.Get(c.Context(), id); err == nil {
			delta := -1
			if c.Params("op") == "down" {
				delta = 1
			}
			_ = a.Store.Ent.AccessRule.UpdateOneID(id).SetPriority(r.Priority + delta).Exec(c.Context())
		}
	}
	_ = a.ReloadRules(c.Context())
	h.auditOp(c, "rule_"+c.Params("op"))
	return back(c, "/admin/rules", "ok", "Updated")
}

// RuleSimulate is the policy simulation tester.
func (h *Admin) RuleSimulate(c fiber.Ctx) error {
	a := h.App
	req, err := access.RequestFromURL(c.FormValue("url"), c.FormValue("method"), c.FormValue("ip"))
	if err != nil {
		return Render(c, 200, admin.SimFragment(viewmodel.SimResult{Decision: "invalid url"}))
	}
	var s *session.SessionState
	if un := strings.TrimSpace(c.FormValue("username")); un != "" {
		if u, err := a.IAM.FindUser(c.Context(), un); err == nil {
			s = &session.SessionState{UserID: u.ID.String(), Username: u.Username, UserScope: string(u.UserScope), Groups: store.GroupSlugs(u), AuthenticationLevel: session.LevelOneFactor}
			if c.FormValue("level") == "2" {
				s.AuthenticationLevel = session.LevelTwoFactor
			}
		}
	}
	res := a.Rules.Evaluate(req, s)
	return Render(c, 200, admin.SimFragment(viewmodel.SimResult{Decision: res.Decision.String(), Policy: string(res.Policy), RuleID: res.RuleID}))
}

// ---------- OIDC clients ----------

func (h *Admin) OIDCClients(c fiber.Ctx) error {
	a := h.App
	rows, err := a.Store.Ent.OIDCClient.Query().Order(oidcclient.ByClientID()).All(c.Context())
	if err != nil {
		return err
	}
	p := viewmodel.ResourcePage{Page: page(a, c, "OIDC Clients", "oidc"),
		Columns: []string{"Client ID", "Project", "Type", "redirect_uris", "Policy", "PKCE", "Enabled"}}
	for _, r := range rows {
		p.Rows = append(p.Rows, viewmodel.AdminRow{
			Cells:   []string{r.ClientID, r.ProjectID, string(r.ClientType), strings.Join(r.RedirectUris, ", "), string(r.AuthorizationPolicy), strconv.FormatBool(r.RequirePkce), strconv.FormatBool(r.Enabled)},
			Actions: []viewmodel.Action{{Label: "Delete", URL: "/admin/oidc-clients/" + r.ID.String() + "/delete", Kind: "danger"}},
		})
	}
	keys, _ := a.Store.Ent.SigningKey.Query().Order(ent.Desc(signingkey.FieldCreatedAt)).All(c.Context())
	for _, k := range keys {
		p.Rows = append(p.Rows, viewmodel.AdminRow{Cells: []string{"[Signing key] " + k.ID, string(k.Algorithm), string(k.Status), ftp(k.ExpiresAt), "", "", ""}})
	}
	p.Extra = []viewmodel.Action{{Label: "Rotate OIDC signing keys", URL: "/admin/oidc-clients/rotate-keys"}}
	p.CreateURL = "/admin/oidc-clients"
	p.Fields = []viewmodel.Field{
		{Name: "client_id", Label: "Client ID", Required: true},
		{Name: "name", Label: "Name"},
		h.projectSelectField(c.Context(), "project_id", "Project", "", false, nil),
		{Name: "client_type", Label: "Type", Type: "select", Options: []string{"confidential", "public"}},
		{Name: "redirect_uris", Label: "redirect_uris (comma-separated, exact match)", Required: true},
		{Name: "scopes", Label: "scopes", Value: "openid, profile, email, groups"},
		{Name: "authorization_policy", Label: "Authorization policy", Type: "select", Options: []string{"one_factor", "two_factor"}},
		{Name: "consent_mode", Label: "Consent", Type: "select", Options: []string{"implicit", "explicit"}},
	}
	return Render(c, 200, admin.Resource(p))
}

func (h *Admin) OIDCClientCreate(c fiber.Ctx) error {
	a := h.App
	projectID := strings.TrimSpace(c.FormValue("project_id"))
	if err := h.requireProject(c.Context(), projectID, false); err != nil {
		return back(c, "/admin/oidc-clients", "err", err.Error())
	}
	id := uuid.New()
	ctype := oidcclient.ClientTypeConfidential
	if c.FormValue("client_type") == "public" {
		ctype = oidcclient.ClientTypePublic
	}
	policy := oidcclient.AuthorizationPolicyOneFactor
	if c.FormValue("authorization_policy") == "two_factor" {
		policy = oidcclient.AuthorizationPolicyTwoFactor
	}
	consent := oidcclient.ConsentModeImplicit
	if c.FormValue("consent_mode") == "explicit" {
		consent = oidcclient.ConsentModeExplicit
	}
	secret, _ := authn.RandomSecret(32)
	cr := a.Store.Ent.OIDCClient.Create().SetID(id).SetClientID(strings.TrimSpace(c.FormValue("client_id"))).SetName(c.FormValue("name")).
		SetProjectID(projectID).SetClientType(ctype).SetRedirectUris(splitList(c.FormValue("redirect_uris"))).
		SetScopes(splitList(c.FormValue("scopes"))).SetAuthorizationPolicy(policy).SetConsentMode(consent).SetRequirePkce(true)
	if ctype == oidcclient.ClientTypeConfidential {
		env, err := a.Cipher.Seal(id.String(), []byte(secret))
		if err != nil {
			return err
		}
		cr.SetClientSecretEncrypted(env.Ciphertext).SetDekEncrypted(env.EncryptedDEK).SetKeyVersion(env.KeyVersion)
	}
	if _, err := cr.Save(c.Context()); err != nil {
		return back(c, "/admin/oidc-clients", "err", "Save failed: "+err.Error())
	}
	h.auditOp(c, "oidc_client_create")
	if ctype == oidcclient.ClientTypeConfidential {
		return Render(c, 200, admin.Secret(viewmodel.SecretNotice{Page: page(a, c, "OIDC client created", "oidc"), Title: "Client Secret",
			Items: map[string]string{"client_id": c.FormValue("client_id"), "client_secret": secret}, Back: "/admin/oidc-clients"}))
	}
	return back(c, "/admin/oidc-clients", "ok", "Created")
}

func (h *Admin) OIDCClientDelete(c fiber.Ctx) error {
	if id, err := uuid.Parse(c.Params("id")); err == nil {
		_ = h.App.Store.Ent.OIDCClient.DeleteOneID(id).Exec(c.Context())
	}
	h.auditOp(c, "oidc_client_delete")
	return back(c, "/admin/oidc-clients", "ok", "Deleted")
}

func (h *Admin) RotateKeys(c fiber.Ctx) error {
	if _, err := h.App.IAM.RotateKey(c.Context(), "EdDSA"); err != nil {
		return back(c, "/admin/oidc-clients", "err", "Rotation failed: "+err.Error())
	}
	h.auditOp(c, "oidc_key_rotate")
	return back(c, "/admin/oidc-clients", "ok", "Signing key rotated; the old key was downgraded to verify_only")
}

// ---------- Webhooks ----------

func (h *Admin) Webhooks(c fiber.Ctx) error {
	a := h.App
	rows, err := a.Store.Ent.WebhookEvent.Query().Order(ent.Desc(webhookevent.FieldCreatedAt)).Limit(200).All(c.Context())
	if err != nil {
		return err
	}
	p := viewmodel.ResourcePage{Page: page(a, c, "Webhook Events", "webhooks"),
		Columns: []string{"Time", "Event ID", "Type", "external_account_id", "Project", "Status", "Retries", "Last error"}}
	perm := h.perm(c)
	for _, r := range rows {
		if !perm.global() && !(r.ProjectID != "" && perm.MemberOf[r.ProjectID]) {
			continue
		}
		row := viewmodel.AdminRow{Cells: []string{ft(r.CreatedAt), r.EventID, r.EventType, r.ExternalAccountID, r.ProjectID, string(r.DeliveryStatus), strconv.Itoa(r.RetryCount), r.LastError}}
		if (perm.Super || (r.ProjectID != "" && perm.AdminOf[r.ProjectID])) && (r.DeliveryStatus == webhookevent.DeliveryStatusDead || r.DeliveryStatus == webhookevent.DeliveryStatusFailed) {
			row.Actions = []viewmodel.Action{{Label: "Replay", URL: "/admin/webhooks/" + r.ID.String() + "/replay"}}
		}
		p.Rows = append(p.Rows, row)
	}
	return Render(c, 200, admin.Resource(p))
}

func (h *Admin) WebhookReplay(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/webhooks", "err", "Invalid ID")
	}
	ev, err := a.Webhooks.Event(c.Context(), id)
	if err != nil {
		return back(c, "/admin/webhooks", "err", "Event not found")
	}
	msg := webhook.InboundMessage{EventID: ev.EventID, AppID: ev.AppID.String(), EventType: ev.EventType, ExternalAccountID: ev.ExternalAccountID,
		Payload: ev.Payload, ReceivedAt: time.Now().Unix(), ReplayOf: ev.ID.String(), OnlyProject: ev.ProjectID}
	if ev.ConnectionID != nil {
		msg.ConnectionID = ev.ConnectionID.String()
	}
	b, _ := sonic.Marshal(msg)
	if _, err := a.Bus.Publish(event.TopicWebhookInbound, b, map[string]string{"replay": "1"}); err != nil {
		return back(c, "/admin/webhooks", "err", "Failed to enqueue replay")
	}
	_ = a.Store.Ent.WebhookEvent.UpdateOneID(id).SetDeliveryStatus(webhookevent.DeliveryStatusPending).Exec(c.Context())
	h.auditOp(c, "webhook_replay")
	return back(c, "/admin/webhooks", "ok", "Replay submitted")
}

// ---------- Audit ----------

func (h *Admin) Audit(c fiber.Ctx) error {
	a := h.App
	f := viewmodel.AuditFilter{
		Actor: c.Query("actor"), Project: c.Query("project"), Level: c.Query("level"), Action: c.Query("action"),
		Page: atoi(c.Query("page"), 1), PageSize: viewmodel.AuditPageSize,
	}
	q := a.Store.Ent.AuditLog.Query()
	if f.Actor != "" {
		q.Where(auditlog.Or(auditlog.ActorUserIDEQ(f.Actor), auditlog.ActorUsernameEQ(f.Actor)))
	}
	if f.Project != "" {
		q.Where(auditlog.ProjectIDEQ(f.Project))
	}
	if perm := h.perm(c); !perm.global() {
		var ids []string
		for id := range perm.MemberOf {
			ids = append(ids, id)
		}
		q.Where(auditlog.ProjectIDIn(ids...))
	}
	if f.Level != "" {
		q.Where(auditlog.AuthLevelEQ(auditlog.AuthLevel(f.Level)))
	}
	if f.Action != "" {
		q.Where(auditlog.ActionTypeEQ(auditlog.ActionType(f.Action)))
	}
	total, err := q.Clone().Count(c.Context())
	if err != nil {
		return err
	}
	f.Total = total
	f.Normalize()
	rows, err := q.Order(ent.Desc(auditlog.FieldCreatedAt)).Offset((f.Page - 1) * f.PageSize).Limit(f.PageSize).All(c.Context())
	if err != nil {
		return err
	}
	var out []viewmodel.AdminRow
	for _, r := range rows {
		summary, _ := sonic.Marshal(r.RequestSummary)
		out = append(out, viewmodel.AdminRow{Cells: []string{ft(r.CreatedAt), string(r.ActionType), r.Action, r.ActorUsername, string(r.AuthLevel), r.ProjectID, r.MatchedRuleID, r.ClientIP, strconv.Itoa(r.StatusCode), strconv.FormatInt(r.LatencyMs, 10) + "ms", string(redact.Body(summary))}})
	}
	cols := []string{"Time", "Type", "Action", "Actor", "Auth level", "Project", "Matched rule", "IP", "Status code", "Duration", "Summary"}
	return Render(c, 200, admin.Audit(page(a, c, "Audit Log", "audit"), f, cols, out))
}

// ---------- Playground ----------

func (h *Admin) playgroundTargets(c fiber.Ctx) []string {
	a := h.App
	allowed := allowedProjects(sess(c))
	q := a.Store.Ent.ProjectBinding.Query()
	bs, _ := q.All(c.Context())
	seen := map[string]bool{}
	var out []string
	for _, b := range bs {
		if allowed != nil && !allowed[b.ProjectID] {
			continue
		}
		k := b.ProjectID + "|" + string(b.TargetType) + "|" + b.TargetID
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

func (h *Admin) Playground(c fiber.Ctx) error {
	return Render(c, 200, admin.Playground(viewmodel.PlaygroundData{Page: page(h.App, c, "API Playground", "playground"), Targets: h.playgroundTargets(c)}))
}

func (h *Admin) PlaygroundRun(c fiber.Ctx) error {
	d := viewmodel.PlaygroundData{Page: page(h.App, c, "API Playground", "playground"), Targets: h.playgroundTargets(c)}
	parts := strings.SplitN(c.FormValue("target"), "|", 3)
	if len(parts) != 3 {
		d.Status = "Please select a target"
		return Render(c, 200, admin.Playground(d))
	}
	// Server re-checks project ownership to prevent privilege escalation
	ok := false
	for _, t := range d.Targets {
		if t == c.FormValue("target") {
			ok = true
		}
	}
	if !ok {
		return c.Status(403).SendString("You are not allowed to debug this target")
	}
	method := strings.ToUpper(c.FormValue("method"))
	if method == "" {
		method = http.MethodGet
	}
	path, query := c.FormValue("path"), ""
	if i := strings.Index(path, "?"); i >= 0 {
		path, query = path[:i], path[i+1:]
	}
	resp, _, err := h.Proxy.Execute(c.Context(), parts[0], parts[1], parts[2], &httpx.Request{Method: method, Path: path, RawQuery: query, Header: http.Header{}, Body: []byte(c.FormValue("body"))})
	if err != nil {
		d.Status = "Error"
		d.Result = err.Error()
	} else {
		defer resp.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		d.Status = strconv.Itoa(resp.StatusCode)
		d.Result = string(redact.Body(b))
	}
	h.auditOp(c, "playground_run")
	return Render(c, 200, admin.Playground(d))
}

var _ = projectbinding.FieldID
var _ = connection.FieldID
