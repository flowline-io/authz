package server

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/bytedance/sonic"
	"github.com/gofiber/fiber/v3"

	"authz/internal/ent"
	"authz/internal/ent/provider"
	"authz/internal/views/admin"
	"authz/internal/views/viewmodel"
	"authz/pkg/connector"
)

const providerBaseURLHelp = "Origin only (e.g. https://api.openai.com) — no path, query, or fragment."

// providerSelectField is a required Provider ID dropdown loaded from Provider Templates.
func (h *Admin) providerSelectField(ctx context.Context) viewmodel.Field {
	f := viewmodel.Field{Name: "provider_id", Label: "Provider", Type: "select", Required: true}
	rows, err := h.App.Store.Ent.Provider.Query().Order(ent.Asc(provider.FieldID)).All(ctx)
	if err != nil || len(rows) == 0 {
		f.Help = "No providers yet — create one under Provider Templates."
		return f
	}
	opts := make([]string, 0, len(rows))
	for _, r := range rows {
		opts = append(opts, r.ID)
	}
	f.Options = opts
	f.Value = opts[0]
	return f
}

func (h *Admin) requireProvider(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("Provider is required")
	}
	if _, err := h.App.Store.Ent.Provider.Get(ctx, id); err != nil {
		return fmt.Errorf("Unknown provider: %s", id)
	}
	return nil
}

func providerFields(includeID bool, name, baseURL, authType, authConfig, allowedHosts, stripPrefix, qps string, stream bool) []viewmodel.Field {
	fields := make([]viewmodel.Field, 0, 9)
	if includeID {
		fields = append(fields, viewmodel.Field{Name: "id", Label: "ID", Required: true, Placeholder: "github"})
	}
	return append(fields,
		viewmodel.Field{Name: "name", Label: "Name", Required: true, Value: name},
		viewmodel.Field{Name: "base_url", Label: "Base URL (Origin)", Required: true, Placeholder: "https://api.github.com", Value: baseURL, Help: providerBaseURLHelp},
		viewmodel.Field{Name: "auth_type", Label: "Auth type", Type: "select", Options: orderedOptions(authType, []string{"oauth2", "bearer", "api_key_header", "basic"}), Value: authType},
		viewmodel.Field{Name: "auth_config", Label: "auth_config (JSON)", Type: "textarea", Placeholder: `{"auth_url":"...","token_url":"...","webhook_account_id_path":"$.account.id"}`, Value: authConfig},
		viewmodel.Field{Name: "allowed_hosts", Label: "allowed_hosts (comma-separated)", Value: allowedHosts},
		viewmodel.Field{Name: "strip_path_prefix", Label: "strip_path_prefix (optional)", Value: stripPrefix},
		viewmodel.Field{Name: "rate_limit_qps", Label: "Account-level total QPS (0 = unlimited)", Type: "number", Value: qps},
		viewmodel.Field{Name: "stream_request", Label: "Stream passthrough", Type: "checkbox", Value: boolStr(stream)},
	)
}

func providerAuthConfigJSON(cfg map[string]any) string {
	if len(cfg) == 0 {
		return ""
	}
	b, err := sonic.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return ""
	}
	return string(b)
}

// ProviderEditPage shows the provider edit form.
func (h *Admin) ProviderEditPage(c fiber.Ctx) error {
	id := c.Params("id")
	r, err := h.App.Store.Ent.Provider.Get(c.Context(), id)
	if err != nil {
		return back(c, "/admin/providers", "err", "Provider not found")
	}
	d := viewmodel.EditPage{Page: page(h.App, c, "Edit Provider", "providers"), Heading: "Edit provider " + r.ID,
		Action: "/admin/providers/" + r.ID + "/edit", Back: "/admin/providers"}
	d.Fields = providerFields(false, r.Name, r.BaseURL, string(r.AuthType), providerAuthConfigJSON(r.AuthConfig),
		strings.Join(r.AllowedHosts, ", "), r.StripPathPrefix, strconv.Itoa(r.RateLimitQPS), r.StreamRequest)
	return Render(c, 200, admin.Edit(d))
}

// ProviderUpdate saves edits to an existing provider. ID is immutable.
func (h *Admin) ProviderUpdate(c fiber.Ctx) error {
	id := c.Params("id")
	editURL := "/admin/providers/" + id + "/edit"
	if _, err := h.App.Store.Ent.Provider.Get(c.Context(), id); err != nil {
		return back(c, "/admin/providers", "err", "Provider not found")
	}
	base := strings.TrimSpace(c.FormValue("base_url"))
	if err := connector.ValidateOrigin(base); err != nil {
		return back(c, editURL, "err", err.Error())
	}
	var cfg map[string]any
	raw := strings.TrimSpace(c.FormValue("auth_config"))
	if raw != "" {
		if err := sonic.Unmarshal([]byte(raw), &cfg); err != nil {
			return back(c, editURL, "err", "auth_config is not valid JSON")
		}
	}
	up := h.App.Store.Ent.Provider.UpdateOneID(id).
		SetName(c.FormValue("name")).SetBaseURL(strings.TrimRight(base, "/")).
		SetAuthType(provider.AuthType(c.FormValue("auth_type"))).
		SetAllowedHosts(splitList(c.FormValue("allowed_hosts"))).SetStripPathPrefix(c.FormValue("strip_path_prefix")).
		SetRateLimitQPS(atoi(c.FormValue("rate_limit_qps"), 0)).SetStreamRequest(checked(c, "stream_request"))
	if raw == "" {
		up.ClearAuthConfig()
	} else {
		up.SetAuthConfig(cfg)
	}
	if err := up.Exec(c.Context()); err != nil {
		return back(c, editURL, "err", "Save failed: "+err.Error())
	}
	h.auditOp(c, "provider_update")
	return back(c, "/admin/providers", "ok", "Updated")
}
