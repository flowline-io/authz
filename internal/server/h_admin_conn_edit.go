package server

import (
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"authz/internal/ent"
	"authz/internal/ent/connection"
	"authz/internal/ent/connectionpool"
	"authz/internal/ent/connectionpoolmember"
	"authz/internal/views/admin"
	"authz/internal/views/viewmodel"
	"authz/pkg/auth"
)

// ConnectionCredentialsPage shows the credential rotation form. Existing secrets are never displayed.
func (h *Admin) ConnectionCredentialsPage(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/connections", "err", "Invalid ID")
	}
	row, err := a.Store.Ent.Connection.Get(c.Context(), id)
	if err != nil {
		return back(c, "/admin/connections", "err", "Connection not found")
	}
	d := viewmodel.EditPage{Page: page(a, c, "Rotate Credentials", "connections"), Heading: "Rotate credentials of " + row.Slug,
		Action: "/admin/connections/" + id.String() + "/credentials", Back: "/admin/connections",
		Note: "Stored credentials are never shown. Leave a field empty to keep its current value. New values are envelope-encrypted and replace the stored ones."}
	d.Fields = []viewmodel.Field{
		{Name: "api_key", Label: "New API key / static token", Type: "password"},
		{Name: "username", Label: "New Basic username"},
		{Name: "password", Label: "New Basic password", Type: "password"},
		{Name: "external_account_id", Label: "external_account_id (leave empty to keep)", Value: ""},
		{Name: "clear_oauth_tokens", Label: "Also clear stored OAuth access/refresh tokens", Type: "checkbox"},
	}
	return Render(c, 200, admin.Edit(d))
}

// ConnectionRotateCredentials overwrites static credentials of an existing connection.
func (h *Admin) ConnectionRotateCredentials(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/connections", "err", "Invalid ID")
	}
	row, err := a.Store.Ent.Connection.Get(c.Context(), id)
	if err != nil {
		return back(c, "/admin/connections", "err", "Connection not found")
	}
	creds := auth.Credentials{}
	if len(row.EncryptedCredentials) > 0 {
		if creds, err = a.Tokens.DecodeCredentials(row); err != nil {
			return back(c, "/admin/connections", "err", "Stored credentials cannot be decrypted")
		}
	}
	changed := false
	if v := c.FormValue("api_key"); v != "" {
		creds.APIKey = v
		changed = true
	}
	if v := c.FormValue("username"); v != "" {
		creds.Username = v
		changed = true
	}
	if v := c.FormValue("password"); v != "" {
		creds.Password = v
		changed = true
	}
	if checked(c, "clear_oauth_tokens") {
		creds.AccessToken, creds.RefreshToken, creds.TokenType = "", "", ""
		changed = true
	}
	if ext := strings.TrimSpace(c.FormValue("external_account_id")); ext != "" {
		if err := a.Store.Ent.Connection.UpdateOneID(id).SetExternalAccountID(ext).Exec(c.Context()); err != nil {
			return back(c, "/admin/connections", "err", "Save failed")
		}
	}
	if !changed {
		if strings.TrimSpace(c.FormValue("external_account_id")) != "" {
			h.auditOp(c, "connection_update")
			return back(c, "/admin/connections", "ok", "Updated")
		}
		return back(c, "/admin/connections/"+id.String()+"/credentials", "err", "Nothing to rotate: enter at least one new credential")
	}
	if err := a.Tokens.SetCredentials(c.Context(), id, creds); err != nil {
		return back(c, "/admin/connections", "err", "Rotation failed")
	}
	_ = a.Store.Redis.DeleteToken(c.Context(), id.String())
	if row.Status == connection.StatusRefreshFailed || row.Status == connection.StatusExpired {
		_ = a.Store.Ent.Connection.UpdateOneID(id).SetStatus(connection.StatusActive).SetLastError("").Exec(c.Context())
	}
	h.auditOp(c, "connection_credentials_rotate")
	return back(c, "/admin/connections", "ok", "Credentials rotated")
}

// memberSpec is a parsed pool member entry "slug", "slug:weight" or "slug:weight:priority".
type memberSpec struct {
	Slug     string
	Weight   int
	Priority int
	hasPrio  bool
}

func parseMembers(s string) []memberSpec {
	var out []memberSpec
	for i, item := range splitList(s) {
		parts := strings.Split(item, ":")
		m := memberSpec{Slug: strings.TrimSpace(parts[0]), Weight: 1, Priority: i}
		if len(parts) > 1 {
			m.Weight = atoi(parts[1], 1)
		}
		if len(parts) > 2 {
			m.Priority = atoi(parts[2], i)
			m.hasPrio = true
		}
		if m.Weight < 1 {
			m.Weight = 1
		}
		if m.Weight > 100 {
			m.Weight = 100
		}
		if m.Slug != "" {
			out = append(out, m)
		}
	}
	return out
}

// savePoolMembers replaces the members of a pool. It returns slugs that were not found.
func (h *Admin) savePoolMembers(c fiber.Ctx, poolID uuid.UUID, specs []memberSpec) []string {
	a := h.App
	var missing []string
	type resolvedMember struct {
		id   uuid.UUID
		spec memberSpec
	}
	var ok []resolvedMember
	for _, m := range specs {
		cn, err := a.Store.Ent.Connection.Query().Where(connection.SlugEQ(m.Slug)).Only(c.Context())
		if err != nil {
			missing = append(missing, m.Slug)
			continue
		}
		ok = append(ok, resolvedMember{cn.ID, m})
	}
	if len(missing) > 0 {
		return missing
	}
	_, _ = a.Store.Ent.ConnectionPoolMember.Delete().Where(connectionpoolmember.PoolIDEQ(poolID)).Exec(c.Context())
	for _, r := range ok {
		_ = a.Store.Ent.ConnectionPoolMember.Create().SetPoolID(poolID).SetConnectionID(r.id).SetWeight(r.spec.Weight).SetPriority(r.spec.Priority).Exec(c.Context())
	}
	return nil
}

func (h *Admin) poolMembersText(c fiber.Ctx, poolID uuid.UUID) string {
	a := h.App
	ms, _ := a.Store.Ent.ConnectionPoolMember.Query().Where(connectionpoolmember.PoolIDEQ(poolID)).Order(ent.Asc(connectionpoolmember.FieldPriority)).All(c.Context())
	var parts []string
	for _, m := range ms {
		if cn, err := a.Store.Ent.Connection.Get(c.Context(), m.ConnectionID); err == nil {
			parts = append(parts, cn.Slug+":"+strconv.Itoa(m.Weight)+":"+strconv.Itoa(m.Priority))
		}
	}
	return strings.Join(parts, ", ")
}

// PoolEditPage shows pool settings and member weights.
func (h *Admin) PoolEditPage(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/pools", "err", "Invalid ID")
	}
	pl, err := a.Store.Ent.ConnectionPool.Get(c.Context(), id)
	if err != nil {
		return back(c, "/admin/pools", "err", "Pool not found")
	}
	d := viewmodel.EditPage{Page: page(a, c, "Edit Pool", "pools"), Heading: "Edit pool " + pl.Slug,
		Action: "/admin/pools/" + id.String() + "/members", Back: "/admin/pools",
		Note: "Members: comma-separated entries of the form slug, slug:weight or slug:weight:priority. Weight (1-100) controls how often round_robin selects the member; lower priority is tried first. Saving replaces the member list."}
	strategies := orderedOptions(string(pl.Strategy), []string{"round_robin", "failover"})
	d.Fields = []viewmodel.Field{
		{Name: "strategy", Label: "Policy", Type: "select", Options: strategies},
		{Name: "enabled", Label: "Enabled", Type: "checkbox", Value: boolStr(pl.Enabled)},
		{Name: "members", Label: "Members", Value: h.poolMembersText(c, id)},
	}
	return Render(c, 200, admin.Edit(d))
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return ""
}

// PoolUpdateMembers updates pool strategy and member weights.
func (h *Admin) PoolUpdateMembers(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/pools", "err", "Invalid ID")
	}
	if _, err := a.Store.Ent.ConnectionPool.Get(c.Context(), id); err != nil {
		return back(c, "/admin/pools", "err", "Pool not found")
	}
	specs := parseMembers(c.FormValue("members"))
	// Validate before changing anything.
	for _, m := range specs {
		if _, err := a.Store.Ent.Connection.Query().Where(connection.SlugEQ(m.Slug)).Only(c.Context()); err != nil {
			return back(c, "/admin/pools/"+id.String()+"/edit", "err", "Connection not found: "+m.Slug)
		}
	}
	up := a.Store.Ent.ConnectionPool.UpdateOneID(id).SetEnabled(checked(c, "enabled"))
	if st := c.FormValue("strategy"); st == "round_robin" || st == "failover" {
		up.SetStrategy(connectionpool.Strategy(st))
	}
	if err := up.Exec(c.Context()); err != nil {
		return back(c, "/admin/pools", "err", "Save failed")
	}
	h.savePoolMembers(c, id, specs)
	h.auditOp(c, "pool_update")
	return back(c, "/admin/pools", "ok", "Pool updated")
}
