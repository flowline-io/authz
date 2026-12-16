package server

import (
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"authz/internal/ent/group"
	entuser "authz/internal/ent/user"
	"authz/internal/store"
	"authz/internal/views/admin"
	"authz/internal/views/viewmodel"
	"authz/pkg/iam/authn"
)

func splitForm(c fiber.Ctx, name string) []string {
	var out []string
	for _, v := range splitList(c.FormValue(name)) {
		out = append(out, v)
	}
	// Also accept repeated checkbox values.
	if args := c.Request().PostArgs(); args != nil {
		vals := args.PeekMulti(name)
		if len(vals) > 1 {
			out = nil
			for _, v := range vals {
				for _, s := range splitList(string(v)) {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

// UserEditPage shows the user edit form (profile, scope, groups, optional password reset).
func (h *Admin) UserEditPage(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/users", "err", "Invalid ID")
	}
	u, err := a.IAM.GetUser(c.Context(), id)
	if err != nil {
		return back(c, "/admin/users", "err", "User not found")
	}
	d := viewmodel.EditPage{Page: page(a, c, "Edit User", "users"), Heading: "Edit user " + u.Username,
		Action: "/admin/users/" + id.String() + "/edit", Back: "/admin/users",
		Note: "Changing group membership takes effect on the user's existing sessions immediately."}
	d.Fields = []viewmodel.Field{
		{Name: "email", Label: "Email", Value: u.Email, Required: true},
		{Name: "display_name", Label: "Display name", Value: u.DisplayName},
		{Name: "user_scope", Label: "User scope", Type: "select", Options: orderedOptions(string(u.UserScope), []string{"staff", "external"})},
		{Name: "status", Label: "Status", Type: "select", Options: orderedOptions(string(u.Status), []string{"active", "locked", "disabled"})},
		h.groupsMultiselectField(c.Context(), store.GroupSlugs(u)),
		{Name: "password", Label: "New password (optional, at least 12 characters; forces a change at next login)", Type: "password"},
	}
	return Render(c, 200, admin.Edit(d))
}

// orderedOptions puts the current value first so the select shows it as selected.
func orderedOptions(cur string, all []string) []string {
	out := []string{cur}
	for _, o := range all {
		if o != cur {
			out = append(out, o)
		}
	}
	return out
}

// UserUpdate applies user edits.
func (h *Admin) UserUpdate(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/users", "err", "Invalid ID")
	}
	u, err := a.IAM.GetUser(c.Context(), id)
	if err != nil {
		return back(c, "/admin/users", "err", "User not found")
	}
	email := strings.TrimSpace(c.FormValue("email"))
	if email == "" || !strings.Contains(email, "@") {
		return back(c, "/admin/users/"+id.String()+"/edit", "err", "A valid email is required")
	}
	scope := entuser.UserScopeExternal
	if c.FormValue("user_scope") == "staff" {
		scope = entuser.UserScopeStaff
	}
	status := entuser.Status(c.FormValue("status"))
	switch status {
	case entuser.StatusActive, entuser.StatusLocked, entuser.StatusDisabled:
	default:
		status = u.Status
	}
	groups := splitForm(c, "groups")
	self := sess(c) != nil && sess(c).UserID == id.String()
	if self && (scope != entuser.UserScopeStaff || status != entuser.StatusActive) {
		return back(c, "/admin/users/"+id.String()+"/edit", "err", "You cannot change your own scope or status")
	}
	if self && contains(store.GroupSlugs(u), "super_admins") && !contains(groups, "super_admins") {
		return back(c, "/admin/users/"+id.String()+"/edit", "err", "You cannot remove yourself from super_admins")
	}
	pw := c.FormValue("password")
	if pw != "" && len(pw) < 12 {
		return back(c, "/admin/users/"+id.String()+"/edit", "err", "Password must be at least 12 characters")
	}
	up := a.Store.Ent.User.UpdateOneID(id).SetEmail(email).SetDisplayName(c.FormValue("display_name")).SetUserScope(scope).SetStatus(status).ClearGroups()
	for _, g := range groups {
		if err := a.IAM.EnsureGroups(c.Context(), g); err != nil {
			return err
		}
		gr, err := a.Store.Ent.Group.Query().Where(group.SlugEQ(g)).Only(c.Context())
		if err != nil {
			return back(c, "/admin/users/"+id.String()+"/edit", "err", "Unknown group: "+g)
		}
		up.AddGroups(gr)
	}
	if pw != "" {
		hash, err := authn.HashPassword(pw)
		if err != nil {
			return err
		}
		up.SetPasswordHash(hash).SetMustChangePassword(!self)
	}
	if err := up.Exec(c.Context()); err != nil {
		return back(c, "/admin/users/"+id.String()+"/edit", "err", "Save failed: "+err.Error())
	}
	if status != entuser.StatusActive || pw != "" {
		_, _ = a.RevokeAllSessions(c.Context(), id.String(), "admin_user_update")
	}
	h.auditOp(c, "user_update")
	return back(c, "/admin/users", "ok", "User updated")
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// UserDelete deletes a user and revokes all of the user's sessions.
func (h *Admin) UserDelete(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/users", "err", "Invalid ID")
	}
	if s := sess(c); s != nil && s.UserID == id.String() {
		return back(c, "/admin/users", "err", "You cannot delete your own account")
	}
	if err := a.Store.Ent.User.DeleteOneID(id).Exec(c.Context()); err != nil {
		return back(c, "/admin/users", "err", "Delete failed")
	}
	_, _ = a.RevokeAllSessions(c.Context(), id.String(), "admin_user_delete")
	h.auditOp(c, "user_delete")
	return back(c, "/admin/users", "ok", "User deleted")
}

// GroupEditPage shows the group edit form.
func (h *Admin) GroupEditPage(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/users", "err", "Invalid ID")
	}
	g, err := a.Store.Ent.Group.Get(c.Context(), id)
	if err != nil {
		return back(c, "/admin/users", "err", "Group not found")
	}
	pid := ""
	if g.ProjectID != nil {
		pid = *g.ProjectID
	}
	d := viewmodel.EditPage{Page: page(a, c, "Edit Group", "users"), Heading: "Edit group " + g.Slug,
		Action: "/admin/groups/" + id.String() + "/edit", Back: "/admin/users"}
	d.Fields = []viewmodel.Field{
		{Name: "slug", Label: "Slug", Value: g.Slug, Required: true},
		{Name: "display_name", Label: "Display name", Value: g.DisplayName},
		h.projectSelectField(c.Context(), "project_id", "Project scope", pid, false, nil),
	}
	if g.Slug == "super_admins" || g.Slug == "security_auditors" {
		d.Note = "Built-in group: the slug cannot be changed."
		d.Fields[0] = viewmodel.Field{Name: "slug_ro", Label: "Slug (built-in, read-only)", Value: g.Slug}
	}
	return Render(c, 200, admin.Edit(d))
}

// GroupUpdate updates a group.
func (h *Admin) GroupUpdate(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/users", "err", "Invalid ID")
	}
	g, err := a.Store.Ent.Group.Get(c.Context(), id)
	if err != nil {
		return back(c, "/admin/users", "err", "Group not found")
	}
	pid := strings.TrimSpace(c.FormValue("project_id"))
	if err := h.requireProject(c.Context(), pid, false); err != nil {
		return back(c, "/admin/users/"+id.String()+"/edit", "err", err.Error())
	}
	up := a.Store.Ent.Group.UpdateOneID(id).SetDisplayName(c.FormValue("display_name"))
	if slug := strings.TrimSpace(c.FormValue("slug")); slug != "" && slug != g.Slug {
		if g.Slug == "super_admins" || g.Slug == "security_auditors" {
			return back(c, "/admin/users", "err", "Built-in groups cannot be renamed")
		}
		up.SetSlug(slug)
	}
	if pid != "" {
		up.SetProjectID(pid)
	} else {
		up.ClearProjectID()
	}
	if err := up.Exec(c.Context()); err != nil {
		return back(c, "/admin/users", "err", "Save failed: "+err.Error())
	}
	h.auditOp(c, "group_update")
	return back(c, "/admin/users", "ok", "Group updated")
}

// GroupDelete deletes a group (memberships are removed with it). Built-in groups are protected.
func (h *Admin) GroupDelete(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/users", "err", "Invalid ID")
	}
	g, err := a.Store.Ent.Group.Get(c.Context(), id)
	if err != nil {
		return back(c, "/admin/users", "err", "Group not found")
	}
	if g.Slug == "super_admins" || g.Slug == "security_auditors" {
		return back(c, "/admin/users", "err", "Built-in groups cannot be deleted")
	}
	if err := a.Store.Ent.Group.DeleteOneID(id).Exec(c.Context()); err != nil {
		return back(c, "/admin/users", "err", "Delete failed")
	}
	h.auditOp(c, "group_delete")
	return back(c, "/admin/users", "ok", "Group deleted")
}

var _ = strconv.Itoa
