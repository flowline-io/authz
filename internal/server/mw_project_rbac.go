package server

import (
	"context"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"authz/internal/ent/connectionpoolmember"
	"authz/internal/ent/group"
	"authz/internal/store"
	"authz/pkg/iam/session"
)

// adminPerm is the project-level RBAC permission set of an admin console user.
//
// Roles:
//   - super_admins: full access to everything.
//   - security_auditors: read-only access to every admin page.
//   - project_<id>_admins (or a group whose project_id is set): manage that project's authorization,
//     view its bound connections/pools and its webhook events, use the playground.
//   - project_<id>_devs: view that project's authorization and use the playground for it.
//   - staff without any of these roles: no admin console access.
type adminPerm struct {
	Super    bool
	Auditor  bool
	AdminOf  map[string]bool
	MemberOf map[string]bool
}

func (p adminPerm) global() bool { return p.Super || p.Auditor }

func (p adminPerm) any() bool {
	return p.global() || len(p.MemberOf) > 0
}

func (p adminPerm) seesProject(id string) bool {
	return p.global() || p.MemberOf[id]
}

const localsAdminPerm = "ac.admin_perm"

// projectOfGroup derives the project a group grants access to and whether it grants admin rights.
func projectOfGroup(slug string, projectID *string) (string, bool, bool) {
	switch slug {
	case "super_admins", "security_auditors":
		return "", false, false
	}
	dev := strings.HasSuffix(slug, "_devs") || strings.HasSuffix(slug, "_users")
	if projectID != nil && *projectID != "" {
		return *projectID, !dev, true
	}
	if !strings.HasPrefix(slug, "project_") {
		return "", false, false
	}
	for _, suf := range []string{"_admins", "_devs", "_users"} {
		if strings.HasSuffix(slug, suf) && len(slug) > len("project_")+len(suf) {
			return strings.TrimSuffix(slug, suf), suf == "_admins", true
		}
	}
	return "", false, false
}

func (a *App) adminPermFor(ctx context.Context, s *session.SessionState) adminPerm {
	p := adminPerm{AdminOf: map[string]bool{}, MemberOf: map[string]bool{}}
	if s == nil {
		return p
	}
	p.Super = s.InGroup("super_admins")
	p.Auditor = s.InGroup("security_auditors")
	if len(s.Groups) == 0 {
		return p
	}
	gs, err := a.Store.Ent.Group.Query().Where(group.SlugIn(s.Groups...)).All(ctx)
	scoped := map[string]*string{}
	if err == nil {
		for _, g := range gs {
			scoped[g.Slug] = g.ProjectID
		}
	}
	for _, slug := range s.Groups {
		if pid, isAdmin, ok := projectOfGroup(slug, scoped[slug]); ok {
			p.MemberOf[pid] = true
			if isAdmin {
				p.AdminOf[pid] = true
			}
		}
	}
	return p
}

func (h *Admin) perm(c fiber.Ctx) adminPerm {
	if p, ok := c.Locals(localsAdminPerm).(adminPerm); ok {
		return p
	}
	return h.App.adminPermFor(c.Context(), sess(c))
}

// adminArea classifies an admin path.
func adminArea(path string) string {
	p := strings.TrimPrefix(path, "/admin")
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return "dashboard"
	}
	seg := strings.SplitN(p, "/", 2)[0]
	switch seg {
	case "bindings", "subscriptions":
		return "projects"
	}
	return seg
}

func denyAdmin(a *App, c fiber.Ctx, s *session.SessionState, why string) error {
	e := store.AuditEntry{ActionType: "admin_op", Action: "admin_denied_rbac", StatusCode: 403, Summary: map[string]any{"reason": why, "path": c.Path()}}
	if s != nil {
		e.ActorUserID, e.ActorUsername, e.AuthLevel = s.UserID, s.Username, s.AuthenticationLevel.String()
	}
	a.Audit.Write(e)
	return c.Status(fiber.StatusForbidden).SendString("403 Forbidden: your role does not allow this admin operation (" + why + ")")
}

// ProjectRBAC enforces project-level RBAC on /admin/* after the staff + two_factor check.
func ProjectRBAC(a *App) fiber.Handler {
	return func(c fiber.Ctx) error {
		s := sess(c)
		p := a.adminPermFor(c.Context(), s)
		c.Locals(localsAdminPerm, p)
		if p.Super {
			return c.Next()
		}
		if !p.any() {
			return denyAdmin(a, c, s, "no admin role")
		}
		area := adminArea(c.Path())
		read := c.Method() == fiber.MethodGet || c.Method() == fiber.MethodHead
		if p.Auditor {
			// Read-only, except the policy simulator which does not change state.
			if read || c.Path() == "/admin/rules/simulate" {
				return c.Next()
			}
			return denyAdmin(a, c, s, "security auditors are read-only")
		}
		switch area {
		case "dashboard", "playground":
			return c.Next()
		case "projects":
			if read {
				return c.Next()
			}
			if len(p.AdminOf) == 0 {
				return denyAdmin(a, c, s, "project admin role required")
			}
			ok, err := a.projectMutationAllowed(c, p)
			if err != nil {
				return err
			}
			if !ok {
				return denyAdmin(a, c, s, "outside your projects")
			}
			return c.Next()
		case "connections", "pools", "webhooks":
			if read {
				return c.Next()
			}
			if area == "webhooks" && len(p.AdminOf) > 0 {
				ok, err := a.webhookReplayAllowed(c, p)
				if err != nil {
					return err
				}
				if ok {
					return c.Next()
				}
			}
			return denyAdmin(a, c, s, "super admin role required")
		case "audit":
			if read {
				return c.Next() // rows are filtered to the viewer's projects
			}
			return denyAdmin(a, c, s, "super admin role required")
		default:
			// providers, apps, users, groups, rules, oidc-clients, audit: global administration.
			return denyAdmin(a, c, s, "super admin role required")
		}
	}
}

// projectMutationAllowed checks that a project-scoped write targets a project the user administers.
func (a *App) projectMutationAllowed(c fiber.Ctx, p adminPerm) (bool, error) {
	path := c.Path()
	switch {
	case path == "/admin/projects":
		return false, nil // creating projects is global
	case strings.HasPrefix(path, "/admin/projects/") && strings.HasSuffix(path, "/rotate-token"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/admin/projects/"), "/rotate-token")
		return p.AdminOf[id], nil
	case path == "/admin/bindings":
		return p.AdminOf[strings.TrimSpace(c.FormValue("project_id"))], nil
	case strings.HasPrefix(path, "/admin/bindings/") && strings.HasSuffix(path, "/delete"):
		id, err := uuid.Parse(strings.TrimSuffix(strings.TrimPrefix(path, "/admin/bindings/"), "/delete"))
		if err != nil {
			return false, nil
		}
		b, err := a.Store.Ent.ProjectBinding.Get(c.Context(), id)
		if err != nil {
			return false, nil
		}
		return p.AdminOf[b.ProjectID], nil
	case path == "/admin/subscriptions":
		return p.AdminOf[strings.TrimSpace(c.FormValue("project_id"))], nil
	case strings.HasPrefix(path, "/admin/subscriptions/") && strings.HasSuffix(path, "/delete"):
		id, err := uuid.Parse(strings.TrimSuffix(strings.TrimPrefix(path, "/admin/subscriptions/"), "/delete"))
		if err != nil {
			return false, nil
		}
		sb, err := a.Store.Ent.WebhookSubscription.Get(c.Context(), id)
		if err != nil {
			return false, nil
		}
		return p.AdminOf[sb.ProjectID], nil
	}
	return false, nil
}

func (a *App) webhookReplayAllowed(c fiber.Ctx, p adminPerm) (bool, error) {
	path := c.Path()
	if !strings.HasPrefix(path, "/admin/webhooks/") || !strings.HasSuffix(path, "/replay") {
		return false, nil
	}
	id, err := uuid.Parse(strings.TrimSuffix(strings.TrimPrefix(path, "/admin/webhooks/"), "/replay"))
	if err != nil {
		return false, nil
	}
	ev, err := a.Store.Ent.WebhookEvent.Get(c.Context(), id)
	if err != nil {
		return false, nil
	}
	return ev.ProjectID != "" && p.AdminOf[ev.ProjectID], nil
}

// nav returns the sidebar keys visible to this permission set.
func (p adminPerm) nav() map[string]bool {
	if p.global() {
		return nil
	}
	return map[string]bool{"dashboard": true, "projects": true, "playground": true, "connections": true, "pools": true, "webhooks": true, "audit": true}
}

// visibleTargets returns the connection slugs and pool slugs bound to the viewer's projects.
// ok=false means the viewer sees everything.
func (h *Admin) visibleTargets(c fiber.Ctx) (conns map[string]bool, pools map[string]bool, all bool) {
	perm := h.perm(c)
	if perm.global() {
		return nil, nil, true
	}
	a := h.App
	conns, pools = map[string]bool{}, map[string]bool{}
	bs, _ := a.Store.Ent.ProjectBinding.Query().All(c.Context())
	for _, b := range bs {
		if !perm.MemberOf[b.ProjectID] {
			continue
		}
		if b.TargetType == "pool" {
			pools[b.TargetID] = true
		} else {
			conns[b.TargetID] = true
		}
	}
	// Connections that belong to visible pools.
	if len(pools) > 0 {
		ps, _ := a.Store.Ent.ConnectionPool.Query().All(c.Context())
		for _, pl := range ps {
			if !pools[pl.Slug] {
				continue
			}
			ms, _ := a.Store.Ent.ConnectionPoolMember.Query().Where(connectionpoolmember.PoolIDEQ(pl.ID)).All(c.Context())
			for _, m := range ms {
				if cn, err := a.Store.Ent.Connection.Get(c.Context(), m.ConnectionID); err == nil {
					conns[cn.Slug] = true
				}
			}
		}
	}
	return conns, pools, false
}
