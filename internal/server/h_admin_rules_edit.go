package server

import (
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"authz/internal/ent"
	"authz/internal/ent/accessrule"
	"authz/internal/views/admin"
	"authz/internal/views/viewmodel"
	"authz/pkg/iam/access"
)

func validPolicy(p string) bool {
	switch accessrule.Policy(p) {
	case accessrule.PolicyBypass, accessrule.PolicyOneFactor, accessrule.PolicyTwoFactor, accessrule.PolicyDeny:
		return true
	}
	return false
}

// RuleEditPage shows the rule edit form.
func (h *Admin) RuleEditPage(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/rules", "err", "Invalid ID")
	}
	r, err := a.Store.Ent.AccessRule.Get(c.Context(), id)
	if err != nil {
		return back(c, "/admin/rules", "err", "Rule not found")
	}
	d := viewmodel.EditPage{Page: page(a, c, "Edit Rule", "rules"), Heading: "Edit access rule",
		Action: "/admin/rules/" + id.String() + "/edit", Back: "/admin/rules",
		Note: "Separate multiple values with commas. Changes are compiled into the rule snapshot immediately."}
	d.Fields = []viewmodel.Field{
		{Name: "priority", Label: "Priority (lower values match first)", Type: "number", Value: strconv.Itoa(r.Priority)},
		{Name: "description", Label: "Description", Value: r.Description},
		{Name: "domains", Label: "domains (supports * wildcard)", Value: strings.Join(r.Domains, ", ")},
		{Name: "resources", Label: "resources (URI path regex)", Value: strings.Join(r.Resources, ", ")},
		{Name: "methods", Label: "methods", Value: strings.Join(r.Methods, ", ")},
		{Name: "networks", Label: "networks (CIDR)", Value: strings.Join(r.Networks, ", ")},
		{Name: "subjects", Label: "subjects", Value: strings.Join(r.Subjects, ", ")},
		{Name: "policy", Label: "Policy", Type: "select", Options: orderedOptions(string(r.Policy), []string{"two_factor", "one_factor", "bypass", "deny"})},
		{Name: "allow_header_authorization", Label: "Allow stateless 1FA via Basic header", Type: "checkbox", Value: boolStr(r.AllowHeaderAuthorization)},
		{Name: "enabled", Label: "Enabled", Type: "checkbox", Value: boolStr(r.Enabled)},
	}
	return Render(c, 200, admin.Edit(d))
}

// RuleUpdate saves edits to an existing rule.
func (h *Admin) RuleUpdate(c fiber.Ctx) error {
	a := h.App
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return back(c, "/admin/rules", "err", "Invalid ID")
	}
	editURL := "/admin/rules/" + id.String() + "/edit"
	if _, err := a.Store.Ent.AccessRule.Get(c.Context(), id); err != nil {
		return back(c, "/admin/rules", "err", "Rule not found")
	}
	policy := c.FormValue("policy")
	if !validPolicy(policy) {
		return back(c, editURL, "err", "Invalid policy")
	}
	resources, networks := splitList(c.FormValue("resources")), splitList(c.FormValue("networks"))
	if _, err := access.Compile([]access.Rule{{Enabled: true, Resources: resources, Networks: networks}}); err != nil {
		return back(c, editURL, "err", err.Error())
	}
	err = a.Store.Ent.AccessRule.UpdateOneID(id).SetPriority(atoi(c.FormValue("priority"), 100)).SetDescription(c.FormValue("description")).
		SetDomains(splitList(c.FormValue("domains"))).SetResources(resources).SetMethods(splitList(strings.ToUpper(c.FormValue("methods")))).
		SetNetworks(networks).SetSubjects(splitList(c.FormValue("subjects"))).SetPolicy(accessrule.Policy(policy)).
		SetAllowHeaderAuthorization(checked(c, "allow_header_authorization")).SetEnabled(checked(c, "enabled")).Exec(c.Context())
	if err != nil {
		return back(c, editURL, "err", "Save failed: "+err.Error())
	}
	_ = a.ReloadRules(c.Context())
	h.auditOp(c, "rule_update")
	return back(c, "/admin/rules", "ok", "Rule updated")
}

// RuleReorder applies a drag-and-drop order. Form field "order" is a comma-separated list of rule IDs
// from top to bottom; priorities are rewritten as 10, 20, 30, ...
func (h *Admin) RuleReorder(c fiber.Ctx) error {
	a := h.App
	var ids []uuid.UUID
	for _, s := range splitList(c.FormValue("order")) {
		id, err := uuid.Parse(s)
		if err != nil {
			return back(c, "/admin/rules", "err", "Invalid rule order")
		}
		ids = append(ids, id)
	}
	all, err := a.Store.Ent.AccessRule.Query().Order(ent.Asc(accessrule.FieldPriority)).All(c.Context())
	if err != nil {
		return err
	}
	if len(ids) != len(all) {
		return back(c, "/admin/rules", "err", "Rule order must list every rule exactly once")
	}
	seen := map[uuid.UUID]bool{}
	known := map[uuid.UUID]bool{}
	for _, r := range all {
		known[r.ID] = true
	}
	for _, id := range ids {
		if !known[id] || seen[id] {
			return back(c, "/admin/rules", "err", "Rule order must list every rule exactly once")
		}
		seen[id] = true
	}
	for i, id := range ids {
		if err := a.Store.Ent.AccessRule.UpdateOneID(id).SetPriority((i + 1) * 10).Exec(c.Context()); err != nil {
			return err
		}
	}
	_ = a.ReloadRules(c.Context())
	h.auditOp(c, "rule_reorder")
	return back(c, "/admin/rules", "ok", "Rule order saved")
}
