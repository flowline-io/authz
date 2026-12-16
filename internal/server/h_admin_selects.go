package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"authz/internal/ent"
	"authz/internal/ent/app"
	"authz/internal/ent/connection"
	"authz/internal/ent/connectionpool"
	"authz/internal/ent/group"
	"authz/internal/ent/project"
	"authz/internal/ent/provider"
	"authz/internal/views/viewmodel"
)

const providerBaseURLHelp = "Origin only (e.g. https://api.openai.com) — no path, query, or fragment."

func selectIDs(opts []string, selected string, required bool) (value string, options []string) {
	if !required {
		options = append([]string{""}, opts...)
	} else {
		options = opts
	}
	if selected != "" {
		return selected, options
	}
	if required && len(opts) > 0 {
		return opts[0], options
	}
	return "", options
}

// providerSelectField is a required Provider dropdown loaded from Provider Templates.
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
	f.Value, f.Options = selectIDs(opts, "", true)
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

// appSelectField is an optional Owning App dropdown (empty = none).
func (h *Admin) appSelectField(ctx context.Context) viewmodel.Field {
	f := viewmodel.Field{Name: "app_slug", Label: "Owning App", Type: "select",
		Help: "Leave empty for plain API-key connections."}
	rows, err := h.App.Store.Ent.App.Query().Order(ent.Asc(app.FieldSlug)).All(ctx)
	if err != nil {
		return f
	}
	opts := make([]string, 0, len(rows))
	for _, r := range rows {
		opts = append(opts, r.Slug)
	}
	f.Value, f.Options = selectIDs(opts, "", false)
	if len(opts) == 0 {
		f.Help = "No apps yet — create one under Apps."
	}
	return f
}

// projectSelectField loads project IDs. When allow is non-nil, only those IDs are listed.
func (h *Admin) projectSelectField(ctx context.Context, name, label, selected string, required bool, allow map[string]bool) viewmodel.Field {
	f := viewmodel.Field{Name: name, Label: label, Type: "select", Required: required}
	rows, err := h.App.Store.Ent.Project.Query().Order(ent.Asc(project.FieldID)).All(ctx)
	if err != nil {
		return f
	}
	opts := make([]string, 0, len(rows))
	for _, r := range rows {
		if allow != nil && !allow[r.ID] {
			continue
		}
		opts = append(opts, r.ID)
	}
	f.Value, f.Options = selectIDs(opts, selected, required)
	if len(opts) == 0 {
		f.Help = "No projects available."
	}
	return f
}

// connectionSelectField is a Connection slug dropdown.
func (h *Admin) connectionSelectField(ctx context.Context, name, label string, required bool) viewmodel.Field {
	f := viewmodel.Field{Name: name, Label: label, Type: "select", Required: required}
	rows, err := h.App.Store.Ent.Connection.Query().Order(ent.Asc(connection.FieldSlug)).All(ctx)
	if err != nil || len(rows) == 0 {
		f.Help = "No connections yet."
		if !required {
			f.Value, f.Options = selectIDs(nil, "", false)
		}
		return f
	}
	opts := make([]string, 0, len(rows))
	for _, r := range rows {
		opts = append(opts, r.Slug)
	}
	f.Value, f.Options = selectIDs(opts, "", required)
	return f
}

// bindingTargetSelectField lists connection and pool slugs for ProjectBinding.target_id.
func (h *Admin) bindingTargetSelectField(ctx context.Context) viewmodel.Field {
	f := viewmodel.Field{Name: "target_id", Label: "Target slug", Type: "select", Required: true,
		Help: "Must match Target type (connection or pool slug)."}
	var opts []string
	seen := map[string]bool{}
	if rows, err := h.App.Store.Ent.Connection.Query().Order(ent.Asc(connection.FieldSlug)).All(ctx); err == nil {
		for _, r := range rows {
			if !seen[r.Slug] {
				opts = append(opts, r.Slug)
				seen[r.Slug] = true
			}
		}
	}
	if rows, err := h.App.Store.Ent.ConnectionPool.Query().Order(ent.Asc(connectionpool.FieldSlug)).All(ctx); err == nil {
		for _, r := range rows {
			if !seen[r.Slug] {
				opts = append(opts, r.Slug)
				seen[r.Slug] = true
			}
		}
	}
	if len(opts) == 0 {
		f.Help = "No connections or pools yet."
		return f
	}
	f.Value, f.Options = selectIDs(opts, "", true)
	return f
}

// groupsMultiselectField lists group slugs as checkboxes; selected is pre-checked.
func (h *Admin) groupsMultiselectField(ctx context.Context, selected []string) viewmodel.Field {
	f := viewmodel.Field{Name: "groups", Label: "Groups", Type: "multiselect",
		Value: strings.Join(selected, ", "), Help: "Leave all unchecked to clear membership."}
	rows, err := h.App.Store.Ent.Group.Query().Order(ent.Asc(group.FieldSlug)).All(ctx)
	if err != nil || len(rows) == 0 {
		f.Help = "No groups yet."
		return f
	}
	opts := make([]string, 0, len(rows))
	for _, r := range rows {
		opts = append(opts, r.Slug)
	}
	f.Options = opts
	return f
}

func (h *Admin) requireProject(ctx context.Context, id string, required bool) error {
	id = strings.TrimSpace(id)
	if id == "" {
		if required {
			return errors.New("Project is required")
		}
		return nil
	}
	if _, err := h.App.Store.Ent.Project.Get(ctx, id); err != nil {
		return fmt.Errorf("Unknown project: %s", id)
	}
	return nil
}
