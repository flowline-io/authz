# Agent Note: Admin related fields as loaded selects

Status: implemented

## Problem

After Provider ID became a dropdown, other admin forms still asked operators to type foreign keys and memberships (`app_slug`, `project_id`, `groups`, binding targets, connection slugs). Typos created orphan rows. Project Authorization only documented POST shapes in a note and had no create forms.

## Decision

- Shared helpers in `h_admin_selects.go` load options from Ent (`providerSelectField`, `appSelectField`, `projectSelectField`, `connectionSelectField`, `bindingTargetSelectField`, `groupsMultiselectField`).
- `Field.Type` gains `multiselect` (checkbox grid); optional selects may include `""` shown as "— none —".
- Wire selects on Apps / Connections / Pools (provider), Connections (app), Users create/edit (groups), Group edit and OIDC create (project), and Project Authorization forms (project, target type/slug, connection).
- Create handlers validate known providers/projects where applicable. User group assignment still calls `EnsureGroups` so API/tests can pass a new slug; the UI multiselect only lists existing groups.
- Projects page uses `ProjectsPage` with multiple `FormBlock` cards instead of a single `Resource` create form.

## Alternatives considered

- Keep comma-separated text for groups — lost; membership is a closed set of Group rows.
- AJAX typeahead — lost; catalogs are small and server-rendered selects match the rest of admin.
- Leave Projects as API-only note — lost; the same association problem blocked UI use.

## Consequences

- Pool `members` stays free text so `slug:weight:priority` syntax remains.
- Binding `target_id` lists both connection and pool slugs; operators must pick a slug that matches `target_type`.
- Extends [provider-id-select](2026-12-16-provider-id-select.md) to the rest of the admin association surface.

## Verification

`go build ./internal/...` succeeds. Apps/Connections show Provider (and App) dropdowns; Users show group checkboxes; Project Authorization shows New project / binding / subscription forms with project and connection selects for allowed roles.
