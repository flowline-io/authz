# Agent Note: Provider edit and admin row Links

Status: implemented

## Problem

Provider Templates only offered Delete. Operators who mistyped `base_url`, `auth_config`, or hosts had to delete and recreate. The page also pinned the origin-only rule as a top-level `alert-info`, which sat next to success flashes and read like a failed validation. Separately, `AdminRow.Links` was never rendered in `resourceTable`, so Edit (and similar GET actions) on Users, Groups, Rules, Pools, and Connections never appeared even when handlers set them.

## Decision

- Render `AdminRow.Links` as secondary GET buttons before POST actions in `resourceTable` (`rowActions`).
- Add Provider edit: `GET/POST /admin/providers/:id/edit`. ID stays immutable; other fields match create, including `ValidateOrigin` on `base_url`.
- Move the origin-only guidance onto the `base_url` field `Help` text instead of the page `Note`.

## Alternatives considered

- Keep delete-and-recreate for providers — lost because templates are shared by apps/connections and recreation breaks continuity.
- Leave Links unwired and only add a Delete-adjacent POST “edit” — lost because other admin resources already use GET Edit pages and `LinkAction`.
- Keep the page-level Note — lost because it competes with flash messages after create.

## Consequences

- Super-admin write paths for providers now include update (`provider_update` audit action).
- Clearing `auth_config` on edit calls `ClearAuthConfig`.
- Any future row that sets `Links` becomes visible without further template work.

## Verification

`go build ./internal/server/...` succeeds. Admin Providers list shows Edit then Delete; Edit form loads existing values; saving with a path in `base_url` redirects with the origin validation error; saving a valid origin updates the row. Users/Pools/Rules lists show their Edit links.
