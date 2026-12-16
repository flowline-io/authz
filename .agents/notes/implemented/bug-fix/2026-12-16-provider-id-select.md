# Agent Note: Provider ID as loaded select

Status: implemented

## Problem

Apps (and Connections / Pools) asked operators to type a free-text `provider_id`. Typos created orphan rows, and the IDs already lived under Provider Templates.

## Decision

Admin create forms load Provider IDs into a required `<select>` via `providerSelectField`. Create handlers call `requireProvider` before insert. An empty catalog shows Help pointing at Provider Templates. The same pattern is used on Apps, Connections, and Pools.

## Alternatives considered

- Keep free text — lost because every valid value is already a Provider row.
- AJAX search endpoint — lost; the catalog is small and a server-rendered select matches the rest of admin forms.

## Consequences

- Creating an app/connection/pool without a known provider flashes an error instead of writing a bad FK-like string.
- Select options are provider IDs only (no separate display label in `Field.Options`).
- Broader association dropdowns (apps, projects, groups, bindings) are covered by [admin-related-selects](2026-12-16-admin-related-selects.md).

## Verification

With providers `github` and `demo`, Apps New form shows a Provider dropdown listing both; with none, Help says to create a Provider Template. `go build ./internal/server/...` succeeds.
