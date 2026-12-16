# Agent Note: CI Go version from go.mod, not go.work

Status: implemented

## Problem

CI Lint / Build / Test failed at `actions/setup-go` with
`go.work does not exist`. `go.work` is gitignored for local multi-module
workspaces and is never in the checkout.

## Decision

- Point `go-version-file` at committed `go.mod` (`go 1.27.4`).
- Drop `go.work` from the Docker build context `COPY` list for the same
  reason.

## Alternatives considered

- Commit `go.work` — lost because the file is intentionally local and
  already gitignored.
- Hard-code `go-version: "1.27.4"` in workflows — lost because it can
  drift from `go.mod`.

## Consequences

- setup-go and image builds no longer depend on a workspace file.
- Local developers may still use a private `go.work`; CI builds modules
  independently via `go.mod` / `pkg/sdk/go.mod`.

## Verification

`go.mod` declares `go 1.27.4` and is present in the repo; workflow
`go-version-file` values are `go.mod`.
