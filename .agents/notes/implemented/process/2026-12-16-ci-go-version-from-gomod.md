# Agent Note: CI Go version from go.mod, not go.work

Status: implemented

## Problem

CI Lint / Build / Test failed at `actions/setup-go` with
`go.work does not exist`. `go.work` is gitignored for local multi-module
workspaces and is never in the checkout.

## Decision

- Point `go-version-file` at committed `go.mod` (`go 1.27.4`), not at
  `go.work`, so the toolchain pin stays next to the module require graph.
- A separate note commits a minimal in-repo `go.work` so nested
  `pkg/sdk` resolves for specs; that does not replace `go.mod` as the
  version file for setup-go.

## Alternatives considered

- Hard-code `go-version: "1.27.4"` in workflows — lost because it can
  drift from `go.mod`.
- Use `go-version-file: go.work` once the workspace is committed —
  workable, but `go.mod` remains the clearer single pin for the main
  module’s language version.

## Consequences

- setup-go no longer fails when a workspace file is missing or renamed.
- Image builds may still `COPY go.work` for workspace-aware module
  download; see the commit-go-work note.

## Verification

`go.mod` declares `go 1.27.4` and is present in the repo; workflow
`go-version-file` values are `go.mod`.
