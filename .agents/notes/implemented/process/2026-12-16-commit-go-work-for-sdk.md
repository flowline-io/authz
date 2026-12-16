# Agent Note: Commit go.work so main-module tests resolve pkg/sdk

Status: implemented

## Problem

`tests/specs` imports `authz/pkg/sdk`. That path is a nested module
(`pkg/sdk/go.mod`), not a package of the root module. Without a
workspace (or a `replace`), `go test` / `go tool ginkgo` fails with
`package authz/pkg/sdk is not in std` — locally and in CI after
`go.work` was gitignored.

## Decision

- Commit a minimal `go.work` that `use`s `.` and `./pkg/sdk`.
- Stop gitignoring `go.work` / `go.work.sum`.
- Keep CI `go-version-file: go.mod` (version source of truth); restore
  `COPY go.work` in the image build so workspace mode matches CI tests.

## Alternatives considered

- `require` + `replace authz/pkg/sdk => ./pkg/sdk` in the root
  `go.mod` — works, but couples the binary module’s require graph to the
  SDK; lost because `pkg/sdk` is meant to stay an independent
  sub-module (AGENTS.md) and only tests need the import today.
- Drop the SDK imports from specs — lost; those cases exercise the
  published client surface.

## Consequences

- Specs and any future root-module import of the SDK resolve under
  workspace mode.
- Developers must not add machine-local `use` paths to the committed
  `go.work`; keep it limited to in-repo modules.

## Verification

`go test -c ./tests/specs/` compiles; CI Test runs
`go tool ginkgo … ./tests/specs/...` with the committed workspace.
