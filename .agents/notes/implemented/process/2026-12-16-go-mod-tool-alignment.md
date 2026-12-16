# Agent Note: Pin developer tools via go.mod `tool`

Status: implemented

## Problem

authz relied on globally installed binaries (`revive`, and CI `go install`
at a hard-coded `REVIVE_VERSION`). Versions drifted from local machines
and from lynx, which already pins the same class of tools in `go.mod`.

## Decision

- Add a `tool` block to the root `go.mod` matching lynx’s set:
  `testifylint`, `task`, `revive`, `ginkgo`, `actionlint`, `gosec`,
  `govulncheck`, `gotestsum`.
- Invoke them with `go tool …` from `taskfile.yaml` and CI Lint / specs,
  so the module graph is the single version source.
- Keep runtime library pins (e.g. `ginkgo` as a `require`) independent of
  incidental upgrades when adding tools.

## Alternatives considered

- Keep `go install` + env-pinned versions in CI — lost because local
  and CI still diverge unless every machine repeats the same installs.
- Adopt lynx’s full `task check` / gosec / secure gate in the same
  change — deferred; only the tool pin and the existing lint/spec entry
  points move to `go tool` here.

## Consequences

- `go tool task lint` / CI Lint use the revive version recorded in
  `go.mod` (currently v1.15.0), not `REVIVE_VERSION`.
- Adding or bumping a developer tool is a `go get -tool` / `go.mod`
  change, not a workflow env tweak.
- `go.sum` grows with tool transitive deps (expected for the `tool`
  directive).

## Verification

`go tool revive -config revive.toml ./...` and
`go tool revive -config revive.toml ./pkg/sdk/...` exit 0; the `tool (`
block in `go.mod` lists the same eight packages as lynx.
