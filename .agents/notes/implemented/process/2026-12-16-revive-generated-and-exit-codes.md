# Agent Note: Revive skips generated code and fails CI on findings

Status: implemented

## Problem

CI Lint stayed green while `revive` printed many `function-length` / `cyclomatic` hits on `*_templ.go` and `internal/ent/*`. Two config mistakes caused that: `ignoreGeneratedHeader = true` makes revive *lint* files with a `// Code generated … DO NOT EDIT.` header (false skips them), and `errorCode` / `warningCode` were both `0`, so the job always exited successfully.

## Decision

- Set `ignoreGeneratedHeader = false` so ent/templ generated sources are not linted.
- Set `errorCode = 1` and `warningCode = 1` so `go tool task lint` and the CI revive steps fail on findings.
- Keep hand-written packages under the existing `function-length` / `cyclomatic` limits (split oversized helpers where needed).

## Alternatives considered

- Exclude only via `-exclude '**/*_templ.go'` / rule-level `Exclude` — lost because Go’s generated-header convention already covers ent and templ when the flag is set correctly.
- Raise limits until generated code passes — lost because it weakens the rule for hand-written code and fights the generator.
- Leave exit codes at `0` and treat revive as advisory — lost because CI would keep masking real findings.

## Consequences

- Generated `*_templ.go` and `internal/ent` noise disappears from revive output.
- A warning or error in hand-written code fails Lint in CI.
- Route mounting and a few long handlers are split into smaller helpers so the limits remain enforceable.

## Verification

`go tool revive -config revive.toml ./...` and `./pkg/sdk/...` exit `0` with no findings; CI Lint uses the same config and non-zero exit codes.
