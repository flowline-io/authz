# Agent Note: Adopt Agent Notes

Status: implemented

## Problem

Non-trivial decisions in this repo lived only in code, PR discussion, or long-lived docs. Agents and maintainers lacked a single place for the *why*, the trade-offs that lost, and how to verify the decision still holds. Standing orders in root `AGENTS.md` are not a substitute for decision records.

## Decision

Authz uses Agent Notes under [`.agents/notes/`](../../README.md), matching the flowbot layout, naming, lifecycle folders, closed class set, and file format.

Non-trivial changes add or update at least one Agent Note in the same PR. Root [AGENTS.md](../../../../AGENTS.md) states the standing order and links the notes README as the home for scope and format.

## Alternatives considered

- **ADR under `docs/adr/`**: Familiar, but splits agent-facing standing orders from decision history and duplicates flowbot’s already-working convention across sibling repos.
- **Fold rationale into architecture / developer-guide prose**: Mixes current-behavior maps with change stories; harder to supersede and archive cleanly.
- **PR-only rationale**: Disappears from the working tree; agents cannot rely on it session to session.

## Consequences

- Decision rationale lives in `.agents/notes/`; contracts stay in code, tests, and durable docs.
- Implemented notes stay current with shipped paths and names; reversals get a new note and a cross-link.
- Empty lifecycle trees (`proposed/`, `rejected/`, `archived/`) stay until the first note of each kind lands.

## Verification

- Layout and format home: [`.agents/notes/README.md`](../../README.md).
- Standing order: root [AGENTS.md](../../../../AGENTS.md) links Agent Notes and requires a note on non-trivial changes.
