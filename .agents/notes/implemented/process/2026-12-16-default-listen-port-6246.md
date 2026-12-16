# Agent Note: Default listen port 6246

Status: implemented

## Problem

authz used `:8080` as the default listen port across config defaults, examples, and deployment samples. That collided with other local services and made the project's advertised origin inconsistent whenever an operator picked a different port by hand.

## Decision

The canonical listen port for authz is **6246**. Defaults and samples that refer to authz itself use `:6246` / `http://localhost:6246` (and the matching `external_url`, WebAuthn `rp_origins`, and OIDC `issuer`). Upstream examples for other apps (e.g. `project-a:8080`) stay unchanged.

## Alternatives considered

- Keep `:8080` and document a local override — lost because operators still hit the common collision and samples diverge from local practice.
- Only change `authz.yaml` — lost because defaults in `pkg/config`, Docker `EXPOSE`, and gateway samples would still advertise 8080.

## Consequences

- Cold-start without config still binds `:6246`.
- Local WebAuthn / OIDC origins in samples must use port 6246 or RP/issuer checks fail.
- Existing deployments that already pin `server.addr` are unaffected; only defaults and docs move.

## Verification

`pkg/config` defaults, `docs/authz.example.yaml`, Docker/`nginx`/`apisix` samples, and SDK/doc examples all cite 6246 for authz; a repo search for `authz` + `8080` returns only unrelated upstream placeholders.
