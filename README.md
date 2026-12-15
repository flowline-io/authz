# authz: Unified Integration Proxy and Identity & Authentication Platform

A single-binary integration and unified authentication platform built on Go 1.27.4: envelope-encrypted custody of third-party credentials, an outbound proxy with multiple instances/account pools, concurrency-safe OAuth2 refresh, precise webhook routing and distribution, and Authelia-style IAM/SSO (1FA/2FA, WebAuthn, ForwardAuth, OIDC 1.0).

## Tech Stack

Fiber v3 · Resty v3 · sonic · ent + pgx/v5 · go-redis/v9 · Watermill + Redis Stream · x/oauth2 · Argon2id · go-webauthn · templ + HTMX (no Node build chain) · fx · cobra/viper

Dependency constraints: no Node.js/npm build chain; no gorm; `pkg/sdk` depends only on the standard library + `resty.dev/v3` + `bytedance/sonic`.

## Quick Start

```bash
# 1. Generate the KEK (32 bytes, base64). Do not write it to the config file or commit it.
export AUTHZ_KEK=$(openssl rand -base64 32)

# 2. Start dependencies (or use deployments/docker-compose.yaml)
docker run -d -p 5432:5432 -e POSTGRES_USER=authz -e POSTGRES_PASSWORD=authz -e POSTGRES_DB=authz postgres:16-alpine
docker run -d -p 6379:6379 redis:7-alpine

# 3. Run migrations and create the first super administrator
go run ./cmd/authz migrate
go run ./cmd/authz bootstrap --username admin --email admin@example.com
# The password comes from AUTHZ_BOOTSTRAP_ADMIN_PASS; if unset, it is generated randomly and shown only once

# 4. Start the server
go run ./cmd/authz serve -c authz.yaml
```

For local HTTP development, set `session.cookie_secure` to `false`.

After logging in, visit `/portal/security` to enroll TOTP or a Passkey; `/admin/*` requires a staff identity with completed 2FA and an admin role (`super_admins`, `security_auditors`, or a project role such as `project_a_admins`).

The login page also supports passwordless Passkey sign-in and, when configured under `external_login.providers`, external OAuth login as the first factor.

## Commands

| Command | Description |
| --- | --- |
| `serve` | Start Fiber v3 and the background workers (pre-refresh, webhook consumption) |
| `migrate` | Run Ent schema migrations |
| `bootstrap` | Bootstrap the first super_admins user |
| `keyrotate` | Re-encrypt envelopes + rotate OIDC signing keys |
| `version` | Version information |

## Project Tasks

```bash
task gen        # ent + templ code generation
task lint
task test:unit
task test:spec  # requires Docker (testcontainers)
task build
```

> The `golang.org/x/tools` v0.30 bundled with ent v0.14.6 cannot parse Go 1.27 export data. If `ent generate` reports `package "context" without types`, rebuild the ent CLI with a newer version of x/tools. The generated code is committed, so a normal build does not need to run ent.

Without Docker, integration tests can run against external instances:

```bash
AUTHZ_TEST_PG_DSN=postgres://... AUTHZ_TEST_REDIS_ADDR=127.0.0.1:6379 go test ./tests/specs/...
```

## Layout

See [AGENTS.md](AGENTS.md) and [docs/](docs/): [architecture](docs/architecture/README.md), [developer guide](docs/developer-guide/README.md), [reference](docs/reference/README.md), [testing](docs/testing/README.md), [user guide](docs/user-guide/README.md).
