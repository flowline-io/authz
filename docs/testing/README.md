# Testing

## Environment

`task test:spec` uses testcontainers-go to start PostgreSQL 16 and Redis 7, which requires Docker.
Without Docker, set `AUTHZ_TEST_PG_DSN` and `AUTHZ_TEST_REDIS_ADDR` to use external instances.

Unit tests: `task test:unit` (or `go test ./pkg/... ./internal/...` and `cd pkg/sdk && go test ./...`).
Lint: `go tool task lint` runs revive (pinned in `go.mod` `tool`) with `revive.toml`.

## The integration specs

1. OAuth concurrent rotation race: 50 concurrent requests trigger only 1 refresh, version +1
2. Empty refresh_token is preserved
3. Reactive 401 forces a refresh and retries
4. Webhook isolation across multiple accounts of the same App
5. Pool Failover idempotency red line
6. SSRF and envelope AAD tamper protection
7. ForwardAuth rule chain and Step-up
8. Trusted-header spoofing protection and Open Redirect
9. TOTP replay protection and WebAuthn SignCount marking
10. Regulation brute-force protection and SLO logout across all sessions
11. OIDC PKCE + two_factor ACR + key rotation
12. Review fixes: webhook redirect refusal, step-up before managing 2FA, forced initial password change
13. Plan gaps: passwordless Passkey begin without a session, external OAuth login (PKCE, browser-bound single-use state), project-level admin RBAC (project admins, devs, auditors, staff without a role), user/group edit and delete, rule edit and reorder, connection credential rotation, pool member weights, per-project 429 dashboard stats, and `iam.slo` publication on forced logout

Unit tests also cover the SMTP channel and the WeCom / Feishu channels (`pkg/notify`).
