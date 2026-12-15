# Testing

## Environment
`task test:spec` uses testcontainers-go to start PostgreSQL 16 and Redis 7, which requires Docker.
Without Docker, set `AUTHZ_TEST_PG_DSN` and `AUTHZ_TEST_REDIS_ADDR` to use external instances.

## The 11 Specs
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
