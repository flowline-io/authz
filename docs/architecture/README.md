# Architecture

```text
                 [ Third-party services ]                 [ User browsers ]
                          ^                                      |
==========================|========= Edge gateway (DMZ) =========|==========
   egress proxy (HTTP_PROXY)        reverse proxy: strips client Remote-*,
                                    calls /api/authz/* (auth_request / forward-auth),
                                    injects Remote-User/Groups/Name/Email upstream
==========================|======================================|==========
                          |                                      v
 Project A/B (pkg/sdk) -->|  authz single binary
                          |   Fiber v3 router
                          |   +-- /v1/proxy/*      outbound proxy (pkg/httpx, SSRF guard, pools, rate limits)
                          |   +-- /public/*        OAuth callbacks, inbound webhooks
                          |   +-- /portal/*        login (password / external OAuth / Passkey), 2FA, security center
                          |   +-- /oauth2/*        OIDC 1.0 provider
                          |   +-- /api/authz/*     gateway auth subrequests
                          |   +-- /admin/*         admin console (staff + 2FA + project-level RBAC)
                          |   pkg/iam (session, authn, access rules, oidc)   pkg/auth (envelope, token manager)
                          |   Watermill + Redis Stream (webhook.inbound, webhook.dlq, iam.slo)
                          v
                 PostgreSQL (ent)                     Redis (locks, sessions, streams, regulation, stats)
```

## Network boundaries

- `/v1/proxy/*`, `/api/authz/*` and `/admin/*` must never be exposed to the public internet.
- `/admin/*` requires a session at `two_factor` level, `user_scope = staff`, and a project-level RBAC role (see below).
- The edge gateway must strip `Remote-User`, `Remote-Groups`, `Remote-Name` and `Remote-Email` from client requests and only re-add them after `/api/authz/*` returns 200.
- The KEK master key is provided only through `AUTHZ_KEK` or the read-only file `security.kek_file`.

## Envelope encryption

Each ciphertext is encrypted with a random DEK (AES-256-GCM), and the DEK is in turn encrypted by the KEK. The AAD for both is `<row ID>:<key_version>`, so a ciphertext cannot be transplanted across rows or versions. This protects third-party API keys, client secrets, OAuth tokens, webhook secrets, TOTP secrets and OIDC signing private keys. See `pkg/auth/envelope.go`. `authz keyrotate` re-encrypts envelopes after a KEK rotation.

## Outbound proxy and OAuth refresh

1. Read the Redis hot cache (TTL = expires_at - 5m);
2. Acquire a Redis distributed lock (owner token), coalesced in-process with singleflight;
3. Double-check by re-reading the DB;
4. Single x/oauth2 refresh; an empty refresh_token keeps the old value;
5. `UPDATE ... version = version + 1 WHERE id = ? AND version = ?` (optimistic-lock fencing);
6. Write back to Redis.

The reactive 401 path skips the cache; if the token in the DB has already changed, it reuses it directly, then retries the original request once. A background worker refreshes connections that expire within 10 minutes.

Pools group equivalent stateless credentials. Members have a `priority` (lower first) and a `weight` (how often round robin selects the member). Failover switches on 401/429, and on timeout/5xx only for idempotent methods or requests carrying `Idempotency-Key`. Providers with `stream_request` pass large bodies through without buffering and without failover.

## Inbound webhooks

`/public/webhooks/{app_id}` verifies the provider signature, extracts `external_account_id` with the provider's `webhook_account_id_path`, resolves the owning connection, deduplicates with Redis `SETNX`, and publishes to `webhook.inbound`. The consumer delivers only to projects subscribed to that connection, signing with the project secret (`X-Authz-Signature`, `X-Authz-Event-Time`, `X-Authz-Event-ID`). Failed deliveries end in `webhook.dlq` and can be replayed from the admin console.

## IAM session state machine

`AuthenticationLevel`: 0 None, 1 OneFactor, 2 TwoFactor.

First factor (1FA):

- Argon2id password (`POST /portal/login`).
- External OAuth/OIDC provider (`GET /portal/oauth/:provider/start` and `/callback`). The flow uses `state` stored in Redis and bound to the browser by a cookie, plus PKCE S256. The external identity is matched to an existing local user by verified email (or by a configured username claim); accounts are never created automatically. The resulting session is 1FA, so staff with 2FA still step up.

Second factor / passwordless:

- TOTP (RFC 6238, replay-protected per time step) and recovery codes.
- Passkey as a second factor (`/portal/webauthn/login/*`, requires the 1FA session).
- Passwordless Passkey login (`/portal/webauthn/passwordless/begin` and `/finish`): a discoverable (resident) credential identifies the user without a password. If the authenticator performed user verification, the new session is TwoFactor; otherwise it is OneFactor and step-up still applies.
- Step-up: when a resource requires `two_factor` and the session is OneFactor, the user is sent to `/portal/2fa?rd=...`.

Session tokens are rotated on login and on step-up to prevent session fixation. Redis keys: `session:{sha256(token)}`, `user_sessions:{user_id}`.

## Single logout (SLO) and the iam.slo event

Sessions live in Redis and are checked on every request, so revoking them takes effect immediately on all instances. Whenever a user is signed out everywhere, authz also publishes an `iam.slo` event (`{"user_id", "reason", "revoked_sessions", "time"}`) on the Watermill Redis Stream so other components can react. Reasons include `admin_kick`, `admin_disable`, `admin_user_delete`, `admin_user_update`, `password_reset`, `oidc_logout` and `user_inactive`.

## Access rules

Rules are compiled into an in-memory snapshot (`atomic.Pointer`) whenever they change. Evaluation is first-match-wins by ascending priority; no match means deny. Policies: `bypass`, `one_factor`, `two_factor`, `deny`. Rules match domains (wildcards), resource path regexes, methods, CIDR networks and subjects (`user:alice`, `group:project_a_admins`).

## Admin console RBAC

After the staff + 2FA check, `ProjectRBAC` evaluates group membership:

| Role | Access |
| --- | --- |
| `super_admins` | Everything |
| `security_auditors` | Read-only on every admin page (plus the policy simulator) |
| `project_<id>_admins`, or a group with `project_id` set | Dashboard, playground, and the projects, connections, pools, webhooks and audit pages limited to that project; may change that project's bindings, subscriptions and token, and replay its webhook events |
| `project_<id>_devs` | Same views as project admins, read-only; playground for that project |
| staff without any admin role | Denied |

## Notifications

`pkg/notify` fans events (token refresh failure, rate limiting, regulation lockout, password reset, WebAuthn clone warning) out to any configured channel: generic JSON webhook, WeCom group robot, Feishu custom bot (optional signature secret), and SMTP email. Recent events are kept in memory.
