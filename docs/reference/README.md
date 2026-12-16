# Reference

## Configuration

`authz.yaml` holds non-secret runtime configuration. Copy [`docs/authz.example.yaml`](../authz.example.yaml) to `./authz.yaml` to start. Environment variables override the file with the prefix `AUTHZ_`, for example `AUTHZ_DATABASE_DSN` and `AUTHZ_REDIS_ADDR`. The KEK comes from `AUTHZ_KEK` or `security.kek_file`.

| Section | Key | Description |
| --- | --- | --- |
| server | addr, external_url, trusted_proxies, shutdown_timeout, body_limit_mb | Listener, public base URL (used in redirects and callback URLs), trusted proxies for X-Forwarded-For and Remote-*, shutdown grace period, body limit |
| database | dsn, max_open_conns, max_idle_conns | PostgreSQL connection |
| redis | addr, password, db, prefix | Redis connection and key prefix |
| log | level, file, json | Logging |
| session | cookie_name, cookie_domain, cookie_secure, inactivity, expiration, remember_me_duration | Session cookie and TTLs |
| security | kek_file, kek_version, allowed_redirect_hosts, regulation_max_retries, regulation_find_time, regulation_ban_time | KEK file, redirect whitelist, brute-force regulation |
| proxy | egress_proxy_url, timeout, allow_private_upstream, allow_insecure_http | Outbound proxy settings |
| webauthn | rp_id, rp_display_name, rp_origins | WebAuthn relying party |
| oidc | issuer, access_token_ttl, id_token_ttl, refresh_token_ttl, auth_code_ttl | OIDC provider |
| notify | webhook_url | Generic JSON webhook |
| notify | smtp_host, smtp_port, smtp_username, smtp_password, smtp_from, smtp_to, smtp_tls | SMTP email (`smtp_tls`: starttls, tls, none). Prefer `AUTHZ_NOTIFY_SMTP_PASSWORD` |
| notify | wecom_webhook_url | WeCom group robot webhook |
| notify | feishu_webhook_url, feishu_secret | Feishu custom bot webhook and optional signature secret (prefer `AUTHZ_NOTIFY_FEISHU_SECRET`) |
| external_login | providers[] | External OAuth/OIDC first-factor providers |

### external_login.providers[]

| Key | Description |
| --- | --- |
| id | URL-safe identifier used in `/portal/oauth/:provider/...` |
| display_name | Button label on the login page |
| client_id, client_secret | OAuth client credentials. Prefer `AUTHZ_EXTERNAL_LOGIN_<ID>_CLIENT_SECRET` (ID upper-cased, `-` to `_`) |
| auth_url, token_url, userinfo_url | Provider endpoints |
| scopes | Requested scopes |
| email_claim | Userinfo claim holding the email (default `email`, dotted paths allowed). If `email_verified` is present and false, login is refused |
| username_claim | When set, match the local user by username using this claim instead of email |
| allowed_email_domains | Optional list of allowed email domains |
| disable_pkce | Disable PKCE S256 (enabled by default) |

The callback URL registered at the provider is `<external_url>/portal/oauth/<id>/callback`.

## Routes

| Group | Paths | Exposure |
| --- | --- | --- |
| public | `/public/oauth/callback/:app_id`, `/public/webhooks/:app_id` | Public internet, as needed |
| portal | `/portal/*` | Public internet, as needed |
| oidc | `/.well-known/*`, `/oauth2/*` | Public internet, as needed |
| authz | `/api/authz/auth-request`, `/api/authz/forward-auth` | Intranet only |
| proxy | `/v1/proxy/:target_type/:slug/*` (`X-Project-Token`) | Intranet only |
| admin | `/admin/*` | Intranet only, staff + 2FA + project-level RBAC |

### Portal

| Method | Path | Description |
| --- | --- | --- |
| GET/POST | `/portal/login` | Login page / password 1FA |
| GET | `/portal/oauth/:provider/start` | Start external OAuth login (`rd`, `remember=1`) |
| GET | `/portal/oauth/:provider/callback` | External OAuth callback |
| POST | `/portal/webauthn/passwordless/begin`, `/finish` | Passwordless Passkey login (no session required) |
| GET | `/portal/2fa` | Second factor / step-up page |
| POST | `/portal/2fa/totp`, `/portal/2fa/recovery` | TOTP / recovery code |
| POST | `/portal/webauthn/login/begin`, `/finish` | Passkey as second factor (session required) |
| POST | `/portal/webauthn/register/begin`, `/finish` | Passkey enrollment |
| GET/POST | `/portal/reset`, `/portal/reset/confirm` | Password reset |
| GET | `/portal/security` | Security center |

### Admin

| Method | Path | Description |
| --- | --- | --- |
| GET | `/admin/` | Dashboard |
| GET/POST | `/admin/providers`, `/admin/apps`, `/admin/connections`, `/admin/pools`, `/admin/projects` | Integration resources |
| GET/POST | `/admin/connections/:id/credentials` | Rotate connection credentials |
| GET | `/admin/pools/:id/edit` | Pool edit form |
| POST | `/admin/pools/:id/members` | Update pool strategy, enabled state and member weights |
| GET | `/admin/users` | Users and groups |
| GET | `/admin/users/:id/edit`, `/admin/groups/:id/edit` | Edit forms |
| POST | `/admin/users/:id/edit`, `/admin/users/:id/delete` | Update / delete user |
| POST | `/admin/users/:id/kick`, `/disable`, `/enable` | Session and status actions |
| POST | `/admin/groups/:id/edit`, `/admin/groups/:id/delete` | Update / delete group |
| GET | `/admin/rules` | Access rules |
| GET/POST | `/admin/rules/:id/edit` | Edit a rule |
| POST | `/admin/rules/reorder` | Save drag-and-drop order (`order` = comma-separated rule IDs) |
| POST | `/admin/rules/:id/:op` | `up`, `down`, `toggle`, `delete` |
| POST | `/admin/rules/simulate` | Policy simulator |
| GET/POST | `/admin/oidc-clients...` | OIDC clients and key rotation |
| GET/POST | `/admin/webhooks`, `/admin/webhooks/:id/replay` | Webhook events |
| GET | `/admin/audit` | Audit log |
| GET/POST | `/admin/playground` | API playground |

## Proxy error codes

`missing_project_token`, `invalid_project_token`, `forbidden`, `method_not_allowed`, `target_not_found`, `rate_limited` (429), `invalid_target`, `connection_unavailable`, `no_available_connection`, `upstream_error`.

## AuditLog fields

`action_type` (proxy, admin_op, auth, oidc), `action`, `project_id`, `connection_id`, `actor_user_id`, `actor_username`, `auth_level` (none, 1FA, 2FA, api_token), `matched_rule_id`, `client_ip`, `request_summary`, `status_code`, `latency_ms`.

Notable `action` values: `login_1fa`, `login_1fa_oauth_<provider>`, `login_passwordless_passkey`, `login_failed`, `login_locked`, `login_external_failed`, `login_passkey_failed`, `login_2fa_<method>`, `2fa_failed`, `webauthn_clone_detected`, `admin_denied_external`, `admin_denied_rbac`, and admin operations such as `user_update`, `group_delete`, `rule_update`, `rule_reorder`, `connection_credentials_rotate`, `pool_update`.

## Event topics

| Topic | Payload |
| --- | --- |
| `webhook.inbound` | Inbound webhook message for delivery |
| `webhook.dlq` | Dead-lettered deliveries |
| `iam.slo` | `{"user_id", "reason", "revoked_sessions", "time"}`; metadata `reason` |

## Internal webhook signature

Headers: `X-Authz-Signature: sha256=<hex>`, `X-Authz-Event-Time`, `X-Authz-Event-ID`.
Signature = HMAC-SHA256(project_secret, `timestamp + "." + event_id + "." + body`), time window 5 minutes.

## Notification payloads

- Generic webhook: JSON event `{"type", "severity", "title", "message", "fields", "time"}`.
- WeCom: `{"msgtype":"text","text":{"content":"..."}}`.
- Feishu: `{"msg_type":"text","content":{"text":"..."}}`, plus `timestamp` and `sign` when `feishu_secret` is set.
- SMTP: plain-text email.
