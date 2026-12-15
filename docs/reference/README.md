# Reference

## Configuration
See `authz.yaml` in the repository root. The environment variable prefix is `AUTHZ_`, for example `AUTHZ_DATABASE_DSN` and `AUTHZ_REDIS_ADDR`. KEK: `AUTHZ_KEK`.

## Main Routes
| Group | Paths | Exposure |
| --- | --- | --- |
| public | `/public/oauth/callback/:app_id`, `/public/webhooks/:app_id` | Public internet, as needed |
| portal | `/portal/*` | Public internet, as needed |
| oidc | `/.well-known/*`, `/oauth2/*` | Public internet, as needed |
| authz | `/api/authz/auth-request`, `/api/authz/forward-auth` | Intranet only |
| proxy | `/v1/proxy/:target_type/:slug/*` (`X-Project-Token`) | Intranet only |
| admin | `/admin/*` | Intranet only, staff + 2FA |

## Proxy Error Codes
`missing_project_token`, `invalid_project_token`, `forbidden`, `method_not_allowed`, `target_not_found`, `rate_limited` (429), `invalid_target`, `connection_unavailable`, `no_available_connection`, `upstream_error`.

## AuditLog Fields
`action_type` (proxy|admin_op|auth|oidc), `action`, `project_id`, `connection_id`, `actor_user_id`, `actor_username`, `auth_level` (none|1FA|2FA|api_token), `matched_rule_id`, `client_ip`, `request_summary`, `status_code`, `latency_ms`.

## Internal Webhook Signature
Headers: `X-Authz-Signature: sha256=<hex>`, `X-Authz-Event-Time`, `X-Authz-Event-ID`.
Signature = HMAC-SHA256(project_secret, `timestamp + "." + event_id + "." + body`), time window 5 minutes.
