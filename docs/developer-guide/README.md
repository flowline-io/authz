# Developer Guide

## SDK Integration (pkg/sdk)
```go
hub := sdk.New("http://authz.internal:8080", projectToken)
resp, body, err := hub.Conn("github-org-a").Get(ctx, "/user")
client := hub.HTTPClientForConn("github-org-a") // inject into official SDKs
err = sdk.VerifyWebhook(projectWebhookSecret, r.Header, rawBody)
```

Unified login for business applications:
- Mode A: `sdk.TrustedHeaderMiddleware([]string{"10.0.0.0/8"})`
- Mode B: `AuthCodeURL` / `ExchangeCode` / `VerifyIDToken` of `sdk.NewOIDCClient(...)`; `RequireACR("two_factor")` is available.

## Adding a Provider
1. Create the Provider in the admin console: `base_url` must be an origin only, and `auth_type` is one of oauth2/bearer/api_key_header/basic;
2. `auth_config` can set `auth_url`, `token_url`, `auth_style`, `pkce_enabled`, `inject_header`, `inject_prefix`, `webhook_account_id_path`, `webhook_signature_style` (github_sha256 | slack_v0 | plain | none);
3. Create the App and Connection, and add a binding for the project under Projects.

## Local Testing
See docs/testing.
