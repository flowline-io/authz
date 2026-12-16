# Developer Guide

## SDK integration (pkg/sdk)

```go
hub := sdk.New("http://authz.internal:6246", projectToken)
resp, body, err := hub.Conn("github-org-a").Get(ctx, "/user")
client := hub.HTTPClientForConn("github-org-a") // inject into official SDKs
err = sdk.VerifyWebhook(projectWebhookSecret, r.Header, rawBody)
```

Unified login for business applications:

- Mode A: `sdk.TrustedHeaderMiddleware([]string{"10.0.0.0/8"})`
- Mode B: `AuthCodeURL` / `ExchangeCode` / `VerifyIDToken` of `sdk.NewOIDCClient(...)`; `RequireACR("two_factor")` is available.

## Adding a Provider

1. Create the Provider in the admin console: `base_url` must be an origin only, and `auth_type` is one of oauth2, bearer, api_key_header, basic.
2. `auth_config` can set `auth_url`, `token_url`, `auth_style`, `pkce_enabled`, `inject_header`, `inject_prefix`, `webhook_account_id_path`, `webhook_signature_style` (github_sha256, slack_v0, plain, none).
3. Create the App and Connection, and add a binding for the project under Projects.

## Configuring external login (1FA)

Add providers under `external_login.providers` in `authz.yaml` (see docs/reference). Register `<external_url>/portal/oauth/<id>/callback` at the provider. Create local users with the same email address as the external identity beforehand; authz does not provision users automatically.

## Project-level admin roles

Assign `project_<id>_admins` or `project_<id>_devs` to staff users, or create a group with `project_id` set to the project. Group membership is re-read on every request, so changes apply immediately.

## Subscribing to SLO events

The `iam.slo` Redis Stream receives an event whenever a user is signed out everywhere. Use a Watermill Redis Stream subscriber with your own consumer group.

## Code generation

`task gen` regenerates ent and templ code. Generated files are committed.

## Local testing

See docs/testing.
