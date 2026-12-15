# 开发者指南

## SDK 接入（pkg/sdk）
```go
hub := sdk.New("http://appcenter.internal:8080", projectToken)
resp, body, err := hub.Conn("github-org-a").Get(ctx, "/user")
client := hub.HTTPClientForConn("github-org-a") // 注入官方 SDK
err = sdk.VerifyWebhook(projectWebhookSecret, r.Header, rawBody)
```

业务侧统一登录：
- 模式 A：`sdk.TrustedHeaderMiddleware([]string{"10.0.0.0/8"})`
- 模式 B：`sdk.NewOIDCClient(...)` 的 `AuthCodeURL` / `ExchangeCode` / `VerifyIDToken`，可 `RequireACR("two_factor")`。

## 新增 Provider
1. 管理台创建 Provider：`base_url` 仅 Origin，`auth_type` 为 oauth2/bearer/api_key_header/basic；
2. `auth_config` 可配置 `auth_url`、`token_url`、`auth_style`、`pkce_enabled`、`inject_header`、`inject_prefix`、`webhook_account_id_path`、`webhook_signature_style`（github_sha256 | slack_v0 | plain | none）；
3. 创建 App 与 Connection，并在 Projects 中为项目添加绑定。

## 本地测试
见 docs/testing。
