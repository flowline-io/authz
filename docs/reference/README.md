# 参考

## 配置
见根目录 `appcenter.yaml`。环境变量前缀 `APPCENTER_`，例如 `APPCENTER_DATABASE_DSN`、`APPCENTER_REDIS_ADDR`。KEK：`APPCENTER_KEK`。

## 主要路由
| 分组 | 路径 | 暴露范围 |
| --- | --- | --- |
| public | `/public/oauth/callback/:app_id`、`/public/webhooks/:app_id` | 公网按需 |
| portal | `/portal/*` | 公网按需 |
| oidc | `/.well-known/*`、`/oauth2/*` | 公网按需 |
| authz | `/api/authz/auth-request`、`/api/authz/forward-auth` | 仅内网 |
| proxy | `/v1/proxy/:target_type/:slug/*`（`X-Project-Token`） | 仅内网 |
| admin | `/admin/*` | 仅内网，staff + 2FA |

## 代理错误码
`missing_project_token`、`invalid_project_token`、`forbidden`、`method_not_allowed`、`target_not_found`、`rate_limited`(429)、`invalid_target`、`connection_unavailable`、`no_available_connection`、`upstream_error`。

## AuditLog 字段
`action_type`(proxy|admin_op|auth|oidc)、`action`、`project_id`、`connection_id`、`actor_user_id`、`actor_username`、`auth_level`(none|1FA|2FA|api_token)、`matched_rule_id`、`client_ip`、`request_summary`、`status_code`、`latency_ms`。

## 内部 Webhook 签名
请求头：`X-AppCenter-Signature: sha256=<hex>`、`X-AppCenter-Event-Time`、`X-AppCenter-Event-ID`。
签名 = HMAC-SHA256(project_secret, `timestamp + "." + event_id + "." + body`)，时间窗口 5 分钟。
