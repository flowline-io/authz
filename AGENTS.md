# AGENTS.md — 研发规范红线

## 依赖方向
- `cmd` -> `internal/server` -> `internal/{views,store}` & `pkg/*`，单向。
- `pkg/*` 严禁导入 `internal/*` 与 `entgo.io/ent`；持久化接口定义在 pkg，由 `internal/store` 实现。
- `pkg/sdk` 是独立子模块，只能依赖标准库 + `resty.dev/v3` + `bytedance/sonic`。
- 禁止 Node.js 构建链、禁止 gorm、禁止 fosite/dex。

## Fiber v3
- Handler 签名 `func(c fiber.Ctx) error`；`c.Redirect()` 默认返回 303。
- 请求结束后 Fiber 会复用 `fiber.Ctx`：异步任务必须复制 Body/Header，并使用 `context.WithoutCancel` 或独立 context。
- 流式回传使用 `c.SendStream`。

## Resty v3（v3.0.0-rc.4）
- 关闭告警用 `SetLoggerWarnLevel(false)`（没有 `SetDisableWarn`）。
- 流式响应用 `SetResponseDoNotParse(true)`（没有 `SetDoNotParseResponse`）。
- 禁止跟随重定向用 `SetRedirectPolicy(resty.RedirectNoPolicy())`。
- JSON 编解码通过 `AddContentTypeEncoder/Decoder` 接入 sonic。
- 仅当 `len(body) > 0` 时 `SetBody`。

## 安全红线
- 凭证一律 AES-256-GCM 信封加密，AAD = `id + ":" + key_version`；永不回显明文。
- KEK 只能来自 `APPCENTER_KEK` 或 `security.kek_file`。
- SSRF：`base_url` 仅 Origin，拦截 `../`，DNS 解析拒绝内网/回环，匹配 `allowed_hosts`。
- Pool Failover：401/429 可切换；超时/5xx 仅幂等方法或带 `Idempotency-Key` 可切换。
- 不可信来源的 `Remote-*` 必须剥离；`rd` 跳转必须校验白名单。
- 日志与审计使用 `pkg/redact` 脱敏。
- `watermill-redisstream` 的 `Publisher.Close()` 会关闭共享 Redis 客户端，不要在 App 关闭时调用。

## 代码生成
- ent 生成代码禁止手改；templ 生成的 `*_templ.go` 已提交。
