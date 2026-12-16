# AGENTS.md — Engineering Rules and Red Lines

## Decisions and docs

- Non-trivial changes include an Agent Note in the same change. [scope](.agents/notes/README.md)
- Standing orders stay here (short). Decision rationale lives in [Agent Notes](.agents/notes/README.md); do not restate trade-offs in this file.

## Dependency Direction
- `cmd` -> `internal/server` -> `internal/{views,store}` & `pkg/*`, one-way only.
- `pkg/*` must never import `internal/*` or `entgo.io/ent`; persistence interfaces are defined in pkg and implemented by `internal/store`.
- `pkg/sdk` is an independent sub-module and may only depend on the standard library + `resty.dev/v3` + `bytedance/sonic`.
- No Node.js build chain, no gorm, no fosite/dex.

## Fiber v3
- Handler signature: `func(c fiber.Ctx) error`; `c.Redirect()` returns 303 by default.
- After a request finishes, Fiber reuses `fiber.Ctx`: asynchronous tasks must copy the Body/Headers and use `context.WithoutCancel` or an independent context.
- Use `c.SendStream` for streaming responses.

## Resty v3 (v3.0.0-rc.4)
- Disable warnings with `SetLoggerWarnLevel(false)` (there is no `SetDisableWarn`).
- For streaming responses use `SetResponseDoNotParse(true)` (there is no `SetDoNotParseResponse`).
- Disable following redirects with `SetRedirectPolicy(resty.RedirectNoPolicy())`.
- JSON encoding/decoding is wired to sonic via `AddContentTypeEncoder/Decoder`.
- Call `SetBody` only when `len(body) > 0`.

## Security Red Lines
- All credentials are envelope-encrypted with AES-256-GCM, AAD = `id + ":" + key_version`; plaintext is never echoed back.
- The KEK may only come from `AUTHZ_KEK` or `security.kek_file`.
- SSRF: `base_url` must be an origin only; block `../`; DNS resolution rejects private/loopback addresses; must match `allowed_hosts`.
- Pool Failover: 401/429 may trigger a switch; on timeout/5xx, only idempotent methods or requests carrying `Idempotency-Key` may switch.
- `Remote-*` headers from untrusted sources must be stripped; `rd` redirects must be checked against the whitelist.
- Logs and audit records are redacted with `pkg/redact`.
- `Publisher.Close()` of `watermill-redisstream` closes the shared Redis client; do not call it when the App shuts down.

## Code Generation
- Do not hand-edit ent generated code; templ-generated `*_templ.go` files are committed.

## See also

- Agent Notes: [.agents/notes/README.md](.agents/notes/README.md)
