# AppCenter 统一集成代理与身份认证平台

基于 Go 1.27.4 的单二进制集成与统一认证中台：第三方凭证信封加密托管、多实例/账号池出向代理、并发安全 OAuth2 刷新、Webhook 精确路由分发，以及 Authelia 风格的 IAM/SSO（1FA/2FA、WebAuthn、ForwardAuth、OIDC 1.0）。

## 技术栈

Fiber v3 · Resty v3 · sonic · ent + pgx/v5 · go-redis/v9 · Watermill + Redis Stream · x/oauth2 · Argon2id · go-webauthn · templ + HTMX（无 Node 构建链）· fx · cobra/viper

依赖约束：禁止 Node.js/npm 构建链；禁止 gorm；`pkg/sdk` 仅依赖标准库 + `resty.dev/v3` + `bytedance/sonic`。

## 快速开始

```bash
# 1. 生成 KEK（base64 的 32 字节），不要写入配置文件或提交
export APPCENTER_KEK=$(openssl rand -base64 32)

# 2. 启动依赖（或使用 deployments/docker-compose.yaml）
docker run -d -p 5432:5432 -e POSTGRES_USER=appcenter -e POSTGRES_PASSWORD=appcenter -e POSTGRES_DB=appcenter postgres:16-alpine
docker run -d -p 6379:6379 redis:7-alpine

# 3. 迁移并初始化首位超级管理员
go run ./cmd/appcenter migrate
go run ./cmd/appcenter bootstrap --username admin --email admin@example.com
# 密码来自 APPCENTER_BOOTSTRAP_ADMIN_PASS，未设置则随机生成并只显示一次

# 4. 启动
go run ./cmd/appcenter serve -c appcenter.yaml
```

本地 http 开发时请将 `session.cookie_secure` 设为 `false`。

登录后访问 `/portal/security` 绑定 TOTP 或 Passkey；`/admin/*` 要求 staff 身份且完成 2FA。

## 命令

| 命令 | 说明 |
| --- | --- |
| `serve` | 启动 Fiber v3 与后台 Worker（预刷新、Webhook 消费） |
| `migrate` | Ent Schema 迁移 |
| `bootstrap` | 冷启动首位 super_admins 用户 |
| `keyrotate` | 信封重加密 + OIDC 签名密钥轮换 |
| `version` | 版本信息 |

## 工程任务

```bash
task gen        # ent + templ 代码生成
task lint
task test:unit
task test:spec  # 需要 Docker（testcontainers）
task build
```

> ent v0.14.6 自带的 `golang.org/x/tools` v0.30 无法解析 Go 1.27 的导出数据。若 `ent generate` 报 `package "context" without types`，请用新版 x/tools 重新构建 ent CLI。生成代码已提交，正常编译不需要运行 ent。

无 Docker 时可使用外部实例运行集成测试：

```bash
APPCENTER_TEST_PG_DSN=postgres://... APPCENTER_TEST_REDIS_ADDR=127.0.0.1:6379 go test ./tests/specs/...
```

## 目录

见 [AGENTS.md](AGENTS.md) 与 [docs/](docs/)。
