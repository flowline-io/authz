# 测试

## 环境
`task test:spec` 使用 testcontainers-go 启动 PostgreSQL 16 与 Redis 7，需要 Docker。
没有 Docker 时设置 `APPCENTER_TEST_PG_DSN` 与 `APPCENTER_TEST_REDIS_ADDR` 使用外部实例。

## 11 个 Spec
1. OAuth 并发旋转竞争：50 并发仅 1 次刷新，version +1
2. 空 refresh_token 保留
3. 401 被动强制刷新并重试
4. 同 App 多账号 Webhook 隔离
5. Pool Failover 幂等红线
6. SSRF 与信封 AAD 防篡改
7. ForwardAuth 规则链与 Step-up
8. 可信头防伪造与 Open Redirect
9. TOTP 防重放与 WebAuthn SignCount 标记
10. Regulation 防爆破与 SLO 全端踢人
11. OIDC PKCE + two_factor ACR + 密钥轮换
