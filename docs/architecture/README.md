# 架构

```text
Project A/B (pkg/sdk) --> AppCenter [Fiber v3 | Resty v3 代理 | OAuth 刷新引擎 | pkg/iam]
                                      |                         |
                                 PostgreSQL (ent)            Redis (锁/会话/Stream/风控)
```

## 信封加密
每条密文使用随机 DEK（AES-256-GCM）加密，DEK 再由 KEK 加密。两者的 AAD 均为 `<行ID>:<key_version>`，因此密文无法跨行或跨版本移植。见 `pkg/auth/envelope.go`。

## IAM 会话状态机
`AuthenticationLevel`：0 None → 1 OneFactor（密码）→ 2 TwoFactor（TOTP / WebAuthn / 恢复码）。升阶时轮换会话 Token 防会话固定。Redis 键：`session:{sha256(token)}`、`user_sessions:{user_id}`。

## OAuth 并发刷新时序
1. 读 Redis 热缓存（TTL = expires_at - 5m）；
2. 获取 Redis 分布式锁（Owner Token），进程内 singleflight 合并；
3. Double-Check 重新读取 DB；
4. x/oauth2 单次刷新，空 refresh_token 保留旧值；
5. `UPDATE ... version = version + 1 WHERE id = ? AND version = ?`；
6. 写回 Redis。
401 被动路径跳过缓存，若 DB 中 token 已变化则直接复用，然后重试原请求一次。
