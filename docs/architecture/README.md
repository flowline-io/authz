# Architecture

```text
Project A/B (pkg/sdk) --> authz [Fiber v3 | Resty v3 proxy | OAuth refresh engine | pkg/iam]
                                   |                         |
                              PostgreSQL (ent)            Redis (locks/sessions/Stream/risk control)
```

## Envelope Encryption
Each ciphertext is encrypted with a random DEK (AES-256-GCM), and the DEK is in turn encrypted by the KEK. The AAD for both is `<row ID>:<key_version>`, so a ciphertext cannot be transplanted across rows or versions. See `pkg/auth/envelope.go`.

## IAM Session State Machine
`AuthenticationLevel`: 0 None → 1 OneFactor (password) → 2 TwoFactor (TOTP / WebAuthn / recovery codes). When stepping up, the session token is rotated to prevent session fixation. Redis keys: `session:{sha256(token)}`, `user_sessions:{user_id}`.

## OAuth Concurrent Refresh Sequence
1. Read the Redis hot cache (TTL = expires_at - 5m);
2. Acquire a Redis distributed lock (owner token), coalesced in-process with singleflight;
3. Double-check by re-reading the DB;
4. Single x/oauth2 refresh; an empty refresh_token keeps the old value;
5. `UPDATE ... version = version + 1 WHERE id = ? AND version = ?`;
6. Write back to Redis.

The reactive 401 path skips the cache; if the token in the DB has already changed, it reuses it directly, then retries the original request once.
