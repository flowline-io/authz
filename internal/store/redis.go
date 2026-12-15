package store

import (
	"context"
	"fmt"
	"time"

	"github.com/bytedance/sonic"
	"github.com/redis/go-redis/v9"

	"authz/pkg/auth"
	"authz/pkg/config"
	"authz/pkg/iam/session"
)

// Redis wraps the go-redis client: distributed locks, token hot cache, token-bucket limits, Regulation, Session, idempotency.
type Redis struct {
	Client redis.UniversalClient
	Prefix string
}

func OpenRedis(ctx context.Context, cfg config.RedisConfig) (*Redis, error) {
	c := redis.NewClient(&redis.Options{Addr: cfg.Addr, Password: cfg.Password, DB: cfg.DB})
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := c.Ping(pctx).Err(); err != nil {
		return nil, fmt.Errorf("store: failed to connect to Redis: %w", err)
	}
	prefix := cfg.Prefix
	if prefix == "" {
		prefix = "authz:"
	}
	return &Redis{Client: c, Prefix: prefix}, nil
}

func (r *Redis) k(key string) string { return r.Prefix + key }

// ---------- Distributed lock (owner token) ----------

var unlockScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
  return redis.call("DEL", KEYS[1])
end
return 0`)

func (r *Redis) Acquire(ctx context.Context, key, owner string, ttl time.Duration) (bool, error) {
	return r.Client.SetNX(ctx, r.k("lock:"+key), owner, ttl).Result()
}

func (r *Redis) Release(ctx context.Context, key, owner string) error {
	return unlockScript.Run(ctx, r.Client, []string{r.k("lock:" + key)}, owner).Err()
}

// ---------- Token hot cache ----------

func (r *Redis) GetToken(ctx context.Context, connID string) (*auth.Credentials, error) {
	b, err := r.Client.Get(ctx, r.k("token:"+connID)).Bytes()
	if err == redis.Nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c auth.Credentials
	if err := sonic.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func (r *Redis) SetToken(ctx context.Context, connID string, c *auth.Credentials, ttl time.Duration) error {
	b, err := sonic.Marshal(c)
	if err != nil {
		return err
	}
	return r.Client.Set(ctx, r.k("token:"+connID), b, ttl).Err()
}

func (r *Redis) DeleteToken(ctx context.Context, connID string) error {
	return r.Client.Del(ctx, r.k("token:"+connID)).Err()
}

// ---------- Dual token bucket (Redis Lua) ----------

var tokenBucketScript = redis.NewScript(`
local rate = tonumber(ARGV[1])
local now = tonumber(ARGV[2])
local burst = tonumber(ARGV[3])
local data = redis.call("HMGET", KEYS[1], "tokens", "ts")
local tokens = tonumber(data[1])
local ts = tonumber(data[2])
if tokens == nil then tokens = burst; ts = now end
local delta = math.max(0, now - ts) / 1000.0
tokens = math.min(burst, tokens + delta * rate)
local allowed = 0
if tokens >= 1 then tokens = tokens - 1; allowed = 1 end
redis.call("HSET", KEYS[1], "tokens", tokens, "ts", now)
redis.call("PEXPIRE", KEYS[1], math.ceil(burst / rate * 1000) + 1000)
return allowed`)

// Allow applies token-bucket rate limiting; qps<=0 means unlimited.
func (r *Redis) Allow(ctx context.Context, key string, qps int) (bool, error) {
	if qps <= 0 {
		return true, nil
	}
	burst := qps
	res, err := tokenBucketScript.Run(ctx, r.Client, []string{r.k("rl:" + key)}, qps, time.Now().UnixMilli(), burst).Int()
	if err != nil {
		return false, err
	}
	return res == 1, nil
}

// IncrStat increments stats (admin QPS/429 display).
func (r *Redis) IncrStat(ctx context.Context, name string) {
	key := r.k("stat:" + name + ":" + time.Now().Format("2006010215"))
	pipe := r.Client.TxPipeline()
	pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, 48*time.Hour)
	_, _ = pipe.Exec(ctx)
}

func (r *Redis) GetStat(ctx context.Context, name string) int64 {
	key := r.k("stat:" + name + ":" + time.Now().Format("2006010215"))
	n, _ := r.Client.Get(ctx, key).Int64()
	return n
}

// ---------- Pool member cooldown ----------

func (r *Redis) Cool(ctx context.Context, connID string, d time.Duration) {
	_ = r.Client.Set(ctx, r.k("cool:"+connID), "1", d).Err()
}

func (r *Redis) IsCooling(ctx context.Context, connID string) bool {
	n, _ := r.Client.Exists(ctx, r.k("cool:"+connID)).Result()
	return n > 0
}

// ---------- Webhook idempotency ----------

func (r *Redis) FirstSeen(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	return r.Client.SetNX(ctx, r.k("idem:"+key), "1", ttl).Result()
}

// ---------- TOTP replay protection ----------

func (r *Redis) MarkUsed(ctx context.Context, userID string, step int64, ttl time.Duration) (bool, error) {
	return r.Client.SetNX(ctx, r.k(fmt.Sprintf("totp_used:%s:%d", userID, step)), "1", ttl).Result()
}

// ---------- Regulation sliding window ----------

func (r *Redis) AddFailure(ctx context.Context, key string, window time.Duration) (int, error) {
	k := r.k(key + ":fails")
	now := time.Now().UnixMilli()
	pipe := r.Client.TxPipeline()
	pipe.ZRemRangeByScore(ctx, k, "0", fmt.Sprint(now-window.Milliseconds()))
	pipe.ZAdd(ctx, k, redis.Z{Score: float64(now), Member: fmt.Sprintf("%d-%d", now, time.Now().UnixNano())})
	cnt := pipe.ZCard(ctx, k)
	pipe.Expire(ctx, k, window*2)
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, err
	}
	return int(cnt.Val()), nil
}

func (r *Redis) BannedUntil(ctx context.Context, key string) (time.Time, bool, error) {
	ttl, err := r.Client.PTTL(ctx, r.k(key+":ban")).Result()
	if err != nil {
		return time.Time{}, false, err
	}
	if ttl <= 0 {
		return time.Time{}, false, nil
	}
	return time.Now().Add(ttl), true, nil
}

func (r *Redis) Ban(ctx context.Context, key string, d time.Duration) error {
	return r.Client.Set(ctx, r.k(key+":ban"), "1", d).Err()
}

func (r *Redis) Reset(ctx context.Context, key string) error {
	return r.Client.Del(ctx, r.k(key+":fails"), r.k(key+":ban")).Err()
}

// ---------- Generic KV (WebAuthn challenge / password reset) ----------

func (r *Redis) PutKV(ctx context.Context, key string, val []byte, ttl time.Duration) error {
	return r.Client.Set(ctx, r.k("kv:"+key), val, ttl).Err()
}

// TakeKV reads and deletes (one-time consume).
func (r *Redis) TakeKV(ctx context.Context, key string) ([]byte, error) {
	b, err := r.Client.GetDel(ctx, r.k("kv:"+key)).Bytes()
	if err == redis.Nil {
		return nil, nil
	}
	return b, err
}

// ---------- Session Store ----------

type SessionStore struct{ r *Redis }

func (r *Redis) Sessions() *SessionStore { return &SessionStore{r: r} }

func (s *SessionStore) Save(ctx context.Context, id string, st *session.SessionState, ttl time.Duration) error {
	if ttl <= 0 {
		return s.Delete(ctx, id)
	}
	b, err := sonic.Marshal(st)
	if err != nil {
		return err
	}
	pipe := s.r.Client.TxPipeline()
	pipe.Set(ctx, s.r.k("session:"+id), b, ttl)
	uk := s.r.k("user_sessions:" + st.UserID)
	pipe.SAdd(ctx, uk, id)
	pipe.Expire(ctx, uk, 31*24*time.Hour)
	_, err = pipe.Exec(ctx)
	return err
}

func (s *SessionStore) Load(ctx context.Context, id string) (*session.SessionState, error) {
	b, err := s.r.Client.Get(ctx, s.r.k("session:"+id)).Bytes()
	if err == redis.Nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st session.SessionState
	if err := sonic.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (s *SessionStore) Delete(ctx context.Context, id string) error {
	st, _ := s.Load(ctx, id)
	pipe := s.r.Client.TxPipeline()
	pipe.Del(ctx, s.r.k("session:"+id))
	if st != nil {
		pipe.SRem(ctx, s.r.k("user_sessions:"+st.UserID), id)
	}
	_, err := pipe.Exec(ctx)
	return err
}

func (s *SessionStore) ListByUser(ctx context.Context, userID string) (map[string]*session.SessionState, error) {
	ids, err := s.r.Client.SMembers(ctx, s.r.k("user_sessions:"+userID)).Result()
	if err != nil {
		return nil, err
	}
	out := map[string]*session.SessionState{}
	for _, id := range ids {
		st, err := s.Load(ctx, id)
		if err != nil {
			return nil, err
		}
		if st == nil {
			_ = s.r.Client.SRem(ctx, s.r.k("user_sessions:"+userID), id).Err()
			continue
		}
		out[id] = st
	}
	return out, nil
}

func (s *SessionStore) DeleteAllByUser(ctx context.Context, userID string) (int, error) {
	uk := s.r.k("user_sessions:" + userID)
	ids, err := s.r.Client.SMembers(ctx, uk).Result()
	if err != nil {
		return 0, err
	}
	keys := []string{uk}
	for _, id := range ids {
		keys = append(keys, s.r.k("session:"+id))
	}
	if err := s.r.Client.Del(ctx, keys...).Err(); err != nil {
		return 0, err
	}
	return len(ids), nil
}

// ---------- OIDC Grant Store ----------

type GrantStore struct{ r *Redis }

func (r *Redis) Grants() *GrantStore { return &GrantStore{r: r} }

func (g *GrantStore) key(kind, k string) string { return g.r.k("oidc:" + kind + ":" + k) }

func (g *GrantStore) Put(ctx context.Context, kind, key string, value []byte, ttl time.Duration) error {
	return g.r.Client.Set(ctx, g.key(kind, key), value, ttl).Err()
}

func (g *GrantStore) Take(ctx context.Context, kind, key string) ([]byte, error) {
	b, err := g.r.Client.GetDel(ctx, g.key(kind, key)).Bytes()
	if err == redis.Nil {
		return nil, nil
	}
	return b, err
}

func (g *GrantStore) Get(ctx context.Context, kind, key string) ([]byte, error) {
	b, err := g.r.Client.Get(ctx, g.key(kind, key)).Bytes()
	if err == redis.Nil {
		return nil, nil
	}
	return b, err
}

func (g *GrantStore) Delete(ctx context.Context, kind, key string) error {
	return g.r.Client.Del(ctx, g.key(kind, key)).Err()
}
