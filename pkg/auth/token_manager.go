package auth

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// Credentials is the plaintext credential structure for a connection (decrypted only in memory).
type Credentials struct {
	AccessToken  string            `json:"access_token,omitempty"`
	RefreshToken string            `json:"refresh_token,omitempty"`
	TokenType    string            `json:"token_type,omitempty"`
	ExpiresAt    time.Time         `json:"expires_at,omitzero"`
	APIKey       string            `json:"api_key,omitempty"`
	Username     string            `json:"username,omitempty"`
	Password     string            `json:"password,omitempty"`
	Scopes       []string          `json:"scopes,omitempty"`
	Extra        map[string]string `json:"extra,omitempty"`
}

// Connection is the connection view required by TokenManager.
type Connection struct {
	ID          string
	Slug        string
	ProviderID  string
	AppID       string
	Status      string
	Version     int64
	ExpiresAt   time.Time
	Credentials Credentials
}

const (
	StatusActive        = "active"
	StatusExpired       = "expired"
	StatusRefreshFailed = "refresh_failed"
	StatusDisabled      = "disabled"
)

var (
	ErrVersionConflict = errors.New("auth: optimistic lock version conflict")
	ErrNotFound        = errors.New("auth: connection not found")
	ErrLockTimeout     = errors.New("auth: timed out acquiring distributed lock")
	ErrNoRefreshToken  = errors.New("auth: connection has no refresh_token")
	ErrRefreshFailed   = errors.New("auth: refresh failed")
	ErrConnUnavailable = errors.New("auth: connection unavailable")
)

// TokenRepository is implemented by internal/store.
type TokenRepository interface {
	GetConnection(ctx context.Context, id string) (*Connection, error)
	// UpdateCredentials runs UPDATE ... SET version = version + 1 WHERE id = $1 AND version = $2.
	UpdateCredentials(ctx context.Context, id string, expectedVersion int64, creds Credentials, expiresAt time.Time) error
	MarkRefreshFailed(ctx context.Context, id string, reason string) error
	// ListExpiring returns active OAuth connections expiring before the given time.
	ListExpiring(ctx context.Context, before time.Time) ([]*Connection, error)
}

// Locker is a Redis distributed lock with an owner token.
type Locker interface {
	Acquire(ctx context.Context, key, owner string, ttl time.Duration) (bool, error)
	Release(ctx context.Context, key, owner string) error
}

// TokenCache is the token hot cache.
type TokenCache interface {
	GetToken(ctx context.Context, connID string) (*Credentials, error) // cache miss returns nil, nil
	SetToken(ctx context.Context, connID string, c *Credentials, ttl time.Duration) error
	DeleteToken(ctx context.Context, connID string) error
}

// Refresher calls the upstream refresh endpoint (based on x/oauth2).
type Refresher interface {
	Refresh(ctx context.Context, conn *Connection) (*Credentials, error)
}

// RefreshFailureNotifier is the refresh-failure alert callback.
type RefreshFailureNotifier func(ctx context.Context, connID, reason string)

// TokenManagerOptions holds configuration.
type TokenManagerOptions struct {
	RefreshAhead time.Duration // proactive refresh window; default 5 minutes
	LockTTL      time.Duration // default 30 seconds
	LockWait     time.Duration // max time to wait for the lock; default 20 seconds
	OnFailure    RefreshFailureNotifier
}

// TokenManager implements Redis hot cache -> distributed lock -> double-check -> single refresh -> optimistic-lock writeback.
type TokenManager struct {
	repo    TokenRepository
	locker  Locker
	cache   TokenCache
	refresh Refresher
	opts    TokenManagerOptions
	sf      singleflight.Group
	now     func() time.Time
	mu      sync.Mutex
}

func NewTokenManager(repo TokenRepository, locker Locker, cache TokenCache, refresher Refresher, opts TokenManagerOptions) *TokenManager {
	if opts.RefreshAhead <= 0 {
		opts.RefreshAhead = 5 * time.Minute
	}
	if opts.LockTTL <= 0 {
		opts.LockTTL = 30 * time.Second
	}
	if opts.LockWait <= 0 {
		opts.LockWait = 20 * time.Second
	}
	return &TokenManager{repo: repo, locker: locker, cache: cache, refresh: refresher, opts: opts, now: time.Now}
}

func lockKey(id string) string { return "oauth:refresh:" + id }

func (m *TokenManager) needsRefresh(c *Credentials) bool {
	if c.ExpiresAt.IsZero() {
		return false
	}
	return !m.now().Before(c.ExpiresAt.Add(-m.opts.RefreshAhead))
}

// AccessToken returns a usable access token (proactive refresh path).
func (m *TokenManager) AccessToken(ctx context.Context, connID string) (*Credentials, error) {
	if m.cache != nil {
		if c, err := m.cache.GetToken(ctx, connID); err == nil && c != nil && !m.needsRefresh(c) {
			return c, nil
		}
	}
	conn, err := m.repo.GetConnection(ctx, connID)
	if err != nil {
		return nil, err
	}
	if conn.Status == StatusDisabled {
		return nil, ErrConnUnavailable
	}
	if conn.Credentials.RefreshToken == "" || !m.needsRefresh(&conn.Credentials) {
		m.cachePut(ctx, connID, &conn.Credentials)
		return &conn.Credentials, nil
	}
	v, err, _ := m.sf.Do(connID, func() (any, error) {
		return m.refreshLocked(context.WithoutCancel(ctx), connID, "", false)
	})
	if err != nil {
		return nil, err
	}
	return v.(*Credentials), nil
}

// ForceRefresh is the passive 401 refresh path: skip local cache; if DB token was already replaced with a value different from stale, reuse it (coalesced refresh).
func (m *TokenManager) ForceRefresh(ctx context.Context, connID, staleAccessToken string) (*Credentials, error) {
	v, err, _ := m.sf.Do("force:"+connID, func() (any, error) {
		return m.refreshLocked(context.WithoutCancel(ctx), connID, staleAccessToken, true)
	})
	if err != nil {
		return nil, err
	}
	return v.(*Credentials), nil
}

func (m *TokenManager) cachePut(ctx context.Context, id string, c *Credentials) {
	if m.cache == nil {
		return
	}
	ttl := 10 * time.Minute
	if !c.ExpiresAt.IsZero() {
		ttl = c.ExpiresAt.Add(-m.opts.RefreshAhead).Sub(m.now())
		if ttl <= 0 {
			return
		}
	}
	_ = m.cache.SetToken(context.WithoutCancel(ctx), id, c, ttl)
}

// refreshLocked acquires the distributed lock, then double-checks and refreshes once.
func (m *TokenManager) refreshLocked(ctx context.Context, connID, stale string, force bool) (*Credentials, error) {
	owner, err := RandomToken(16)
	if err != nil {
		return nil, err
	}
	if early, err := m.waitRefreshLock(ctx, connID, stale, force, owner); early != nil || err != nil {
		return early, err
	}
	defer func() { _ = m.locker.Release(context.WithoutCancel(ctx), lockKey(connID), owner) }()

	conn, err := m.repo.GetConnection(ctx, connID)
	if err != nil {
		return nil, err
	}
	if conn.Status == StatusDisabled {
		return nil, ErrConnUnavailable
	}
	if force {
		if stale != "" && conn.Credentials.AccessToken != stale {
			m.cachePut(ctx, connID, &conn.Credentials)
			return &conn.Credentials, nil
		}
	} else if !m.needsRefresh(&conn.Credentials) {
		m.cachePut(ctx, connID, &conn.Credentials)
		return &conn.Credentials, nil
	}
	if conn.Credentials.RefreshToken == "" {
		return nil, ErrNoRefreshToken
	}
	return m.refreshWithRetry(ctx, connID, conn)
}

// waitRefreshLock spins until the lock is held, or returns credentials another holder already refreshed.
func (m *TokenManager) waitRefreshLock(ctx context.Context, connID, stale string, force bool, owner string) (*Credentials, error) {
	deadline := time.Now().Add(m.opts.LockWait)
	for {
		ok, err := m.locker.Acquire(ctx, lockKey(connID), owner, m.opts.LockTTL)
		if err != nil {
			return nil, err
		}
		if ok {
			return nil, nil
		}
		if time.Now().After(deadline) {
			return nil, ErrLockTimeout
		}
		// If another lock holder finished refreshing while waiting, use that result directly.
		if c, err := m.repo.GetConnection(ctx, connID); err == nil {
			if force && stale != "" && c.Credentials.AccessToken != stale {
				return &c.Credentials, nil
			}
			if !force && !m.needsRefresh(&c.Credentials) {
				return &c.Credentials, nil
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (m *TokenManager) refreshWithRetry(ctx context.Context, connID string, conn *Connection) (*Credentials, error) {
	for attempt := 0; attempt < 3; attempt++ {
		newTok, err := m.refresh.Refresh(ctx, conn)
		if err != nil {
			reason := err.Error()
			_ = m.repo.MarkRefreshFailed(ctx, connID, reason)
			if m.cache != nil {
				_ = m.cache.DeleteToken(ctx, connID)
			}
			if m.opts.OnFailure != nil {
				m.opts.OnFailure(ctx, connID, reason)
			}
			return nil, fmt.Errorf("%w: %v", ErrRefreshFailed, err)
		}
		merged := *newTok
		// Keep the old refresh_token when upstream does not return a new one.
		if merged.RefreshToken == "" {
			merged.RefreshToken = conn.Credentials.RefreshToken
		}
		if merged.APIKey == "" {
			merged.APIKey = conn.Credentials.APIKey
		}
		err = m.repo.UpdateCredentials(ctx, connID, conn.Version, merged, merged.ExpiresAt)
		if errors.Is(err, ErrVersionConflict) {
			conn, err = m.repo.GetConnection(ctx, connID)
			if err != nil {
				return nil, err
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		m.cachePut(ctx, connID, &merged)
		return &merged, nil
	}
	return nil, ErrVersionConflict
}

// PreRefresh scans connections expiring within the future window and silently refreshes them (background worker, every minute).
func (m *TokenManager) PreRefresh(ctx context.Context, window time.Duration) (int, []error) {
	conns, err := m.repo.ListExpiring(ctx, m.now().Add(window))
	if err != nil {
		return 0, []error{err}
	}
	n := 0
	var errs []error
	for _, c := range conns {
		if _, err := m.AccessToken(ctx, c.ID); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", c.Slug, err))
			continue
		}
		n++
	}
	return n, errs
}

// RunPreRefreshWorker scans once every interval (default 1 minute, window 10 minutes).
func (m *TokenManager) RunPreRefreshWorker(ctx context.Context, interval, window time.Duration, onErr func(error)) {
	if interval <= 0 {
		interval = time.Minute
	}
	if window <= 0 {
		window = 10 * time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, errs := m.PreRefresh(ctx, window); onErr != nil {
				for _, e := range errs {
					onErr(e)
				}
			}
		}
	}
}
