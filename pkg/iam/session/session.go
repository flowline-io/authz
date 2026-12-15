// Package session 实现 Redis 多级状态机 Session（1FA/2FA）、双 TTL 与全端踢人。
package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"
)

type AuthLevel int

const (
	LevelNone      AuthLevel = 0
	LevelOneFactor AuthLevel = 1
	LevelTwoFactor AuthLevel = 2
)

func (l AuthLevel) String() string {
	switch l {
	case LevelOneFactor:
		return "1FA"
	case LevelTwoFactor:
		return "2FA"
	}
	return "none"
}

// SessionState 多级状态机会话。
type SessionState struct {
	UserID              string     `json:"user_id"`
	Username            string     `json:"username"`
	UserScope           string     `json:"user_scope"` // "staff" | "external"
	Groups              []string   `json:"groups"`
	AuthenticationLevel AuthLevel  `json:"authentication_level"` // 0: None, 1: OneFactor, 2: TwoFactor
	AuthMethods         []string   `json:"auth_methods"`         // ["pwd", "hwk"] / ["pwd", "otp"]
	FirstFactorAt       time.Time  `json:"first_factor_at"`
	SecondFactorAt      *time.Time `json:"second_factor_at,omitempty"`
	KeepMeLoggedIn      bool       `json:"keep_me_logged_in"`
	LastActivityAt      time.Time  `json:"last_activity_at"`
	CreatedAt           time.Time  `json:"created_at"`
	Email               string     `json:"email,omitempty"`
	DisplayName         string     `json:"display_name,omitempty"`
	CSRFToken           string     `json:"csrf_token,omitempty"`
	ClientIP            string     `json:"client_ip,omitempty"`
	UserAgent           string     `json:"user_agent,omitempty"`
}

func (s *SessionState) InGroup(g string) bool {
	for _, x := range s.Groups {
		if x == g {
			return true
		}
	}
	return false
}

var ErrNotFound = errors.New("session: 会话不存在或已过期")

// Store 由 internal/store 的 Redis 实现。键：session:{sha256(token)} 与 user_sessions:{user_id}。
type Store interface {
	Save(ctx context.Context, id string, s *SessionState, ttl time.Duration) error
	Load(ctx context.Context, id string) (*SessionState, error)
	Delete(ctx context.Context, id string) error
	ListByUser(ctx context.Context, userID string) (map[string]*SessionState, error)
	DeleteAllByUser(ctx context.Context, userID string) (int, error)
}

// Options 双 TTL 配置。
type Options struct {
	Inactivity         time.Duration
	Expiration         time.Duration
	RememberMeDuration time.Duration
}

// Manager 会话管理器。
type Manager struct {
	store Store
	opts  Options
	now   func() time.Time
}

func NewManager(store Store, opts Options) *Manager {
	if opts.Inactivity <= 0 {
		opts.Inactivity = 30 * time.Minute
	}
	if opts.Expiration <= 0 {
		opts.Expiration = 12 * time.Hour
	}
	if opts.RememberMeDuration <= 0 {
		opts.RememberMeDuration = 30 * 24 * time.Hour
	}
	return &Manager{store: store, opts: opts, now: time.Now}
}

// HashToken 计算 Cookie Opaque Token 的存储键。
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (m *Manager) ttlFor(s *SessionState) time.Duration {
	now := m.now()
	abs := m.opts.Expiration
	if s.KeepMeLoggedIn {
		abs = m.opts.RememberMeDuration
	}
	remainingAbs := s.CreatedAt.Add(abs).Sub(now)
	inact := m.opts.Inactivity
	if s.KeepMeLoggedIn {
		inact = m.opts.RememberMeDuration
	}
	if remainingAbs < inact {
		return remainingAbs
	}
	return inact
}

func (m *Manager) expired(s *SessionState) bool {
	now := m.now()
	abs := m.opts.Expiration
	if s.KeepMeLoggedIn {
		abs = m.opts.RememberMeDuration
		if now.Sub(s.LastActivityAt) > abs {
			return true
		}
	} else if now.Sub(s.LastActivityAt) > m.opts.Inactivity {
		return true
	}
	return now.After(s.CreatedAt.Add(abs))
}

// Create 创建新会话，返回明文 Cookie Token。
func (m *Manager) Create(ctx context.Context, s *SessionState) (string, error) {
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	now := m.now()
	s.CreatedAt = now
	s.LastActivityAt = now
	if s.CSRFToken == "" {
		s.CSRFToken, _ = newToken()
	}
	if err := m.store.Save(ctx, HashToken(tok), s, m.ttlFor(s)); err != nil {
		return "", err
	}
	return tok, nil
}

// Get 读取并校验会话，同时刷新空闲时间。
func (m *Manager) Get(ctx context.Context, token string) (*SessionState, string, error) {
	if token == "" {
		return nil, "", ErrNotFound
	}
	id := HashToken(token)
	s, err := m.store.Load(ctx, id)
	if err != nil {
		return nil, "", err
	}
	if s == nil || m.expired(s) {
		if s != nil {
			_ = m.store.Delete(ctx, id)
		}
		return nil, "", ErrNotFound
	}
	s.LastActivityAt = m.now()
	if ttl := m.ttlFor(s); ttl > 0 {
		_ = m.store.Save(ctx, id, s, ttl)
	}
	return s, id, nil
}

// Save 保存已有会话。
func (m *Manager) Save(ctx context.Context, id string, s *SessionState) error {
	s.LastActivityAt = m.now()
	return m.store.Save(ctx, id, s, m.ttlFor(s))
}

// Elevate 完成 2FA 升阶并轮换会话 Token（防会话固定），返回新 Token。
func (m *Manager) Elevate(ctx context.Context, oldToken, id string, s *SessionState, method string) (string, error) {
	now := m.now()
	s.AuthenticationLevel = LevelTwoFactor
	s.SecondFactorAt = &now
	s.AuthMethods = appendUnique(s.AuthMethods, method)
	_ = m.store.Delete(ctx, id)
	return m.Create(ctx, s)
}

// Destroy 注销单个会话。
func (m *Manager) Destroy(ctx context.Context, token string) error {
	if token == "" {
		return nil
	}
	return m.store.Delete(ctx, HashToken(token))
}

// DestroyByID 按会话 ID 注销（个人安全中心单设备下线，仅限本人）。
func (m *Manager) DestroyByID(ctx context.Context, userID, id string) error {
	s, err := m.store.Load(ctx, id)
	if err != nil {
		return err
	}
	if s == nil || s.UserID != userID {
		return ErrNotFound
	}
	return m.store.Delete(ctx, id)
}

// RevokeAll 全端踢人（SLO）。
func (m *Manager) RevokeAll(ctx context.Context, userID string) (int, error) {
	return m.store.DeleteAllByUser(ctx, userID)
}

// ListByUser 列出用户活跃会话。
func (m *Manager) ListByUser(ctx context.Context, userID string) (map[string]*SessionState, error) {
	all, err := m.store.ListByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	for id, s := range all {
		if m.expired(s) {
			delete(all, id)
		}
	}
	return all, nil
}

func (m *Manager) Store() Store { return m.store }

func appendUnique(xs []string, x string) []string {
	for _, v := range xs {
		if v == x {
			return xs
		}
	}
	return append(xs, x)
}
