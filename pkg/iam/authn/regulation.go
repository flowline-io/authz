package authn

import (
	"context"
	"strings"
	"time"
)

// AttemptStore Regulation 滑动窗口存储（Redis 实现）。
type AttemptStore interface {
	// AddFailure 记录一次失败并返回窗口内失败次数。
	AddFailure(ctx context.Context, key string, window time.Duration) (int, error)
	BannedUntil(ctx context.Context, key string) (time.Time, bool, error)
	Ban(ctx context.Context, key string, d time.Duration) error
	Reset(ctx context.Context, key string) error
}

// Regulation 防爆破风控：按 (client_ip, username) 统计。
type Regulation struct {
	store      AttemptStore
	MaxRetries int
	FindTime   time.Duration
	BanTime    time.Duration
}

func NewRegulation(store AttemptStore, maxRetries int, findTime, banTime time.Duration) *Regulation {
	if maxRetries <= 0 {
		maxRetries = 5
	}
	if findTime <= 0 {
		findTime = 2 * time.Minute
	}
	if banTime <= 0 {
		banTime = 5 * time.Minute
	}
	return &Regulation{store: store, MaxRetries: maxRetries, FindTime: findTime, BanTime: banTime}
}

func regKey(ip, username string) string {
	return "reg:" + ip + ":" + strings.ToLower(username)
}

// IsLocked 判断是否处于锁定状态。
func (r *Regulation) IsLocked(ctx context.Context, ip, username string) (bool, error) {
	_, ok, err := r.store.BannedUntil(ctx, regKey(ip, username))
	return ok, err
}

// Fail 记录失败；返回是否刚刚触发锁定。
func (r *Regulation) Fail(ctx context.Context, ip, username string) (locked bool, err error) {
	k := regKey(ip, username)
	n, err := r.store.AddFailure(ctx, k, r.FindTime)
	if err != nil {
		return false, err
	}
	if n >= r.MaxRetries {
		if err := r.store.Ban(ctx, k, r.BanTime); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

// Success 成功后清除计数。
func (r *Regulation) Success(ctx context.Context, ip, username string) error {
	return r.store.Reset(ctx, regKey(ip, username))
}
