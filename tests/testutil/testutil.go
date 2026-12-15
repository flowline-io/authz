// Package testutil 提供 Testcontainers 引导：PostgreSQL + Redis 容器复用与数据清理。
// 若设置了 APPCENTER_TEST_PG_DSN 与 APPCENTER_TEST_REDIS_ADDR，则直接使用外部实例（便于无 Docker 的调试）。
package testutil

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	tcredis "github.com/testcontainers/testcontainers-go/modules/redis"

	"appcenter/internal/ent"
	"appcenter/internal/store"
	"appcenter/pkg/auth"
	"appcenter/pkg/config"
)

// Env 为一次测试套件共享的环境。
type Env struct {
	Store  *store.Store
	Cipher *store.Cipher
	Keys   *auth.Keyring

	pgContainer    testcontainers.Container
	redisContainer testcontainers.Container
}

var (
	once    sync.Once
	shared  *Env
	initErr error
)

// Shared 返回（并按需启动）共享的测试环境。
func Shared(ctx context.Context) (*Env, error) {
	once.Do(func() { shared, initErr = start(ctx) })
	return shared, initErr
}

func start(ctx context.Context) (*Env, error) {
	dsn := os.Getenv("APPCENTER_TEST_PG_DSN")
	redisAddr := os.Getenv("APPCENTER_TEST_REDIS_ADDR")
	e := &Env{}
	if dsn == "" {
		c, err := tcpostgres.Run(ctx, "postgres:16-alpine",
			tcpostgres.WithDatabase("appcenter"),
			tcpostgres.WithUsername("appcenter"),
			tcpostgres.WithPassword("appcenter"),
			tcpostgres.BasicWaitStrategies(),
		)
		if err != nil {
			return nil, fmt.Errorf("启动 PostgreSQL 容器失败: %w", err)
		}
		e.pgContainer = c
		dsn, err = c.ConnectionString(ctx, "sslmode=disable")
		if err != nil {
			return nil, err
		}
	}
	if redisAddr == "" {
		c, err := tcredis.Run(ctx, "redis:7-alpine")
		if err != nil {
			return nil, fmt.Errorf("启动 Redis 容器失败: %w", err)
		}
		e.redisContainer = c
		uri, err := c.ConnectionString(ctx)
		if err != nil {
			return nil, err
		}
		redisAddr = strings.TrimPrefix(uri, "redis://")
	}
	var db *sql.DB
	var client *ent.Client
	var err error
	for i := 0; i < 30; i++ {
		db, client, err = store.OpenPostgres(ctx, config.DatabaseConfig{DSN: dsn, MaxOpenConns: 30, MaxIdleConns: 10})
		if err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		return nil, err
	}
	rdb, err := store.OpenRedis(ctx, config.RedisConfig{Addr: redisAddr, Prefix: "test:"})
	if err != nil {
		return nil, err
	}
	e.Store = &store.Store{DB: db, Ent: client, Redis: rdb}
	if err := e.Store.Migrate(ctx); err != nil {
		return nil, err
	}
	kek := make([]byte, 32)
	for i := range kek {
		kek[i] = byte(i + 1)
	}
	e.Keys, _ = auth.NewKeyring(1, kek)
	e.Cipher = &store.Cipher{KR: e.Keys}
	return e, nil
}

// Reset 清空所有表与 Redis，保证用例隔离。
func (e *Env) Reset(ctx context.Context) error {
	rows, err := e.Store.DB.QueryContext(ctx, "SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
	if err != nil {
		return err
	}
	var tables []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			rows.Close()
			return err
		}
		tables = append(tables, `"`+t+`"`)
	}
	rows.Close()
	if len(tables) > 0 {
		if _, err := e.Store.DB.ExecContext(ctx, "TRUNCATE "+strings.Join(tables, ", ")+" RESTART IDENTITY CASCADE"); err != nil {
			return err
		}
	}
	return e.Store.Redis.Client.FlushDB(ctx).Err()
}

// Terminate 释放资源。
func (e *Env) Terminate(ctx context.Context) {
	if e == nil {
		return
	}
	_ = e.Store.Close()
	if e.pgContainer != nil {
		_ = e.pgContainer.Terminate(ctx)
	}
	if e.redisContainer != nil {
		_ = e.redisContainer.Terminate(ctx)
	}
}

// RedisClient 便于直接断言。
func (e *Env) RedisClient() redis.UniversalClient { return e.Store.Redis.Client }

// NewConnection 创建一个带加密凭证的连接。
func (e *Env) NewConnection(ctx context.Context, slug, providerID string, appID *uuid.UUID, ext string, creds auth.Credentials) (*ent.Connection, error) {
	id := uuid.New()
	c := e.Store.Ent.Connection.Create().SetID(id).SetSlug(slug).SetProviderID(providerID).SetExternalAccountID(ext)
	if appID != nil {
		c.SetAppID(*appID)
	}
	row, err := c.Save(ctx)
	if err != nil {
		return nil, err
	}
	repo := store.NewTokenRepo(e.Store.Ent, e.Cipher)
	if err := repo.SetCredentials(ctx, id, creds); err != nil {
		return nil, err
	}
	return e.Store.Ent.Connection.Get(ctx, row.ID)
}

// IAM_EnsureGroup 确保用户组存在。
func (e *Env) IAM_EnsureGroup(ctx context.Context, slug string) error {
	return store.NewIAMRepo(e.Ent(), e.Cipher).EnsureGroups(ctx, slug)
}

// Ent 返回 ent client。
func (e *Env) Ent() *ent.Client { return e.Store.Ent }

// IAM_MarkClone 标记凭证疑似克隆。
func (e *Env) IAM_MarkClone(ctx context.Context, credID []byte) error {
	return store.NewIAMRepo(e.Store.Ent, e.Cipher).MarkCloneWarning(ctx, credID)
}
