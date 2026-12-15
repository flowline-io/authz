// Package testutil bootstraps Testcontainers: reusable PostgreSQL + Redis containers and data cleanup.
// If AUTHZ_TEST_PG_DSN and AUTHZ_TEST_REDIS_ADDR are set, use those external instances (handy for debugging without Docker).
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

	"authz/internal/ent"
	"authz/internal/store"
	"authz/pkg/auth"
	"authz/pkg/config"
)

// Env is the environment shared by one test suite.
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

// Shared returns (and starts if needed) the shared test environment.
func Shared(ctx context.Context) (*Env, error) {
	once.Do(func() { shared, initErr = start(ctx) })
	return shared, initErr
}

func start(ctx context.Context) (*Env, error) {
	dsn := os.Getenv("AUTHZ_TEST_PG_DSN")
	redisAddr := os.Getenv("AUTHZ_TEST_REDIS_ADDR")
	e := &Env{}
	if dsn == "" {
		c, err := tcpostgres.Run(ctx, "postgres:16-alpine",
			tcpostgres.WithDatabase("authz"),
			tcpostgres.WithUsername("authz"),
			tcpostgres.WithPassword("authz"),
			tcpostgres.BasicWaitStrategies(),
		)
		if err != nil {
			return nil, fmt.Errorf("failed to start PostgreSQL container: %w", err)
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
			return nil, fmt.Errorf("failed to start Redis container: %w", err)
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

// Reset clears all tables and Redis to isolate test cases.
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

// Terminate releases resources.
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

// RedisClient helps direct assertions.
func (e *Env) RedisClient() redis.UniversalClient { return e.Store.Redis.Client }

// NewConnection creates a connection with encrypted credentials.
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

// IAM_EnsureGroup ensures a user group exists.
func (e *Env) IAM_EnsureGroup(ctx context.Context, slug string) error {
	return store.NewIAMRepo(e.Ent(), e.Cipher).EnsureGroups(ctx, slug)
}

// Ent returns the ent client.
func (e *Env) Ent() *ent.Client { return e.Store.Ent }

// IAM_MarkClone marks a credential as suspected clone.
func (e *Env) IAM_MarkClone(ctx context.Context, credID []byte) error {
	return store.NewIAMRepo(e.Store.Ent, e.Cipher).MarkCloneWarning(ctx, credID)
}
