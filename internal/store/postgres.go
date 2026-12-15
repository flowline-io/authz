// Package store implements persistence: pgxpool -> ent, go-redis, optimistic-lock updates, and the interfaces declared by pkg/auth and pkg/iam.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"authz/internal/ent"
	"authz/pkg/config"
)

// Store aggregates the database and Redis.
type Store struct {
	DB    *sql.DB
	Ent   *ent.Client
	Redis *Redis
	Keys  *KeyringHolder
}

// KeyringHolder is a placeholder (keyring is injected by the upper layer).
type KeyringHolder struct{}

// OpenPostgres creates a pgx pool and bridges it to ent.Client.
func OpenPostgres(ctx context.Context, cfg config.DatabaseConfig) (*sql.DB, *ent.Client, error) {
	pcfg, err := pgx.ParseConfig(cfg.DSN)
	if err != nil {
		return nil, nil, fmt.Errorf("store: failed to parse DSN: %w", err)
	}
	db := stdlib.OpenDB(*pcfg)
	if cfg.MaxOpenConns > 0 {
		db.SetMaxOpenConns(cfg.MaxOpenConns)
	}
	if cfg.MaxIdleConns > 0 {
		db.SetMaxIdleConns(cfg.MaxIdleConns)
	}
	db.SetConnMaxLifetime(time.Hour)
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pctx); err != nil {
		db.Close()
		return nil, nil, fmt.Errorf("store: failed to connect to PostgreSQL: %w", err)
	}
	drv := entsql.OpenDB(dialect.Postgres, db)
	return db, ent.NewClient(ent.Driver(drv)), nil
}

// Migrate runs Ent schema migration and index checks.
func (s *Store) Migrate(ctx context.Context) error {
	return s.Ent.Schema.Create(ctx)
}

// Ping is a health check.
func (s *Store) Ping(ctx context.Context) error {
	if err := s.DB.PingContext(ctx); err != nil {
		return err
	}
	return s.Redis.Client.Ping(ctx).Err()
}

// Close closes resources.
func (s *Store) Close() error {
	var err error
	if s.Ent != nil {
		err = s.Ent.Close()
	}
	if s.Redis != nil {
		_ = s.Redis.Client.Close()
	}
	return err
}
