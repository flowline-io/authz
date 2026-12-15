// Package store 实现持久化层：pgxpool -> ent、go-redis、乐观锁更新，并实现 pkg/auth 与 pkg/iam 声明的接口。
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

	"appcenter/internal/ent"
	"appcenter/pkg/config"
)

// Store 聚合数据库与 Redis。
type Store struct {
	DB    *sql.DB
	Ent   *ent.Client
	Redis *Redis
	Keys  *KeyringHolder
}

// KeyringHolder 占位（密钥环由上层注入）。
type KeyringHolder struct{}

// OpenPostgres 创建 pgx 连接池并桥接为 ent.Client。
func OpenPostgres(ctx context.Context, cfg config.DatabaseConfig) (*sql.DB, *ent.Client, error) {
	pcfg, err := pgx.ParseConfig(cfg.DSN)
	if err != nil {
		return nil, nil, fmt.Errorf("store: 解析 DSN 失败: %w", err)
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
		return nil, nil, fmt.Errorf("store: 连接 PostgreSQL 失败: %w", err)
	}
	drv := entsql.OpenDB(dialect.Postgres, db)
	return db, ent.NewClient(ent.Driver(drv)), nil
}

// Migrate 执行 Ent Schema 迁移与索引检查。
func (s *Store) Migrate(ctx context.Context) error {
	return s.Ent.Schema.Create(ctx)
}

// Ping 健康检查。
func (s *Store) Ping(ctx context.Context) error {
	if err := s.DB.PingContext(ctx); err != nil {
		return err
	}
	return s.Redis.Client.Ping(ctx).Err()
}

// Close 关闭资源。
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
