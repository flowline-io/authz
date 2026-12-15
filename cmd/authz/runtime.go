package main

import (
	"context"
	"fmt"
	"os"
	"strconv"

	"authz/internal/server"
	"authz/internal/store"
	"authz/pkg/auth"
	"authz/pkg/config"
	"authz/pkg/flog"
)

type runtimeDeps struct {
	cfg   *config.Config
	store *store.Store
	keys  *auth.Keyring
	app   *server.App
}

func openRuntime(ctx context.Context, cfg *config.Config, withApp bool) (*runtimeDeps, error) {
	flog.Init(flog.Options{Level: cfg.Log.Level, File: cfg.Log.File, JSON: cfg.Log.JSON, Console: true})
	db, client, err := store.OpenPostgres(ctx, cfg.Database)
	if err != nil {
		return nil, err
	}
	rdb, err := store.OpenRedis(ctx, cfg.Redis)
	if err != nil {
		return nil, err
	}
	st := &store.Store{DB: db, Ent: client, Redis: rdb}
	kek, err := auth.LoadKEK(cfg.Security.KEKFile)
	if err != nil {
		return nil, err
	}
	kr, err := auth.NewKeyring(cfg.Security.KEKVersion, kek)
	if err != nil {
		return nil, err
	}
	// Optional previous KEK, used only to decrypt records that have not been rewrapped yet.
	if prev := os.Getenv("AUTHZ_KEK_PREVIOUS"); prev != "" {
		prevKey, err := auth.ParseKEK(prev)
		if err != nil {
			return nil, err
		}
		ver := cfg.Security.KEKVersion - 1
		if v := os.Getenv("AUTHZ_KEK_PREVIOUS_VERSION"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return nil, fmt.Errorf("AUTHZ_KEK_PREVIOUS_VERSION must be a positive integer")
			}
			ver = n
		}
		if ver <= 0 || ver == kr.CurrentVersion() {
			return nil, fmt.Errorf("AUTHZ_KEK_PREVIOUS_VERSION must differ from the current KEK version")
		}
		if err := kr.AddKey(ver, prevKey); err != nil {
			return nil, err
		}
	}
	d := &runtimeDeps{cfg: cfg, store: st, keys: kr}
	if withApp {
		app, err := server.New(ctx, cfg, st, kr)
		if err != nil {
			return nil, err
		}
		d.app = app
	}
	return d, nil
}

func (d *runtimeDeps) close() {
	if d.app != nil {
		d.app.Close()
	}
	_ = d.store.Close()
}
