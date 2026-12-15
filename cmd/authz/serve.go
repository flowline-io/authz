package main

import (
	"context"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"go.uber.org/fx"

	"authz/internal/server"
	"authz/pkg/flog"
)

func serveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Start the Fiber v3 server and background workers",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadCfg(cmd)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			d, err := openRuntime(ctx, cfg, true)
			if err != nil {
				return err
			}
			defer d.close()
			if err := d.store.Migrate(ctx); err != nil {
				return err
			}
			app := fx.New(
				fx.Supply(d.app),
				fx.Invoke(server.RegisterLifecycle),
				fx.NopLogger,
			)
			if err := app.Start(ctx); err != nil {
				return err
			}
			<-ctx.Done()
			stopCtx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
			defer cancel()
			return app.Stop(stopCtx)
		},
	}
}

var _ = flog.L
