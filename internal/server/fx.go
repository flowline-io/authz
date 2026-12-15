package server

import (
	"context"
	"time"

	"github.com/gofiber/fiber/v3"
	"go.uber.org/fx"

	"authz/pkg/flog"
)

// RegisterLifecycle lets fx manage ordered start/stop of Fiber and background workers.
func RegisterLifecycle(lc fx.Lifecycle, a *App) {
	f := NewFiber(a)
	workerCtx, cancel := context.WithCancel(context.Background())
	lc.Append(fx.Hook{
		OnStart: func(context.Context) error {
			go a.TM.RunPreRefreshWorker(workerCtx, time.Minute, 10*time.Minute, func(err error) {
				flog.L().Warn().Err(err).Msg("预刷新失败")
			})
			if err := a.RunWebhookWorker(workerCtx); err != nil {
				flog.L().Warn().Err(err).Msg("Webhook Worker 启动失败")
			}
			go func() {
				flog.L().Info().Str("addr", a.Cfg.Server.Addr).Msg("authz 启动")
				if err := f.Listen(a.Cfg.Server.Addr, fiber.ListenConfig{DisableStartupMessage: true}); err != nil {
					flog.L().Error().Err(err).Msg("Fiber 退出")
				}
			}()
			return nil
		},
		OnStop: func(ctx context.Context) error {
			cancel()
			return f.ShutdownWithContext(ctx)
		},
	})
}
