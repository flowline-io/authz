package server

import (
	"context"
	"time"

	"github.com/gofiber/fiber/v3"
	"go.uber.org/fx"

	"appcenter/pkg/flog"
)

// RegisterLifecycle 由 fx 管理 Fiber 与后台 Worker 的有序启停。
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
				flog.L().Info().Str("addr", a.Cfg.Server.Addr).Msg("AppCenter 启动")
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
