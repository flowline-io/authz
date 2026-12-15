package server

import (
	"github.com/gofiber/fiber/v3"

	"appcenter/internal/ent/provider"
)

func (h *Admin) ProviderDelete(c fiber.Ctx) error {
	_, _ = h.App.Store.Ent.Provider.Delete().Where(provider.IDEQ(c.Params("id"))).Exec(c.Context())
	h.auditOp(c, "provider_delete")
	return back(c, "/admin/providers", "ok", "已删除")
}
