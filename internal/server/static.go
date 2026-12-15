package server

import (
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"

	"github.com/gofiber/fiber/v3"
)

func http_status_text(code int) string { return http.StatusText(code) }

// staticHandler serves static assets directly from embed.FS.
func staticHandler(fsys fs.FS) fiber.Handler {
	return func(c fiber.Ctx) error {
		name := strings.TrimPrefix(c.Params("*"), "/")
		name = path.Clean(name)
		if name == "." || strings.HasPrefix(name, "..") {
			return c.SendStatus(404)
		}
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			return c.SendStatus(404)
		}
		ct := mime.TypeByExtension(path.Ext(name))
		if ct == "" {
			ct = "application/octet-stream"
		}
		c.Set(fiber.HeaderContentType, ct)
		c.Set("Cache-Control", "public, max-age=3600")
		return c.Send(b)
	}
}
