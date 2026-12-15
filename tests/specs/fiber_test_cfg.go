package specs

import (
	"time"

	"github.com/gofiber/fiber/v3"
)

func fiberTestCfg() fiber.TestConfig {
	return fiber.TestConfig{Timeout: 10 * time.Second}
}
