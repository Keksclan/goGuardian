package token

import (
	"github.com/gofiber/fiber/v2"
)

// ExtractFromFiber extracts a Bearer token from a Fiber context.
func ExtractFromFiber(c *fiber.Ctx) (string, bool) {
	auth := c.Get(authHeader)
	return extractBearer(auth)
}
