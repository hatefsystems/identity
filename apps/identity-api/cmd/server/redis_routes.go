//go:build !redisbrowserregression

package main

import (
	"log/slog"

	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/server"
)

func checkServerBuild() error { return nil }

// The non-SQL composition is restricted in every environment, including test
// and development. Feature flags cannot restore deciding-transaction authority.
func newRedisServer(cfg config.Config, logger *slog.Logger, deps server.Deps) *server.Server {
	return server.NewRedis(cfg, logger, deps)
}
