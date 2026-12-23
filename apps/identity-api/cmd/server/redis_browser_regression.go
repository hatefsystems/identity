//go:build redisbrowserregression

package main

import (
	"errors"
	"log/slog"
	"os"
	"regexp"

	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/server"
)

// Only the disposable Redis portal/admin journeys build this program. Reject
// other modes and non-harness endpoints before startup can dial any service.
func checkServerBuild() error {
	if os.Getenv("SESSION_AUTHORITY_MODE") != "" || os.Getenv("CONTACT_ADMISSION_CLEANUP_MODE") != "" ||
		os.Getenv("HOST") != "127.0.0.1" || os.Getenv("GRPC_ENABLED") != "false" ||
		!regexp.MustCompile(`^https://localhost:[0-9]+$`).MatchString(os.Getenv("PORTAL_ORIGIN")) ||
		!regexp.MustCompile(`^postgres://(portal|portal_contact_fixture_api):[0-9a-f]+@127\.0\.0\.1:[0-9]+/portal_browser_[0-9a-f]{32}\?sslmode=disable$`).MatchString(os.Getenv("DATABASE_URL")) ||
		!regexp.MustCompile(`^redis://127\.0\.0\.1:[0-9]+/0$`).MatchString(os.Getenv("REDIS_URL")) ||
		!regexp.MustCompile(`^nats://127\.0\.0\.1:[0-9]+$`).MatchString(os.Getenv("NATS_URL")) {
		return errors.New("redis browser regression requires disposable local portal services")
	}
	return nil
}

func newRedisServer(cfg config.Config, logger *slog.Logger, deps server.Deps) *server.Server {
	return server.New(cfg, logger, deps)
}
