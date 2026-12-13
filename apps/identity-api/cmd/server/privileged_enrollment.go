package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privileged"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func configurePrivilegedEnrollment(ctx context.Context, cfg config.Config, wc config.WebAuthnConfig,
	id session.PrimaryIdentity, privilegedMode string) (*privileged.EnrollmentCeremonies, *pgxpool.Pool, error) {
	role, dsn, path := os.Getenv("T17A_ENROLLMENT_DB_ROLE"), os.Getenv("T17A_ENROLLMENT_DATABASE_URL"), os.Getenv("T17A_ENROLLMENT_TRUST_FILE")
	if role == "" && dsn == "" && path == "" {
		return nil, nil, nil
	}
	if privilegedMode != "true" || cfg.Environment != "test" || role == "" || role == id.Role ||
		role == os.Getenv("T17A_ADMIN_DB_ROLE") || dsn == "" || path == "" {
		return nil, nil, errors.New("main: CP03 enrollment requires its own disposable ceremony login and staged trust bundle")
	}
	trust, err := readEnrollmentTrust(path)
	if err != nil {
		return nil, nil, err
	}
	id.Role = role
	pool, err := session.OpenPrivilegedCeremonyPrimary(ctx, dsn, id)
	if err != nil {
		return nil, nil, err
	}
	return &privileged.EnrollmentCeremonies{
		Primary: session.PrimaryDB{Pool: pool}, RPID: wc.RPID,
		Origin: cfg.PortalOrigin, RPDisplayName: wc.RPDisplayName,
		Trust: func(context.Context) (privileged.EnrollmentTrust, error) { return trust, nil },
	}, pool, nil
}

func readEnrollmentTrust(path string) (privileged.EnrollmentTrust, error) {
	const limit = 16 << 20
	unavailable := errors.New("main: verified enrollment trust bundle required")
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return privileged.EnrollmentTrust{}, unavailable
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(path)
	fi, err := root.Stat(name)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > limit {
		return privileged.EnrollmentTrust{}, unavailable
	}
	file, err := root.Open(name)
	if err != nil {
		return privileged.EnrollmentTrust{}, unavailable
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(fi, opened) {
		return privileged.EnrollmentTrust{}, unavailable
	}
	wire, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return privileged.EnrollmentTrust{}, unavailable
	}
	trust, err := privileged.DecodeEnrollmentTrust(wire, time.Now().UTC())
	if err != nil {
		return privileged.EnrollmentTrust{}, unavailable
	}
	return trust, nil
}
