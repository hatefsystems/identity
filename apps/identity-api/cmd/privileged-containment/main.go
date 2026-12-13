// Command privileged-containment revokes a governed authenticator or checks
// the receipt of a previous operation on an explicitly fenced disposable DB.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"log/slog"
	"os"
	"time"

	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privileged"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func main() {
	operation := flag.String("operation-id", "", "unique operation UUID retained for reconciliation")
	account := flag.String("account-id", "", "governed account UUID")
	device := flag.String("device-id", "", "opaque admitted hardware UUID")
	confirm := flag.Bool("confirm", false, "look up the original committed receipt without changing state")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	switch err := run(ctx, *operation, *account, *device, *confirm); {
	case errors.Is(err, session.ErrSQLCommitUnknown):
		slog.Error("containment outcome unknown; confirm the original receipt before any further action")
		os.Exit(1)
	case err != nil:
		slog.Error("containment or receipt confirmation denied")
		os.Exit(1)
	default:
		slog.Info("hardware containment receipt confirmed")
	}
}

func run(ctx context.Context, operationRaw, accountRaw, deviceRaw string, confirm bool) error {
	environment, err := config.LoadEnvironment()
	if err != nil || environment != "test" {
		return privileged.ErrDenied
	}
	operation, operationErr := uuid.Parse(operationRaw)
	account, accountErr := uuid.Parse(accountRaw)
	device, deviceErr := uuid.Parse(deviceRaw)
	installation, installationErr := hex.DecodeString(os.Getenv("SESSION_AUTHORITY_INSTALLATION"))
	if operationErr != nil || accountErr != nil || deviceErr != nil || installationErr != nil || len(installation) != 32 {
		return privileged.ErrDenied
	}
	identity := session.PrimaryIdentity{
		Cluster: os.Getenv("SESSION_AUTHORITY_CLUSTER"), Database: os.Getenv("SESSION_AUTHORITY_DATABASE"),
		Role: os.Getenv("PRIVILEGED_CONTAINMENT_ROLE"), Installation: [32]byte(installation),
		Fence: session.MountedFence(os.Getenv("SESSION_AUTHORITY_FENCE_FILE"), os.Getenv("SESSION_AUTHORITY_FENCE_ID")),
	}
	pool, err := session.OpenPrivilegedContainmentPrimary(ctx, os.Getenv("PRIVILEGED_CONTAINMENT_DATABASE_URL"), identity)
	if err != nil {
		return err
	}
	defer pool.Close()
	primary := session.PrimaryDB{Pool: pool}
	if !confirm {
		return privileged.ContainHardware(ctx, primary, operation, account, device)
	}
	ok, err := privileged.ConfirmContainment(ctx, primary, operation, account, device)
	if err != nil {
		return err
	}
	if !ok {
		return privileged.ErrDenied
	}
	return nil
}
