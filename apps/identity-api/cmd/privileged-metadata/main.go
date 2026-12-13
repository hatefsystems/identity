// Command privileged-metadata validates and publishes an operator-staged FIDO
// MDS BLOB on a fenced disposable primary. It installs no hardware profiles.
package main

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privileged"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func main() {
	input := flag.String("blob", "", "operator-staged FIDO MDS compact JWS")
	var crls []string
	flag.Func("crl", "operator-staged DER certificate revocation list (repeatable)", func(path string) error {
		if path == "" || len(crls) >= 8 {
			return errors.New("invalid revocation list arguments")
		}
		crls = append(crls, path)
		return nil
	})
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	err := run(ctx, *input, crls)
	switch {
	case errors.Is(err, session.ErrSQLCommitUnknown):
		slog.Error("metadata commit outcome unknown")
		os.Exit(1)
	case err != nil:
		slog.Error("metadata import denied")
		os.Exit(1)
	default:
		slog.Info("verified metadata snapshot committed")
	}
}

func run(ctx context.Context, input string, crls []string) error {
	environment, err := config.LoadEnvironment()
	if err != nil || environment != "test" || input == "" || len(crls) == 0 {
		return privileged.ErrDenied
	}
	installation, err := hex.DecodeString(os.Getenv("SESSION_AUTHORITY_INSTALLATION"))
	if err != nil || len(installation) != 32 {
		return privileged.ErrDenied
	}
	identity := session.PrimaryIdentity{
		Cluster: os.Getenv("SESSION_AUTHORITY_CLUSTER"), Database: os.Getenv("SESSION_AUTHORITY_DATABASE"),
		Role: os.Getenv("PRIVILEGED_METADATA_ROLE"), Installation: [32]byte(installation),
		Fence: session.MountedFence(os.Getenv("SESSION_AUTHORITY_FENCE_FILE"), os.Getenv("SESSION_AUTHORITY_FENCE_ID")),
	}
	blob, err := readArtifact(input, 8<<20)
	if err != nil {
		return err
	}
	lists := make([]*x509.RevocationList, 0, len(crls))
	for _, path := range crls {
		der, err := readArtifact(path, 8<<20)
		if err != nil {
			return err
		}
		list, err := x509.ParseRevocationList(der)
		if err != nil {
			return privileged.ErrDenied
		}
		lists = append(lists, list)
	}
	snapshot, err := privileged.VerifyMetadata(blob, lists, time.Now())
	if err != nil {
		return err
	}
	pool, err := session.OpenPrivilegedMetadataPrimary(ctx, os.Getenv("PRIVILEGED_METADATA_DATABASE_URL"), identity)
	if err != nil {
		return err
	}
	defer pool.Close()
	return privileged.PublishMetadata(ctx, session.PrimaryDB{Pool: pool}, snapshot)
}

func readArtifact(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > limit {
		return nil, privileged.ErrDenied
	}
	file, err := os.Open(path) // #nosec G304 G703 -- path is supplied by the trusted offline importer operator
	if err != nil {
		return nil, privileged.ErrDenied
	}
	defer func() { _ = file.Close() }()
	wire, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(wire) == 0 || int64(len(wire)) > limit {
		return nil, privileged.ErrDenied
	}
	return wire, nil
}
