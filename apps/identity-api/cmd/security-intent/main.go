// Command security-intent runs the separately provisioned ordinary-security
// publisher, guarded delivery-copy cleanup or privacy-safe aggregate status.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit/securityintent"
	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/natsjs"
)

func main() {
	mode := flag.String("mode", "status", "status, publish or cleanup; use a separately provisioned login")
	once := flag.Bool("once", false, "process one bounded batch instead of polling")
	flag.Parse()
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	if err := run(ctx, logger, *mode, *once); err != nil {
		logger.Error("ordinary security worker unavailable", "reason", "dependency_or_configuration_failure")
		os.Exit(1)
	}
}
func run(ctx context.Context, logger *slog.Logger, mode string, once bool) error {
	if mode != "status" && mode != "publish" && mode != "cleanup" {
		return errors.New("invalid security worker mode")
	}
	environment, err := config.LoadEnvironment()
	if err != nil {
		return err
	}
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		return errors.New("DATABASE_URL is required")
	}
	subject := os.Getenv(config.EnvAuditSubject)
	if subject == "" {
		subject = audit.SecurityIntentSubject(ctx)
	}
	options := securityintent.Options{Subject: subject}
	var transport securityintent.Transport
	startup, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	pool, err := pgxpool.New(startup, dsn)
	if err != nil {
		return securityintent.ErrUnavailable
	}
	defer pool.Close()
	capability := mode
	if capability == "status" {
		capability = "publish"
	}
	if err := securityintent.Probe(startup, pool, subject, capability); err != nil {
		return err
	}
	if mode == "publish" {
		cfg, err := config.LoadAudit(environment)
		if err != nil {
			return err
		}
		options.Stream = cfg.StreamName
		nc, js, err := natsjs.Connect(startup, cfg.NATSURL, "ordinary-security-publisher", logger)
		if err != nil {
			return securityintent.ErrUnavailable
		}
		defer nc.Close()
		transport = js
	}
	worker, err := securityintent.New(pool, transport, options)
	if err != nil {
		return err
	}
	for {
		var summary securityintent.Summary
		var workErr error
		switch mode {
		case "publish":
			summary, workErr = worker.PublishOnce(ctx)
		case "cleanup":
			summary, workErr = worker.CleanupOnce(ctx)
		}
		statusContext, cancelStatus := context.WithTimeout(ctx, 5*time.Second)
		status, statusErr := db.New(pool).SecurityChangeBacklog(statusContext, subject)
		cancelStatus()
		// The typed aggregate contains only counts, timestamps and total table size.
		// No identifier, payload, raw exception or dynamic metric label is emitted.
		logger.Info("ordinary security worker observation", "mode", mode, "worker_available", workErr == nil && statusErr == nil, "batch", summary, "backlog", status)
		if mode == "status" || once {
			if workErr != nil || statusErr != nil || summary.Failures > 0 {
				return securityintent.ErrUnavailable
			}
			return nil
		}
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
