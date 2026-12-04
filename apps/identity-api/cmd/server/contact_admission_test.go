package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
)

func TestContactAdmissionKeyPreflight(t *testing.T) {
	productionStartupEnvironment(t)
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(contactAdmissionKeyEnv, "unused-invalid-key")
	if key, err := validateStartupInputs(cfg); key != nil || err != nil {
		t.Fatal("disabled admission parsed or returned the unused key", err)
	}
	legacy := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	valid := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	t.Setenv("LOGIN_CODE_HMAC_KEY", legacy) // Mounts the finite contact code reader even with login disabled.
	for _, tc := range []struct{ label, value string }{
		{"missing", ""}, {"literal", strings.Repeat("x", 32)}, {"wrong_length", base64.StdEncoding.EncodeToString(make([]byte, 33))},
		{"zero", base64.StdEncoding.EncodeToString(make([]byte, 32))}, {"un-padded", strings.TrimSuffix(valid, "=")},
		{"space", " " + valid}, {"newline", valid[:43] + "\n="}, {"reused", legacy},
	} {
		t.Run(tc.label, func(t *testing.T) {
			t.Setenv(contactAdmissionKeyEnv, tc.value)
			key, err := validateStartupInputs(cfg)
			if key != nil || err == nil || !strings.Contains(err.Error(), contactAdmissionKeyEnv) || tc.value != "" && strings.Contains(err.Error(), tc.value) {
				t.Fatal("retained code-reader configuration did not fail closed safely")
			}
		})
	}
	t.Setenv(contactAdmissionKeyEnv, valid)
	if key, err := validateStartupInputs(cfg); !bytes.Equal(key, bytes.Repeat([]byte{2}, 32)) || err != nil {
		t.Fatal("retained reader did not use the validated durable key", err)
	}
}

func TestContactAdmissionCleanupDoesNotFallbackToAPICredentials(t *testing.T) {
	productionStartupEnvironment(t)
	t.Setenv("CONTACT_ADMISSION_CLEANUP_MODE", "check")
	t.Setenv("CONTACT_ADMISSION_CLEANUP_DATABASE_URL", "")
	t.Setenv("APP_ENV", "") // Cleanup must not try to load the HTTP API config.
	logger := slog.New(slog.DiscardHandler)
	if err := run(logger); err == nil || !strings.Contains(err.Error(), "CONTACT_ADMISSION_CLEANUP_DATABASE_URL") {
		t.Fatal("cleanup did not require its distinct credentials", err)
	}
	t.Setenv("SESSION_AUTHORITY_MODE", "sql-cleanup")
	if err := run(logger); err == nil || !strings.Contains(err.Error(), "invalid contact admission cleanup mode") {
		t.Fatal("cleanup admitted combined session and contact modes", err)
	}
}

func TestContactAdmissionCleanupPassContinuesAfterShortBatchAndStopsAtLimit(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	calls := 0
	if err := drainContactAdmission(t.Context(), func(_ context.Context, n int32) (int32, error) {
		calls++
		if n != 200 {
			t.Fatalf("unexpected batch size %d", n)
		}
		if calls <= 2 {
			return 1, nil
		}
		return 0, nil
	}, logger); err != nil || calls != 3 {
		t.Fatalf("cleanup stopped before zero residue: calls %d, err %v", calls, err)
	}
	calls = 0
	if err := drainContactAdmission(t.Context(), func(context.Context, int32) (int32, error) {
		calls++
		return 1, nil
	}, logger); err == nil || !strings.Contains(err.Error(), "pass limit") || calls != 2048 {
		t.Fatalf("cleanup backlog did not fail bounded pass: calls %d, err %v", calls, err)
	}
	if err := drainContactAdmission(t.Context(), func(context.Context, int32) (int32, error) {
		return 0, errors.New("private-fixture")
	}, logger); err == nil || strings.Contains(err.Error(), "private-fixture") {
		t.Fatal("cleanup disclosed raw database diagnostics")
	}
}
