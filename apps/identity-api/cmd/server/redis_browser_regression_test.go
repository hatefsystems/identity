//go:build redisbrowserregression

package main

import (
	"strings"
	"testing"
)

func TestRedisBrowserRegressionRequiresOwnedMode(t *testing.T) {
	for key, value := range map[string]string{
		"SESSION_AUTHORITY_MODE":         "",
		"CONTACT_ADMISSION_CLEANUP_MODE": "",
		"HOST":                           "127.0.0.1",
		"GRPC_ENABLED":                   "false",
		"PORTAL_ORIGIN":                  "https://localhost:43210",
		"DATABASE_URL":                   "postgres://portal:abcd@127.0.0.1:54321/portal_browser_" + strings.Repeat("a", 32) + "?sslmode=disable",
		"REDIS_URL":                      "redis://127.0.0.1:43211/0",
		"NATS_URL":                       "nats://127.0.0.1:43212",
	} {
		t.Setenv(key, value)
	}
	if err := checkServerBuild(); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{
		"SESSION_AUTHORITY_MODE":         "sql",
		"CONTACT_ADMISSION_CLEANUP_MODE": "run",
		"HOST":                           "0.0.0.0",
		"GRPC_ENABLED":                   "true",
		"PORTAL_ORIGIN":                  "https://example.test",
		"DATABASE_URL":                   "postgres://portal:abcd@127.0.0.1:54321/shared?sslmode=disable",
		"REDIS_URL":                      "redis://cache:6379/0",
		"NATS_URL":                       "nats://nats:4222",
	} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, value)
			if checkServerBuild() == nil {
				t.Fatal("regression build accepted non-harness configuration")
			}
		})
	}
}
