package main

import (
	"errors"
	"testing"

	"github.com/hatefsystems/identity/apps/identity-api/internal/privileged"
)

func TestOnlyDisposableImport(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	if err := run(t.Context(), "", nil); !errors.Is(err, privileged.ErrDenied) {
		t.Fatalf("production invocation was not denied: %v", err)
	}
}
