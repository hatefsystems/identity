package main

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/privileged"
)

func TestContainmentCommandRejectsProduction(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	for _, confirm := range []bool{false, true} {
		if err := run(t.Context(), uuid.NewString(), uuid.NewString(), uuid.NewString(), confirm); !errors.Is(err, privileged.ErrDenied) {
			t.Fatalf("production containment command was not denied: %v", err)
		}
	}
}
