package webauthn

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/profile"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func TestT22ASQLKeyGeneration(t *testing.T) {
	target := db.WebauthnCredential{
		UserID: uuid.New(), ID: []byte("credential"), PublicKey: []byte("registered key"),
		CreatedAt: pgtype.Timestamptz{Time: time.Unix(1800000000, 0), Valid: true},
	}
	current := target
	current.SignCount++
	current.LastUsedAt = target.CreatedAt
	current.Name = "new label"
	if !sameKeyGeneration(target, current) {
		t.Fatal("ordinary key use or rename changed the registration generation")
	}
	for name, change := range map[string]func(*db.WebauthnCredential){
		"owner":      func(k *db.WebauthnCredential) { k.UserID = uuid.New() },
		"id":         func(k *db.WebauthnCredential) { k.ID = []byte("other") },
		"public key": func(k *db.WebauthnCredential) { k.PublicKey = []byte("replacement") },
		"reinserted": func(k *db.WebauthnCredential) { k.CreatedAt.Time = k.CreatedAt.Time.Add(time.Microsecond) },
		"absent":     func(k *db.WebauthnCredential) { k.CreatedAt.Valid = false },
	} {
		t.Run(name, func(t *testing.T) {
			other := target
			change(&other)
			if sameKeyGeneration(target, other) || sameKeyGeneration(other, target) {
				t.Fatal("accepted a substituted or missing registration")
			}
		})
	}
}

func TestT22ASQLKeysRejectDetachedSession(t *testing.T) {
	f := newFixture(t)
	key := f.register(t, f.auth)
	action := SQLKeyAction{
		Token: "synthetic",
		ConsumeStepUpTx: func(context.Context, pgx.Tx, session.Session, string) (time.Time, error) {
			t.Fatal("called the grant consumer without a SQL parent")
			return time.Time{}, nil
		},
	}
	ctx := f.ctx() // Normal session and matching browser proof, but no SQL source.
	if row, err := f.svc.RenameSQLCredential(ctx, action, key.ID, "new"); !errors.Is(err, session.ErrNoSession) || row.ID != nil {
		t.Fatalf("rename accepted detached authority or returned a credential: %v", err)
	}
	if err := f.svc.DeleteSQLCredential(ctx, action, key.ID); !errors.Is(err, session.ErrNoSession) {
		t.Fatalf("delete accepted detached authority: %v", err)
	}
	if _, err := f.svc.RenameSQLCredential(ctx, action, key.ID, "bad\nlabel"); !errors.Is(err, profile.ErrInvalidName) {
		t.Fatalf("missing rename preflight: %v", err)
	}
	if err := f.svc.DeleteSQLCredential(ctx, action, make([]byte, 1025)); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("missing credential ID bound: %v", err)
	}
	if f.creds.count(f.user.ID) != 1 || f.creds.byUser[f.user.ID][0].Name != key.Name {
		t.Fatal("SQL denial fell back to the regression store")
	}
}
