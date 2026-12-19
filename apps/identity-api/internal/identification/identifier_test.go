package identification

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
)

type emailTx struct {
	pgx.Tx
	owners []uuid.UUID
	err    error
}

func (tx emailTx) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return &ownerRows{ids: tx.owners}, tx.err
}

type ownerRows struct {
	pgx.Rows
	ids []uuid.UUID
}

func (r *ownerRows) Close()     {}
func (r *ownerRows) Err() error { return nil }
func (r *ownerRows) Next() bool { return len(r.ids) > 0 }
func (r *ownerRows) Scan(dest ...any) error {
	*dest[0].(*uuid.UUID) = r.ids[0]
	r.ids = r.ids[1:]
	return nil
}

func TestEmailBindingRequiresSingleVerifiedOwner(t *testing.T) {
	id, other := uuid.New(), uuid.New()
	email := "fixture@example.test"
	user := db.User{ID: id, Status: "active", Email: &email, UsernameKey: make([]byte, 32)}
	selection := Selection{Kind: Email, Value: strings.ToUpper(email)}
	verified := strings.Repeat("ab", 32)
	outage := errors.New("unavailable")
	for _, tc := range []struct {
		name     string
		owners   []uuid.UUID
		evidence string
		queryErr error
		want     bool
	}{
		{"verified", []uuid.UUID{id}, verified, nil, true},
		{"unverified", []uuid.UUID{id}, "", nil, false},
		{"missing", nil, verified, nil, false},
		{"different owner", []uuid.UUID{other}, verified, nil, false},
		{"shared", []uuid.UUID{id, other}, verified, nil, false},
		{"shared reversed", []uuid.UUID{other, id}, verified, nil, false},
		{"unavailable", nil, verified, outage, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bind := func(context.Context, contactproof.EvidenceReader, db.User) (string, error) {
				return tc.evidence, nil
			}
			b, err := selection.BindTx(t.Context(), emailTx{owners: tc.owners, err: tc.queryErr}, user, nil, bind)
			if !errors.Is(err, tc.queryErr) || b.Valid() != tc.want {
				t.Fatalf("valid=%t, error=%v", b.Valid(), err)
			}
		})
	}
}

func TestExplicitKindsAndCanonicalEmailBudget(t *testing.T) {
	for _, kind := range []Kind{Username, Email} {
		if !kind.Valid() {
			t.Fatal("supported kind rejected")
		}
	}
	for _, kind := range []Kind{"", "Email", "mobile", "legacy-email"} {
		if kind.Valid() {
			t.Fatal("unsupported kind admitted")
		}
	}
	canonical := Selection{Kind: Email, Value: "üser@example.test"}.BudgetValue(nil)
	if canonical != (Selection{Kind: Email, Value: " U\u0308SER@EXAMPLE.TEST "}).BudgetValue(nil) {
		t.Fatal("equivalent mailboxes used different quotas")
	}
	if canonical == (Selection{Kind: Username, Value: "üser@example.test"}).BudgetValue(nil) {
		t.Fatal("email and username selection collapsed")
	}
}

func TestBindingRejectsMixedOrMissingProvenance(t *testing.T) {
	digest := bytes.Repeat([]byte{5}, 32)
	email := Binding{Kind: Email, Digest: digest}
	username := Binding{Kind: Username, Digest: digest, UsernameEpoch: 1, UsernamePolicyID: "fixture", UsernameFingerprint: digest, UsernameLookupKeyID: "fixture"}
	if !email.Valid() || !username.Valid() {
		t.Fatal("valid provenance rejected")
	}
	for _, binding := range []Binding{
		{Kind: Email, Digest: digest, UsernameEpoch: 1},
		{Kind: Username, Digest: digest},
		{Kind: Email, Digest: []byte{1}},
		{Kind: "mobile", Digest: digest},
	} {
		if binding.Valid() {
			t.Fatal("malformed binding admitted")
		}
	}
}
