package stepup

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa/totp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func TestSQLStepUpFrozenBindings(t *testing.T) {
	expiry := time.Unix(1800000000, 123456000).UTC()
	token, err := newSQLToken(expiry)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := sqlExpiry(token); err != nil || !got.Equal(expiry) {
		t.Fatal("lost the original microsecond grant bound")
	}
	other, err := newSQLToken(expiry)
	if err != nil || other == token {
		t.Fatal("reused the same capability")
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	restamped := base64.RawURLEncoding.EncodeToString(raw)
	sess := session.Session{UserID: uuid.NewString(), ID: uuid.NewString(), DPoPJKT: "original", AuthVersion: 3}
	parent := uuid.New()
	contact := [32]byte{1}
	id := sqlSourceID(token, sess, parent, 5, contact, "")
	scopes := map[uuid.UUID]bool{id: true}
	for _, operation := range []string{"add", "change", "remove"} {
		purpose := PasswordPurpose(operation)
		scoped := sqlSourceID(token, sess, parent, 5, contact, purpose)
		if !ValidPasswordPurpose(purpose) || scopes[scoped] {
			t.Fatal("password operation shares a grant scope", operation)
		}
		scopes[scoped] = true
	}
	for _, invalid := range []string{"", "manage", "repair", "password", "Password_change"} {
		if PasswordPurpose(invalid) != "" || ValidPasswordPurpose(invalid) {
			t.Fatal("unexpected password purpose", invalid)
		}
	}

	if id == uuid.Nil || id == sqlSourceID(other, sess, parent, 5, contact, "") ||
		id == sqlSourceID(restamped, sess, parent, 5, contact, "") ||
		id == sqlSourceID(token, sess, uuid.New(), 5, contact, "") ||
		id == sqlSourceID(token, sess, parent, 6, contact, "") ||
		id == sqlSourceID(token, sess, parent, 5, [32]byte{2}, "") {
		t.Fatal("capability, deadline, parent, generation or contact substitution")
	}
	for name, change := range map[string]func(*session.Session){
		"subject": func(s *session.Session) { s.UserID = uuid.NewString() },
		"sid":     func(s *session.Session) { s.ID = uuid.NewString() },
		"jkt":     func(s *session.Session) { s.DPoPJKT = "other" },
		"version": func(s *session.Session) { s.AuthVersion++ },
	} {
		modified := sess
		change(&modified)
		if id == sqlSourceID(token, modified, parent, 5, contact, "") {
			t.Errorf("missing %s binding", name)
		}
	}
	sess.IdleExpiry = expiry.Add(time.Hour)
	sess.AbsoluteExpiry = expiry.Add(2 * time.Hour)
	if id != sqlSourceID(token, sess, parent, 5, contact, "") || !session.ActionDeadline(sess, expiry).Equal(expiry) {
		t.Fatal("session activity changed the source or extended the grant")
	}
	for _, malformed := range []string{"", "not.a.grant", token + "=", token[:len(token)-1], token[:len(token)-1] + "B",
		base64.RawURLEncoding.EncodeToString(make([]byte, sqlTokenBytes)),
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{255}, sqlTokenBytes))} {
		if _, err := sqlExpiry(malformed); err == nil {
			t.Fatal("accepted malformed or alternate encoding")
		}
	}
}

func TestSQLStepUpExclusiveDeadline(t *testing.T) {
	const step = 60000000
	accepted := time.Unix(step*30+7, 0).UTC()
	issued := accepted.Add(-time.Minute)
	until := totp.StepExpiry(step, 1)
	for _, expiry := range []time.Time{accepted.Add(time.Second), until} {
		for _, delta := range []time.Duration{-time.Microsecond, 0, time.Microsecond} {
			if validSQLStep(issued, accepted, step, until, expiry, expiry.Add(delta)) != (delta < 0) {
				t.Fatalf("wrong exclusive boundary at %s", delta)
			}
		}
	}
	if validSQLStep(issued, accepted, step, until, until, accepted.Add(-time.Microsecond)) ||
		validSQLStep(accepted.Add(time.Second), accepted, step, until, until, accepted) ||
		validSQLStep(issued, accepted, step, until.Add(time.Second), until, accepted) ||
		validSQLStep(issued, accepted, step, until, until.Add(time.Microsecond), accepted) ||
		validSQLStep(issued, accepted, step+2, totp.StepExpiry(step+2, 1), until, accepted) {
		t.Fatal("accepted a future, pre-session, inconsistent or extended TOTP fact")
	}
}

func TestSQLStepUpAdmissionScopes(t *testing.T) {
	keys := []session.CodeKey{{Version: 1, Key: bytes.Repeat([]byte{1}, 32)}, {Version: 2, Key: bytes.Repeat([]byte{2}, 32)}}
	subject := uuid.New()
	b, locks := sqlBudgets(keys, subject, "192.0.2.1")
	if len(b) != 3 || b[0].limit != 40 || b[0].window != time.Hour ||
		b[1].limit != 5 || b[1].window != time.Minute || b[2].limit != 20 || b[2].window != time.Hour ||
		!slices.IsSorted(locks) {
		t.Fatal("changed admission order, floor, or lock order")
	}
	sameSubnet, _ := sqlBudgets(keys, uuid.New(), "192.0.2.2")
	otherSubnet, _ := sqlBudgets(keys, subject, "192.0.3.1")
	overlap, _ := sqlBudgets(keys[1:], subject, "192.0.2.1")
	for i, scope := range b {
		if len(scope.tags) != 2 || bytes.Equal(scope.tags[0], scope.tags[1]) ||
			!bytes.Equal(scope.tags[1], overlap[i].tags[0]) ||
			bytes.Equal(scope.tags[0], sameSubnet[i].tags[0]) != (i == 0) ||
			bytes.Equal(scope.tags[0], otherSubnet[i].tags[0]) != (i != 0) {
			t.Errorf("incorrect rotation or scope isolation on dimension %d", i)
		}
	}
}

func TestSQLStepUpRejectsIncompleteAndUnsupported(t *testing.T) {
	ctx := t.Context()
	var disabled *SQL
	if result, err := disabled.Challenge(ctx, session.Session{}, ""); result != nil || !errors.Is(err, session.ErrStoreUnavailable) {
		t.Fatal("missing SQL authority did not close challenge")
	}
	s := &SQL{
		Admission: &session.SQLAdmission{Primary: session.PrimaryDB{Pool: &pgxpool.Pool{}}},
		Authority: &session.SQLAuthority{VerifyContact: func(context.Context, *db.Queries, uuid.UUID) error {
			t.Fatal("unexpected contact verification")
			return nil
		}},
		TTL:  DefaultTokenTTL,
		Keys: []session.CodeKey{{Version: 1, Key: bytes.Repeat([]byte{1}, 32)}},
		Decrypt: func(context.Context, []byte) ([]byte, error) {
			t.Fatal("unexpected factor decryption")
			return nil, nil
		},
	}
	for _, p := range []VerifyParams{{}, {Method: MethodWebAuthn}, {Method: "backup"}, {Method: MethodTOTP, Assertion: []byte("{}")}} {
		token, expiry, err := s.Verify(ctx, session.Session{}, p)
		if token != "" || !expiry.IsZero() || !errors.Is(err, ErrUnsupportedMethod) {
			t.Fatal("allowed a non-TOTP or mixed ceremony")
		}
	}
	if _, _, err := s.Verify(ctx, session.Session{}, VerifyParams{Method: MethodTOTP}); !errors.Is(err, session.ErrNoSession) {
		t.Fatal("accepted an unbound parent")
	}
	s.TTL = maxTokenTTL + time.Second
	if s.ready() {
		t.Fatal("enabled widened grant lifetime")
	}
	if _, err := ConsumeSQLTx(ctx, nil, session.Session{}, ""); !errors.Is(err, ErrNoGrant) {
		t.Fatal("allowed a missing capability")
	}
}
