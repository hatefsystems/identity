package session

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
)

func actionEvidenceFixture() db.LookupNormalSessionRow {
	at := func(offset int64) pgtype.Timestamptz {
		return pgtype.Timestamptz{Valid: true, Time: time.Unix(1800000000+offset, 0).UTC()}
	}
	generation, step := int64(12), int64(60000000)
	return db.LookupNormalSessionRow{
		Account: uuid.New(), Sid: uuid.New(), AttemptID: uuid.New(),
		Key: bytes.Repeat([]byte{1}, 32), CookieHash: bytes.Repeat([]byte{2}, 32),
		Method: MethodPasskey, CredentialRef: bytes.Repeat([]byte{3}, 32),
		Uv: true, Category: "ordinary", PolicyRevision: SQLPolicyRevision,
		Version: 4, CredentialGeneration: 4, Verified: at(0),
		RequiresMfa: true, Mechanism: "totp", FactorGeneration: &generation, FactorAt: at(2), Step: &step,
		Completed: at(3), Issued: at(4), LastSeen: at(5), IdleUntil: at(40), AbsoluteUntil: at(60),
	}
}

// T22A-U01 / TEST06. Inventory and session kind cannot replace a verified
// credential and an independent, matching SQL completion.
func TestT22AActionEvidence(t *testing.T) {
	row := actionEvidenceFixture()
	s, err := actionSession(row)
	if err != nil || s.SQLSource() != row.AttemptID || s.AuthVersion != row.Version ||
		s.ID != row.Sid.String() || s.UserID != row.Account.String() || s.Evidence.UV != UVVerified ||
		s.Evidence.Earned.TOTPStep != *row.Step || s.sql.factor != *row.FactorGeneration ||
		!s.Evidence.AuthenticatedAt.Equal(row.Verified.Time) || !s.Evidence.Earned.TOTPVerifiedAt.Equal(row.FactorAt.Time) {
		t.Fatal("incomplete SQL authority")
	}
	key := s.sql.key
	row.Key[0]++
	if s.sql.key != key {
		t.Fatal("retained a mutable database buffer")
	}
	for name, change := range map[string]func(*db.LookupNormalSessionRow){
		"source":     func(r *db.LookupNormalSessionRow) { r.AttemptID = uuid.Nil },
		"unknown":    func(r *db.LookupNormalSessionRow) { r.Method = "other" },
		"presence":   func(r *db.LookupNormalSessionRow) { r.Uv = false },
		"credential": func(r *db.LookupNormalSessionRow) { r.CredentialRef = nil },
		"generation": func(r *db.LookupNormalSessionRow) { r.CredentialGeneration++ },
		"policy":     func(r *db.LookupNormalSessionRow) { r.PolicyRevision++ },
		"governed":   func(r *db.LookupNormalSessionRow) { r.Category = "privileged" },
		"factor":     func(r *db.LookupNormalSessionRow) { r.FactorGeneration = nil },
		"missing":    func(r *db.LookupNormalSessionRow) { r.FactorAt.Valid = false },
		"unrelated":  func(r *db.LookupNormalSessionRow) { r.Mechanism = "none" },
		"order":      func(r *db.LookupNormalSessionRow) { r.Completed = r.Verified },
		"revoked":    func(r *db.LookupNormalSessionRow) { r.Revoked = r.LastSeen },
		"jkt":        func(r *db.LookupNormalSessionRow) { r.Key = nil },
	} {
		t.Run(name, func(t *testing.T) {
			r := actionEvidenceFixture()
			change(&r)
			if _, err := actionSession(r); !errors.Is(err, ErrNoSession) {
				t.Fatal("accepted contradictory evidence")
			}
		})
	}
}

// T22A-U01 / TEST14. Even if the outer session is refreshed, the original
// admitted idle deadline, grant and ceremony bounds remain independent.
func TestT22AActionDeadline(t *testing.T) {
	row := actionEvidenceFixture()
	s, err := actionSession(row)
	if err != nil {
		t.Fatal(err)
	}
	s.IdleExpiry = s.AbsoluteExpiry
	if !ActionDeadline(s).Equal(row.IdleUntil.Time) || !ActionDeadline(s, time.Time{}).IsZero() {
		t.Fatal("refresh or unknown bound extended authority")
	}
	end := row.IdleUntil.Time.Add(-time.Second)
	d := ActionDeadline(s, s.AbsoluteExpiry, end, row.IdleUntil.Time)
	for _, offset := range []time.Duration{-time.Microsecond, 0, time.Microsecond} {
		if expired(s, end.Add(offset)) || end.Add(offset).Before(d) != (offset < 0) {
			t.Fatalf("wrong grant boundary at %s", offset)
		}
	}
	if err := RecheckActionTx(context.Background(), nil, s); !errors.Is(err, ErrNoSession) {
		t.Fatal("accepted a restamped session")
	}
}
