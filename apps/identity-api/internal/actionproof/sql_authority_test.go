package actionproof

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactcode"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// Keep the original tests of the non-SQL binding primitives independent of
// session admission. Production call sites must supply the admitted session.
func (s *Service) contactAuthorization(ctx context.Context, tx pgx.Tx, b contactcode.DeletionBinding, a ContactAuthorization) error {
	return s.checkContactAuthorization(ctx, tx, session.Session{}, b, a)
}

func (s *Service) mfaEnrollmentBinding(ctx context.Context, q *db.Queries, b contactcode.DeletionBinding, a MFAEnrollmentAuthorization) error {
	return s.checkMFAEnrollmentBinding(ctx, q, session.Session{}, b, a)
}

func TestSQLProofParentCommitment(t *testing.T) {
	f := newPasswordChangeFixture(t)
	src, u := uuid.New(), f.database.user
	u.PhoneEncrypted = []byte("target")
	expiry := time.Now().UTC().Add(time.Minute).Truncate(time.Millisecond)
	mac := func(source uuid.UUID, user db.User, at time.Time, slot, evidence string) []byte {
		t.Helper()
		got, err := f.service.parentMAC(source, user, "phone", []byte(slot), at, []byte(evidence))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	base := mac(src, u, expiry, "slot", "evidence")
	if !bytes.Equal(base, mac(src, u, expiry.In(time.FixedZone("other", 3600)), "slot", "evidence")) {
		t.Fatal("same SQL instant changed the commitment")
	}
	verifier, target := u, u
	verifier.PasswordHash = new("replacement")
	target.PhoneEncrypted = []byte("other")
	for field, substituted := range map[string][]byte{
		"attempt":     mac(uuid.New(), u, expiry, "slot", "evidence"),
		"verifier":    mac(src, verifier, expiry, "slot", "evidence"),
		"target":      mac(src, target, expiry, "slot", "evidence"),
		"deadline":    mac(src, u, expiry.Add(time.Microsecond), "slot", "evidence"),
		"association": mac(src, u, expiry, "other", "evidence"),
		"old contact": mac(src, u, expiry, "slot", "other"),
	} {
		if bytes.Equal(substituted, base) {
			t.Errorf("missing %s binding", field)
		}
	}
}

func TestSQLProofNoFallbackOrDiscardedDeadline(t *testing.T) {
	f := newPasswordChangeFixture(t)
	f.service.deps.Primary = &session.PrimaryDB{}
	f.service.deps.Sessions = nil
	proof := testCapability(3)
	if _, err := f.service.live(t.Context(), f.sess); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("non-SQL parent admitted", err)
	}
	if err := f.service.ConsumePasswordChangeTx(t.Context(), f.database, f.sess, proof); !errors.Is(err, ErrUnavailable) {
		t.Fatal("SQL consumer could discard the proof expiry", err)
	}
	if expiry, err := f.service.ConsumePasswordChangeSQLTx(t.Context(), f.database, f.sess, proof); err == nil || !expiry.IsZero() {
		t.Fatal("non-SQL session consumed SQL action authority")
	}
	if f.database.beginCalls != 0 || f.database.deleteCalls != 0 || f.database.commits != 0 {
		t.Fatal("denial touched caller-owned effects")
	}
	if authorityError(session.ErrSQLCommitUnknown) != ErrOutcomeUnknown || authorityError(pgx.ErrTxCommitRollback) != ErrUnavailable {
		t.Fatal("known rollback confused with unknown commit")
	}
}
