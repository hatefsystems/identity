package privileged

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// ActionScope identifies an admitted administrative or legal operation and its
// exact target.
type ActionScope struct {
	Purpose string
	Target  uuid.UUID
}

// Scoped one-use action-proof purposes for CP03 protected administrative and
// legal mutations and sensitive disclosures.
const (
	ActionUserStatusWrite         = "admin.users.status.write"
	ActionUserReadPII             = "admin.users.read.pii"
	ActionUserListPII             = "admin.users.list.pii"
	ActionUserLookupPII           = "admin.users.lookup.pii"
	ActionLegalHoldsApply         = "legal.holds.apply"
	ActionLegalHoldsRead          = "legal.holds.read"
	ActionLegalHoldsRelease       = "legal.holds.release"
	ActionLegalHoldsReview        = "legal.holds.review"
	ActionLegalHoldsReviewsRead   = "legal.holds.reviews.read"
	ActionLegalPreservationCreate = "legal.preservation.create"
	ActionLegalInquiryLookup      = "legal.inquiry.lookup"
	ActionLegalCasesCreate        = "legal.cases.create"
	ActionLegalCasesRead          = "legal.cases.read"
	ActionLegalCasesRevise        = "legal.cases.revise"
	ActionLegalCasesReview        = "legal.cases.review"
	ActionLegalCasesClose         = "legal.cases.close"
	ActionLegalCasesResponsePrep  = "legal.cases.response.prepare"
	ActionLegalCasesResponseAppr  = "legal.cases.response.approve"
	ActionLegalCasesResponseDeliv = "legal.cases.response.deliver"
	ActionLegalTranspPrepare      = "legal.transparency.prepare"
	ActionLegalTranspApprove      = "legal.transparency.approve"
	ActionLegalTranspDownload     = "legal.transparency.download"
)

func (s ActionScope) valid() bool {
	if s.Target == uuid.Nil {
		return false
	}
	switch s.Purpose {
	case ActionUserStatusWrite,
		ActionUserReadPII,
		ActionUserListPII,
		ActionUserLookupPII,
		ActionLegalHoldsApply,
		ActionLegalHoldsRead,
		ActionLegalHoldsRelease,
		ActionLegalHoldsReview,
		ActionLegalHoldsReviewsRead,
		ActionLegalPreservationCreate,
		ActionLegalInquiryLookup,
		ActionLegalCasesCreate,
		ActionLegalCasesRead,
		ActionLegalCasesRevise,
		ActionLegalCasesReview,
		ActionLegalCasesClose,
		ActionLegalCasesResponsePrep,
		ActionLegalCasesResponseAppr,
		ActionLegalCasesResponseDeliv,
		ActionLegalTranspPrepare,
		ActionLegalTranspApprove,
		ActionLegalTranspDownload:
		return true
	default:
		return false
	}
}

// LookupTarget deterministically binds a canonical non-UUID lookup value
// (for example a normalized email or legal inquiry identifier) to a non-nil
// RFC 4122 version-8 UUID without storing plaintext PII in reauthentication state.
func LookupTarget(purpose, canonical string) uuid.UUID {
	h := sha256.New()
	_, _ = h.Write([]byte("hatef.privileged.action.target.v1\x00"))
	_, _ = h.Write([]byte(purpose))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(canonical))
	var sum [32]byte
	h.Sum(sum[:0])
	var id uuid.UUID
	copy(id[:], sum[:16])
	id[6] = (id[6] & 0x0f) | 0x80
	id[8] = (id[8] & 0x3f) | 0x80
	if id == uuid.Nil {
		id[15] = 1
	}
	return id
}

// ConsumeActionProofTx consumes the proof in the transaction that executes the
// protected operation. Callers with additional account locks acquire the SQL
// policy guard first and take the account locks in UUID order.
func (l HardwareLogin) ConsumeActionProofTx(ctx context.Context, tx pgx.Tx, account, sid, source uuid.UUID, cookie string, scope ActionScope) error {
	if !scope.valid() || tx == nil || source == uuid.Nil {
		return ErrDenied
	}
	key, cookieHash, err := l.reauthenticationBinding(ctx, account, sid, cookie)
	if err != nil {
		return err
	}
	if _, err := session.LockSQLAccountTx(ctx, tx, account, false); err != nil {
		return err
	}
	if err := l.Authority.VerifyContact(ctx, db.New(tx), account); err != nil {
		return err
	}
	return enrollmentDecision(ctx, tx, `SELECT privileged_auth.consume_action_assertion_v1($1,$2,$3,$4,$5,$6,$7)`,
		source, account, sid, cookieHash, key, scope.Purpose, scope.Target)
}

// PresentedActor resolves the account and revision behind the cookie and browser
// proof. The deciding operation must independently revalidate live authority.
func (l HardwareLogin) PresentedActor(ctx context.Context, sid uuid.UUID, cookie string) (uuid.UUID, int64, error) {
	proof := dpop.ProofFromContext(ctx)
	if proof == nil || sid == uuid.Nil {
		return uuid.Nil, 0, ErrDenied
	}
	key, err := session.DecodeThumbprint(proof.JKT)
	if err != nil {
		return uuid.Nil, 0, ErrDenied
	}
	digest, err := session.CapabilityDigest(cookie)
	if err != nil {
		return uuid.Nil, 0, ErrDenied
	}
	var account uuid.UUID
	var version int64
	err = l.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT s.account,p.version FROM session_auth.browser_session s
			JOIN session_auth.primary_evidence p ON p.attempt_id=s.attempt_id AND p.account=s.account
			WHERE s.sid=$1 AND s.cookie_hash=$2 AND p.key=$3 AND p.category='privileged'
			  AND privileged_auth.fresh_parent_v1(s.account,s.sid,s.cookie_hash,p.key)`,
			sid, digest, key).Scan(&account, &version)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDenied
		}
		return err
	})
	if err != nil {
		return uuid.Nil, 0, err
	}
	return account, version, nil
}

// AuthorizeParentTx checks live authority and verified contact in the caller's
// transaction. This also keeps the SQL policy and account guards through commit.
func (l HardwareLogin) AuthorizeParentTx(ctx context.Context, tx pgx.Tx, account, sid uuid.UUID, cookie string) error {
	key, digest, err := l.reauthenticationBinding(ctx, account, sid, cookie)
	if err != nil {
		return err
	}
	if _, err := session.LockSQLAccountTx(ctx, tx, account, false); err != nil {
		return err
	}
	if err := l.Authority.VerifyContact(ctx, db.New(tx), account); err != nil {
		return err
	}
	return enrollmentDecision(ctx, tx, `SELECT privileged_auth.fresh_parent_v1($1,$2,$3,$4)`, account, sid, digest, key)
}
