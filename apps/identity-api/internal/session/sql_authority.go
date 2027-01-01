package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/identification"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

//go:embed policy-v1.json
var policyManifest []byte

// AuthorityDigest identifies the complete supported SQL admission policy.
func AuthorityDigest() [32]byte { return sha256.Sum256(policyManifest) }

// SQLPolicyRevision fences the integrated ordinary MFA policy.
const SQLPolicyRevision int64 = 4

const preauthCapacityGuard int64 = 5400002

// ErrSQLCredentialCloned distinguishes a locked counter rejection for audit.
var ErrSQLCredentialCloned = errors.New("session: WebAuthn counter did not advance")

// SQLAuthority verifies the original factor in the caller's deciding transaction.
// The contact verifier reads the protected contact against the same locked account.
type SQLAuthority struct {
	Usernames        *username.Store
	BindEmail        contactproof.EmailBinder
	VerifyContact    func(context.Context, *db.Queries, uuid.UUID) error
	FreshLoginHookTx func(context.Context, pgx.Tx, FreshLogin) error
}

// FreshLogin contains only facts from the pending normal-session commit.
type FreshLogin struct {
	Account, Attempt, SID   uuid.UUID
	Version, PolicyRevision int64
	Verified, Completed     time.Time
}

// PrimaryDecision is produced by the trusted verifier after a committed source
// reservation. CredentialID and PublicKey are bytes from the verified assertion.
type PrimaryDecision struct {
	Source, Reservation, Subject uuid.UUID
	Key, SourceBinding           []byte
	Version                      int64
	RequiresMFA                  bool
	Verified                     time.Time
	Method                       string
	PasswordHash                 string
	CredentialID, PublicKey      []byte
	UserHandle                   []byte
	BackupEligible               bool
	UV                           bool
	Counter                      uint32
	Metadata                     Metadata
}

// Metadata carries optional owner-visible request details.
type Metadata struct {
	IP        *netip.Addr
	UserAgent string
}

// SQLDelivery never persists raw capability material. Only the transaction
// owner can release it, following a known commit and a fresh delivery deadline.
type SQLDelivery struct {
	Subject, SID           uuid.UUID
	Cookie, Pending        string
	PrimaryMethod          string
	Expires, DecisionUntil time.Time
}

func sqlTime(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC().Truncate(time.Microsecond), Valid: !t.IsZero()}
}

func optionalID(id uuid.UUID) uuid.NullUUID { return uuid.NullUUID{UUID: id, Valid: id != uuid.Nil} }

func newCapability() (string, []byte, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", nil, err
	}
	digest := sha256.Sum256(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:]), digest[:], nil
}

// CapabilityDigest rejects alternate wire encodings before lookup.
func CapabilityDigest(raw string) ([]byte, error) {
	b, err := DecodeThumbprint(raw)
	if err != nil {
		return nil, ErrNoSession
	}
	h := sha256.Sum256(b)
	return h[:], nil
}

// DecodeThumbprint decodes the canonical unpadded SHA-256 representation.
func DecodeThumbprint(s string) ([]byte, error) {
	if len(s) != 43 {
		return nil, ErrAccountIneligible
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != 32 || base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, ErrAccountIneligible
	}
	return b, nil
}

func lockPolicy(ctx context.Context, tx pgx.Tx) error {
	if tx == nil {
		return ErrStoreUnavailable
	}
	if err := pglock.LockSessionPolicy(ctx, tx); err != nil {
		return err
	}
	p, err := db.New(tx).SessionAuthorityPolicy(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrStoreUnavailable
	}
	if err != nil {
		return err
	}
	d := AuthorityDigest()
	if p.Revision != SQLPolicyRevision || !bytes.Equal(p.RulesHash, d[:]) {
		return ErrStoreUnavailable
	}
	return nil
}

// LockSQLAccountTx takes the session-policy, optional preauth capacity, account
// advisory and user locks, in that order. The username guard precedes this call.
func LockSQLAccountTx(ctx context.Context, tx pgx.Tx, account uuid.UUID, mayIssuePreauth bool) (db.User, error) {
	if err := lockPolicy(ctx, tx); err != nil {
		return db.User{}, err
	}
	if mayIssuePreauth {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", preauthCapacityGuard); err != nil {
			return db.User{}, err
		}
	}
	if err := pglock.LockAccount(ctx, tx, account); err != nil {
		return db.User{}, err
	}
	u, err := db.New(tx).GetUserByIDForUpdate(ctx, account)
	if err != nil {
		return db.User{}, err
	}
	return u, lockRepairBarrierTx(ctx, tx, account)
}

// LockSQLSourceScopeTx fences source writes before obtaining or locking an
// attempt. Attributed sources retain the same account and user guards even
// when the account is soft-deleted. Any username guard must already be held.
func LockSQLSourceScopeTx(ctx context.Context, tx pgx.Tx, account uuid.NullUUID) (db.User, error) {
	if err := lockPolicy(ctx, tx); err != nil {
		return db.User{}, err
	}
	if !account.Valid {
		return db.User{}, nil
	}
	if err := pglock.LockAccount(ctx, tx, account.UUID); err != nil {
		return db.User{}, err
	}
	u, err := db.New(tx).GetUserForUpdateIncludingDeleted(ctx, account.UUID)
	if err != nil {
		return db.User{}, err
	}
	return u, lockRepairBarrierTx(ctx, tx, account.UUID)
}

// RejectSQLSource records a conclusive rejection of a known committed
// reservation. This is not a retry of verification or the issuance decision.
func RejectSQLSource(ctx context.Context, primary PrimaryDB, account uuid.NullUUID, source, owner uuid.UUID) error {
	return primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := LockSQLSourceScopeTx(ctx, tx, account); err != nil {
			return err
		}
		q := db.New(tx)
		row, err := q.LockSessionAttempt(ctx, source)
		if err != nil {
			return err
		}
		if row.Account != account || row.PolicyRevision != SQLPolicyRevision || row.State != "verifying" || owner == uuid.Nil || row.Reserved != optionalID(owner) {
			return ErrAccountIneligible
		}
		n, err := q.RejectSessionAttempt(ctx, db.RejectSessionAttemptParams{AttemptID: source, Reserved: optionalID(owner)})
		return oneRow(n, err)
	})
}

// CheckOrdinaryEligibility checks the locked account before expensive primary
// verification and again at the final authority decision.
func (a *SQLAuthority) CheckOrdinaryEligibility(ctx context.Context, q *db.Queries, u db.User, version int64) error {
	if a == nil || a.VerifyContact == nil {
		return ErrStoreUnavailable
	}
	if u.ID == uuid.Nil || u.Status != "active" || u.DeletedAt.Valid || u.PrivilegedGoverned || u.AuthVersion != version || len(u.UsernameKey) != 32 {
		return ErrAccountIneligible
	}
	privileged, err := q.UserHasPrivilegedRole(ctx, u.ID)
	if err != nil {
		return err
	}
	if privileged {
		return ErrAccountIneligible
	}
	err = a.VerifyContact(ctx, q, u.ID)
	if errors.Is(err, contactproof.ErrInvalid) {
		return ErrAccountIneligible
	}
	return err
}

func (a *SQLAuthority) eligibleEvidence(ctx context.Context, tx pgx.Tx, u db.User, p db.SessionAuthPrimaryEvidence) error {
	q := db.New(tx)
	if p.Category == "ordinary" {
		return a.CheckOrdinaryEligibility(ctx, q, u, p.Version)
	}
	if err := RequireRepairBarrierClearTx(ctx, tx, u.ID); err != nil {
		return err
	}
	if p.Category != "privileged" || a == nil || a.VerifyContact == nil || !u.PrivilegedGoverned ||
		u.Status != "active" || u.DeletedAt.Valid || u.AuthVersion != p.Version ||
		u.IsMfaEnabled != p.RequiresMfa || p.Account != u.ID || p.PolicyRevision != SQLPolicyRevision {
		return ErrAccountIneligible
	}
	var live bool
	if err := tx.QueryRow(ctx, `SELECT privileged_auth.check_login_evidence_v1($1,$2,$3,$4)`,
		p.AttemptID, p.Account, p.Verified, p.CredentialRef).Scan(&live); err != nil {
		return err
	}
	if !live {
		return ErrAccountIneligible
	}
	return a.VerifyContact(ctx, q, u.ID)
}

func verifyCredentialTx(ctx context.Context, q *db.Queries, u db.User, p PrimaryDecision) ([]byte, error) {
	switch p.Method {
	case MethodPassword:
		if p.UV || u.PasswordHash == nil || p.PasswordHash == "" || *u.PasswordHash != p.PasswordHash {
			return nil, ErrAccountIneligible
		}
		return nil, nil
	case MethodPasskey:
		if !p.UV || len(p.CredentialID) == 0 || len(p.PublicKey) == 0 ||
			len(p.UserHandle) == 0 || !bytes.Equal(u.WebauthnUserHandle, p.UserHandle) {
			return nil, ErrAccountIneligible
		}
		row, err := q.GetWebauthnCredentialForUpdate(ctx, p.CredentialID)
		if err != nil {
			return nil, err
		}
		if row.UserID != u.ID || !bytes.Equal(row.PublicKey, p.PublicKey) || row.BackupEligible != p.BackupEligible {
			return nil, ErrAccountIneligible
		}
		if int64(p.Counter) <= row.SignCount && (p.Counter != 0 || row.SignCount != 0) {
			return nil, ErrSQLCredentialCloned
		}
		n, err := q.UpdateWebauthnSignCount(ctx, db.UpdateWebauthnSignCountParams{ID: p.CredentialID, SignCount: int64(p.Counter)})
		if err = oneRow(n, err); err != nil {
			return nil, err
		}
		h := sha256.Sum256(p.CredentialID)
		return h[:], nil
	default:
		return nil, ErrAccountIneligible
	}
}

func oneRow(n int64, err error) error {
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrAccountIneligible
	}
	return nil
}

// sourceIdentifier extracts the immutable named association from its source.
func sourceIdentifier(flow string, raw []byte) (identification.Binding, error) {
	var binding identification.Binding
	switch flow {
	case "password":
		if err := json.Unmarshal(raw, &binding); err != nil {
			return binding, ErrAccountIneligible
		}
	case "named":
		var ceremony struct {
			IdentifierBinding identification.Binding `json:"identifier_binding"`
		}
		if err := json.Unmarshal(raw, &ceremony); err != nil {
			return binding, ErrAccountIneligible
		}
		binding = ceremony.IdentifierBinding
	default:
		return binding, nil
	}
	if !binding.Valid() {
		return binding, ErrAccountIneligible
	}
	return binding, nil
}

// GuardIdentifierSourceTx acquires the applicable username policy guard
// before any session-policy/account locks. The source flow and binding are
// immutable; this read supplies only the guard key, not earning authority.
func (a *SQLAuthority) GuardIdentifierSourceTx(ctx context.Context, tx pgx.Tx, source uuid.UUID) error {
	var flow string
	var raw []byte
	if err := tx.QueryRow(ctx, "SELECT flow,binding FROM session_auth.attempt WHERE attempt_id=$1", source).Scan(&flow, &raw); err != nil {
		return err
	}
	binding, err := sourceIdentifier(flow, raw)
	if err != nil {
		return err
	}
	if binding.Kind != identification.Username {
		return nil
	}
	if a.Usernames == nil {
		return ErrStoreUnavailable
	}
	guard, err := a.Usernames.GuardAuthority(ctx, tx)
	if err != nil {
		return err
	}
	if guard.Epoch != binding.UsernameEpoch || guard.PolicyID.String() != binding.UsernamePolicyID || !bytes.Equal(guard.Fingerprint[:], binding.UsernameFingerprint) || guard.KeyID != binding.UsernameLookupKeyID {
		return ErrAccountIneligible
	}
	return nil
}

// verifyIdentifierTx revalidates the persisted association for both the primary
// and independent MFA decision. The account and source locks are already held.
func (a *SQLAuthority) verifyIdentifierTx(ctx context.Context, tx pgx.Tx, u db.User, src db.SessionAuthAttempt) error {
	binding, err := sourceIdentifier(src.Flow, src.Binding)
	if err != nil {
		return err
	}
	if binding.Kind == "" {
		return nil
	}

	matches, err := binding.MatchesTx(ctx, tx, u, a.BindEmail)
	if err != nil {
		return err
	}
	if !matches {
		return ErrAccountIneligible
	}
	return nil
}

// DecidePrimaryTx stages a direct or MFA-pending disposition. Caller has
// acquired the appropriate username guard. No external effect occurs here.
func (a *SQLAuthority) DecidePrimaryTx(ctx context.Context, tx pgx.Tx, p PrimaryDecision) (SQLDelivery, error) {
	u, err := LockSQLAccountTx(ctx, tx, p.Subject, p.RequiresMFA)
	if err != nil {
		return SQLDelivery{}, err
	}
	// A changed policy requires fresh admission. Upgrading the capacity lock
	// after acquiring the account would invert the global lock order.
	if u.IsMfaEnabled != p.RequiresMFA {
		return SQLDelivery{}, ErrAccountIneligible
	}
	q := db.New(tx)
	src, err := q.LockSessionAttempt(ctx, p.Source)
	if err != nil {
		return SQLDelivery{}, err
	}
	if src.State != "verifying" || p.Reservation == uuid.Nil || src.Reserved != optionalID(p.Reservation) ||
		len(p.Key) != 32 || !bytes.Equal(src.Binding, p.SourceBinding) || !bytes.Equal(src.Key, p.Key) || src.PolicyRevision != SQLPolicyRevision {
		return SQLDelivery{}, ErrAccountIneligible
	}
	boundMethod := src.Flow == "password" && p.Method == MethodPassword || src.Flow == "named" && p.Method == MethodPasskey
	if src.Flow == "discoverable" {
		if src.BeginEpoch == nil || u.AuthEpoch >= *src.BeginEpoch || src.Account.Valid || p.Method != MethodPasskey {
			return SQLDelivery{}, ErrAccountIneligible
		}
	} else if src.Account != optionalID(u.ID) || src.Version == nil || *src.Version != p.Version ||
		!boundMethod {
		return SQLDelivery{}, ErrAccountIneligible
	}
	if err = a.CheckOrdinaryEligibility(ctx, q, u, p.Version); err != nil {
		return SQLDelivery{}, err
	}
	if err = a.verifyIdentifierTx(ctx, tx, u, src); err != nil {
		return SQLDelivery{}, err
	}
	ref, err := verifyCredentialTx(ctx, q, u, p)
	if err != nil {
		return SQLDelivery{}, err
	}
	now, err := q.SessionDecisionTime(ctx)
	if err != nil {
		return SQLDelivery{}, err
	}
	verified := sqlTime(p.Verified)
	if !verified.Valid || verified.Time.Before(src.Opened.Time) || verified.Time.After(now.Time) || !now.Time.Before(src.Deadline.Time) {
		return SQLDelivery{}, ErrAccountIneligible
	}
	fact := db.InsertPrimaryEvidenceParams{AttemptID: src.AttemptID, Account: u.ID, Version: u.AuthVersion, PolicyRevision: src.PolicyRevision,
		Key: src.Key, Method: p.Method, CredentialRef: ref, Uv: p.UV, Verified: verified, RequiresMfa: u.IsMfaEnabled}
	if err = q.InsertPrimaryEvidence(ctx, fact); err != nil {
		return SQLDelivery{}, err
	}
	return a.decidePrimaryDisposition(ctx, tx, u, src, p, verified, now)
}

// DecidePrivilegedPrimaryTx completes the distinct privileged primary after
// the hardware verifier has recorded its signed assertion in this transaction.
func (a *SQLAuthority) DecidePrivilegedPrimaryTx(ctx context.Context, tx pgx.Tx, p PrimaryDecision) (SQLDelivery, error) {
	u, err := LockSQLAccountTx(ctx, tx, p.Subject, p.RequiresMFA)
	if err != nil {
		return SQLDelivery{}, err
	}
	if err := RequireRepairBarrierClearTx(ctx, tx, u.ID); err != nil {
		return SQLDelivery{}, err
	}
	if a == nil || a.VerifyContact == nil || !u.PrivilegedGoverned || u.IsMfaEnabled != p.RequiresMFA ||
		u.AuthVersion != p.Version || u.Status != "active" || u.DeletedAt.Valid ||
		p.Reservation == uuid.Nil || !p.UV || p.Method != MethodPasskey || len(p.CredentialID) == 0 || len(p.Key) != 32 {
		return SQLDelivery{}, ErrAccountIneligible
	}
	q := db.New(tx)
	src, err := q.LockSessionAttempt(ctx, p.Source)
	if err != nil {
		return SQLDelivery{}, err
	}
	if src.State != "verifying" || src.Flow != "privileged" || src.Reserved != optionalID(p.Reservation) ||
		src.Account != optionalID(u.ID) || src.Version == nil || *src.Version != p.Version ||
		src.PolicyRevision != SQLPolicyRevision || !bytes.Equal(src.Key, p.Key) || !bytes.Equal(src.Binding, p.SourceBinding) {
		return SQLDelivery{}, ErrAccountIneligible
	}
	if err := a.VerifyContact(ctx, q, u.ID); err != nil {
		return SQLDelivery{}, err
	}
	now, err := q.SessionDecisionTime(ctx)
	if err != nil {
		return SQLDelivery{}, err
	}
	verified := sqlTime(p.Verified)
	if !verified.Valid || verified.Time.Before(src.Opened.Time) || verified.Time.After(now.Time) || !now.Time.Before(src.Deadline.Time) {
		return SQLDelivery{}, ErrAccountIneligible
	}
	ref := sha256.Sum256(p.CredentialID)
	_, err = tx.Exec(ctx, `INSERT INTO session_auth.primary_evidence(attempt_id,account,version,policy_revision,category,key,method,
        credential_ref,credential_generation,uv,verified,requires_mfa)
        VALUES($1,$2,$3,$4,'privileged',$5,'passkey',$6,$3,true,$7,$8)`,
		p.Source, u.ID, u.AuthVersion, src.PolicyRevision, src.Key, ref[:], verified, u.IsMfaEnabled)
	if err != nil {
		return SQLDelivery{}, err
	}
	return a.decidePrimaryDisposition(ctx, tx, u, src, p, verified, now)
}

func (a *SQLAuthority) decidePrimaryDisposition(ctx context.Context, tx pgx.Tx, u db.User, src db.SessionAuthAttempt, p PrimaryDecision, verified, now pgtype.Timestamptz) (SQLDelivery, error) {
	q := db.New(tx)
	var err error
	result := SQLDelivery{DecisionUntil: src.Deadline.Time}
	disposition := "direct"
	if u.IsMfaEnabled {
		disposition = "pending"
		n, err := q.CountLivePreauth(ctx)
		if err != nil {
			return SQLDelivery{}, err
		}
		if n >= 10000 {
			return SQLDelivery{}, ErrStoreUnavailable
		}
		handle, digest, err := newCapability()
		if err != nil {
			return SQLDelivery{}, err
		}
		expires := earlier(now.Time.Add(5*time.Minute), verified.Time.Add(24*time.Hour))
		if src.Flow == "privileged" {
			expires = earlier(expires, src.Deadline.Time)
		}
		if err = q.InsertSessionPreauth(ctx, db.InsertSessionPreauthParams{AttemptID: p.Source, Account: u.ID, HandleHash: digest, Issued: now, Expires: sqlTime(expires)}); err != nil {
			return SQLDelivery{}, err
		}
		result.Pending, result.Expires = handle, expires
	} else {
		c := db.InsertSessionCompletionParams{AttemptID: p.Source, Account: u.ID, Mechanism: "none", Completed: now}
		result, err = stageNormal(ctx, tx, c, verified.Time, p.Metadata, src.Deadline.Time)
		if err != nil {
			return SQLDelivery{}, err
		}
	}
	n, err := q.SetSessionDisposition(ctx, db.SetSessionDispositionParams{ID: p.Source, Owner: p.Reservation, Account: optionalID(u.ID), Version: &u.AuthVersion, Disposition: disposition})
	if err = oneRow(n, err); err != nil {
		return SQLDelivery{}, err
	}
	if result.Cookie != "" {
		if err := a.runFreshHook(ctx, tx, result, p.Source, u.AuthVersion, verified.Time, now.Time); err != nil {
			return SQLDelivery{}, err
		}
	}
	return result, nil
}

func (a *SQLAuthority) runFreshHook(ctx context.Context, tx pgx.Tx, result SQLDelivery, source uuid.UUID, version int64, verified, completed time.Time) error {
	if err := clearRepairBarrierTx(ctx, tx, result.Subject, source, result.SID); err != nil {
		return err
	}
	if a.FreshLoginHookTx == nil {
		return nil
	}
	return a.FreshLoginHookTx(ctx, tx, FreshLogin{Account: result.Subject, Attempt: source, SID: result.SID, Version: version, PolicyRevision: SQLPolicyRevision, Verified: verified, Completed: completed})
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func stageNormal(ctx context.Context, tx pgx.Tx, c db.InsertSessionCompletionParams, verified time.Time, m Metadata, deadline time.Time) (SQLDelivery, error) {
	q := db.New(tx)
	if err := q.InsertSessionCompletion(ctx, c); err != nil {
		return SQLDelivery{}, err
	}
	cookie, digest, err := newCapability()
	if err != nil {
		return SQLDelivery{}, err
	}
	absolute := verified.Add(24 * time.Hour)
	idle := earlier(c.Completed.Time.Add(2*time.Hour), absolute)
	if !utf8.ValidString(m.UserAgent) {
		return SQLDelivery{}, ErrAccountIneligible
	}
	ua := []rune(m.UserAgent)
	if len(ua) > 256 {
		ua = ua[:256]
	}
	agent := string(ua)

	sid := uuid.New()
	err = q.InsertNormalSession(ctx, db.InsertNormalSessionParams{Sid: sid, CookieHash: digest, AttemptID: c.AttemptID, Account: c.Account, Issued: c.Completed,
		IdleUntil: sqlTime(idle), AbsoluteUntil: sqlTime(absolute), Ip: m.IP, UserAgent: &agent})
	if err != nil {
		return SQLDelivery{}, err
	}
	user, err := q.GetUserByID(ctx, c.Account)
	if err != nil {
		return SQLDelivery{}, err
	}
	if err := audit.EnqueueSecurityChangeTx(ctx, tx, audit.SecurityIntentSubject(ctx), c.Account, c.Account, "authority", user.AuthVersion, map[string]string{"operation": "issued"}); err != nil {
		return SQLDelivery{}, err
	}
	return SQLDelivery{Subject: c.Account, SID: sid, Cookie: cookie, Expires: absolute, DecisionUntil: earlier(deadline, idle)}, nil
}

// CompleteNormalTx consumes the locked, reserved preauth in T21A's existing
// transaction. The caller took the applicable username policy guard, then
// session policy/account/user/source/preauth locks before
// inserting the one accepted login step. It must roll back on every error.
func (a *SQLAuthority) CompleteNormalTx(ctx context.Context, tx pgx.Tx, subject, source, claim uuid.UUID, key []byte, meta Metadata) (SQLDelivery, error) {
	if tx == nil || source == uuid.Nil || subject == uuid.Nil || claim == uuid.Nil || len(key) != 32 {
		return SQLDelivery{}, ErrAccountIneligible
	}
	q := db.New(tx)
	u, err := LockSQLAccountTx(ctx, tx, subject, false)
	if err != nil {
		return SQLDelivery{}, err
	}
	src, err := q.LockSessionAttempt(ctx, source)
	if err != nil {
		return SQLDelivery{}, err
	}
	if src.State != "pending" || src.Account != optionalID(subject) {
		return SQLDelivery{}, ErrAccountIneligible
	}
	p, err := q.GetSessionPrimary(ctx, source)
	if err != nil {
		return SQLDelivery{}, err
	}
	if !p.RequiresMfa || !u.IsMfaEnabled || p.Account != subject || !bytes.Equal(p.Key, key) || p.PolicyRevision != SQLPolicyRevision {
		return SQLDelivery{}, ErrAccountIneligible
	}
	if err = a.eligibleEvidence(ctx, tx, u, p); err != nil {
		return SQLDelivery{}, err
	}
	if err = a.verifyIdentifierTx(ctx, tx, u, src); err != nil {
		return SQLDelivery{}, err
	}
	h, err := q.LockSessionPreauth(ctx, source)
	if err != nil {
		return SQLDelivery{}, err
	}
	if h.State != "claimed" || h.Claim != optionalID(claim) || h.Account != subject {
		return SQLDelivery{}, ErrAccountIneligible
	}
	f, err := q.GetLoginStep(ctx, db.GetLoginStepParams{Account: subject, SourceID: source})
	if err != nil {
		return SQLDelivery{}, err
	}
	now, err := q.SessionDecisionTime(ctx)
	if err != nil {
		return SQLDelivery{}, err
	}
	// Avoid overflow and require the match and decision to use the original
	// configured drift window (30 second steps, one neighbor either side).
	matchStep, decideStep := f.Accepted.Time.Unix()/30, now.Time.Unix()/30
	deadline := earlier(h.Expires.Time, f.ValidThrough.Time)
	if f.Step < matchStep-1 || f.Step > matchStep+1 || f.Step < decideStep-1 || f.Step > decideStep+1 ||
		f.Accepted.Time.Before(h.Issued.Time) || f.Accepted.Time.After(now.Time) || !now.Time.Before(deadline) {
		return SQLDelivery{}, ErrAccountIneligible
	}
	deadline = earlier(deadline, time.Unix((f.Step+2)*30, 0))
	n, err := q.SpendSessionPreauth(ctx, db.SpendSessionPreauthParams{AttemptID: source, Claim: optionalID(claim), Ended: now})
	if err = oneRow(n, err); err != nil {
		return SQLDelivery{}, err
	}
	n, err = q.SetSessionMFADone(ctx, source)
	if err = oneRow(n, err); err != nil {
		return SQLDelivery{}, err
	}
	c := db.InsertSessionCompletionParams{Account: subject, AttemptID: source, Mechanism: "totp", FactorGeneration: &f.Generation, Step: &f.Step, FactorAt: f.Accepted, Completed: now, Claim: optionalID(claim)}
	result, err := stageNormal(ctx, tx, c, p.Verified.Time, meta, deadline)
	if err != nil {
		return SQLDelivery{}, err
	}
	if err := a.runFreshHook(ctx, tx, result, source, p.Version, p.Verified.Time, now.Time); err != nil {
		return SQLDelivery{}, err
	}
	return result, nil
}

// CheckDecisionDeadlineTx runs after all potentially blocking writes and hook
// work. Call Commit immediately after a successful check.
func CheckDecisionDeadlineTx(ctx context.Context, tx pgx.Tx, deadline time.Time) error {
	_, err := CheckedDecisionTimeTx(ctx, tx, deadline)
	return err
}

// CheckedDecisionTimeTx forces deferred checks and returns the final primary
// clock observation only while authorized. Use it for any remaining in-memory
// policy checks, then commit immediately or roll back.
func CheckedDecisionTimeTx(ctx context.Context, tx pgx.Tx, deadline time.Time) (time.Time, error) {
	if tx == nil {
		return time.Time{}, ErrStoreUnavailable
	}
	if _, err := tx.Exec(ctx, "SET CONSTRAINTS ALL IMMEDIATE"); err != nil {
		return time.Time{}, err
	}
	now, err := db.New(tx).SessionDecisionTime(ctx)
	if err != nil {
		return time.Time{}, err
	}
	if !now.Time.Before(deadline) {
		return time.Time{}, ErrAccountIneligible
	}
	return now.Time, nil
}

// ResolveNormalTx performs one non-renewing primary snapshot lookup. Private
// projections use this returned snapshot. Writers lock the account and exact
// SID first, then resolve before locking subsequent operation classes.
func ResolveNormalTx(ctx context.Context, tx pgx.Tx, cookie []byte, subject, sid uuid.UUID, key []byte, until time.Time) (db.LookupNormalSessionRow, error) {
	if tx == nil || len(cookie) != 0 && len(cookie) != 32 || len(cookie) == 0 && (subject == uuid.Nil || sid == uuid.Nil) || key != nil && len(key) != 32 {
		return db.LookupNormalSessionRow{}, ErrNoSession
	}
	d := AuthorityDigest()
	bound := sqlTime(until)
	if until.IsZero() {
		bound = pgtype.Timestamptz{InfinityModifier: pgtype.Infinity, Valid: true}
	}
	row, err := db.New(tx).LookupNormalSession(ctx, db.LookupNormalSessionParams{CookieHash: cookie, Subject: optionalID(subject), Sid: optionalID(sid), Jkt: key, ConsumerUntil: bound, PolicyDigest: d[:]})
	if errors.Is(err, pgx.ErrNoRows) {
		return db.LookupNormalSessionRow{}, ErrNoSession
	}
	return row, err
}
