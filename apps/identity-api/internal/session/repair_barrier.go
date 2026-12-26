package session

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/password"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification/securitynotice"
)

// RepairFactor identifies the single factor authorized by a future repair grant.
type RepairFactor string

// Permitted repair targets are the three independently scoped factor mutations.
const (
	RepairPassword RepairFactor = "password"
	RepairPasskey  RepairFactor = "passkey"
	RepairTOTP     RepairFactor = "totp"
)

// ErrRepairBarrierActive denies further repair or alternative factor management.
var ErrRepairBarrierActive = fmt.Errorf("%w: fresh full-policy login required after repair", ErrAccountIneligible)

// RequireRepairBarrierClearTx reads primary SQL under the caller's account lock.
// An absent row means the account has no active repair. SQL errors deny use.
func RequireRepairBarrierClearTx(ctx context.Context, tx pgx.Tx, account uuid.UUID) error {
	if tx == nil || account == uuid.Nil {
		return ErrAccountIneligible
	}
	var active bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM session_auth.repair_barrier
		WHERE account=$1 AND reset_attempt IS NULL)`, account).Scan(&active); err != nil {
		return err
	}
	if active {
		return ErrRepairBarrierActive
	}
	return nil
}

// RepairFence identifies the latest completed barrier, including the exact
// clearing attempt. Both fields are zero for an account with no repair history.
// Future T28C grant issuance must capture this value under the account lock.
type RepairFence struct {
	RepairID, ResetAttempt uuid.UUID
}

// CurrentRepairFenceTx denies an active barrier and returns the immutable
// latest clear fence. Call under the same account lock at grant issuance/use.
func CurrentRepairFenceTx(ctx context.Context, tx pgx.Tx, account uuid.UUID) (RepairFence, error) {
	if tx == nil || account == uuid.Nil {
		return RepairFence{}, ErrAccountIneligible
	}
	var fence RepairFence
	var reset uuid.NullUUID
	err := tx.QueryRow(ctx, `SELECT repair_id,reset_attempt FROM session_auth.repair_barrier
		WHERE account=$1 ORDER BY (reset_attempt IS NULL) DESC, repair_epoch DESC LIMIT 1`, account).Scan(&fence.RepairID, &reset)
	if errors.Is(err, pgx.ErrNoRows) {
		return RepairFence{}, nil
	}
	if err != nil {
		return RepairFence{}, err
	}
	if !reset.Valid || reset.UUID == uuid.Nil {
		return RepairFence{}, ErrRepairBarrierActive
	}
	fence.ResetAttempt = reset.UUID
	return fence, nil
}

// lockRepairBarrierTx follows the user-row lock and precedes the operation
// sources. The account advisory lock serializes the absent-row case too.
func lockRepairBarrierTx(ctx context.Context, tx pgx.Tx, account uuid.UUID) error {
	_, err := tx.Exec(ctx, `SELECT session_auth.lock_active_repair_v1($1)`, account)
	return err
}

// RepairDecision pins the named grant and locked pre-mutation security state.
// Only the future repair writer may verify and spend the grant. That writer
// must roll back on every error and may never deliver authority after an
// uncertain commit. The ID must be the exact one-use repair identity.
type RepairDecision struct {
	Account, RepairID                                uuid.UUID
	Version, Epoch, PolicyRevision, FamilyGeneration int64
	Factor                                           RepairFactor
	Fence                                            RepairFence
	CredentialID                                     []byte    // New passkey ID, only for a passkey repair.
	PreviousCredentialID                             []byte    // Optional exact replaced passkey.
	Deadline                                         time.Time // Earliest original grant and ceremony deadline.
}

// LockedRepair is bound to one caller-owned deciding transaction. It cannot
// be constructed from a client response or used on a subsequent transaction.
type LockedRepair struct {
	tx             pgx.Tx
	decision       RepairDecision
	before         db.User
	totpGeneration *int64
	credentials    []db.WebauthnCredential
}

// LockRepairTx establishes the CP04 fence before grant/credential locks and
// mutations. The applicable username policy guard must already be acquired.
// T29 writers must independently verify all grant, contact and surviving-factor
// evidence and consume the exact grant in this transaction.
func LockRepairTx(ctx context.Context, tx pgx.Tx, d RepairDecision) (*LockedRepair, error) {
	if tx == nil || !d.valid() {
		return nil, ErrAccountIneligible
	}
	u, err := LockSQLAccountTx(ctx, tx, d.Account, false)
	if err != nil {
		return nil, err
	}
	fence, err := CurrentRepairFenceTx(ctx, tx, d.Account)
	if err != nil {
		return nil, err
	}
	if fence != d.Fence {
		return nil, ErrAccountIneligible
	}
	if u.AuthVersion != d.Version || u.AuthEpoch != d.Epoch || u.Status != "active" || u.DeletedAt.Valid ||
		u.PrivilegedGoverned || len(u.UsernameKey) != 32 || d.Factor == RepairTOTP && !u.IsMfaEnabled {
		return nil, ErrAccountIneligible
	}
	q := db.New(tx)
	privileged, err := q.UserHasPrivilegedRole(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	if privileged {
		return nil, ErrAccountIneligible
	}
	if d.Factor == RepairPasskey {
		if _, err := q.GetWebauthnCredential(ctx, d.CredentialID); !errors.Is(err, pgx.ErrNoRows) {
			if err != nil {
				return nil, err
			}
			return nil, ErrAccountIneligible
		}
	}
	credentials, err := q.ListWebauthnCredentialsByUser(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	if len(d.PreviousCredentialID) != 0 {
		found := false
		for _, key := range credentials {
			if bytes.Equal(key.ID, d.PreviousCredentialID) {
				found = true
				break
			}
		}
		if !found {
			return nil, ErrAccountIneligible
		}
	}
	generation, err := repairTOTPGeneration(ctx, tx, u)
	if err != nil {
		return nil, err
	}
	now, err := q.SessionDecisionTime(ctx)
	if err != nil {
		return nil, err
	}
	if !now.Time.Before(d.Deadline) {
		return nil, ErrAccountIneligible
	}
	d.CredentialID = bytes.Clone(d.CredentialID)
	d.PreviousCredentialID = bytes.Clone(d.PreviousCredentialID)
	return &LockedRepair{tx: tx, decision: d, before: u, totpGeneration: generation, credentials: credentials}, nil
}

func (d RepairDecision) valid() bool {
	return d.Account != uuid.Nil && d.RepairID != uuid.Nil && d.Version >= 0 && d.Epoch >= 0 &&
		d.PolicyRevision == SQLPolicyRevision && d.FamilyGeneration > 0 && !d.Deadline.IsZero() &&
		(d.Fence.RepairID == uuid.Nil) == (d.Fence.ResetAttempt == uuid.Nil) &&
		(d.Factor == RepairPassword || d.Factor == RepairPasskey || d.Factor == RepairTOTP) &&
		(d.Factor == RepairPasskey) == (len(d.CredentialID) > 0) && len(d.CredentialID) <= 1024 &&
		len(d.PreviousCredentialID) <= 1024 && (len(d.PreviousCredentialID) == 0 ||
		d.Factor == RepairPasskey && !bytes.Equal(d.CredentialID, d.PreviousCredentialID))
}

func repairTOTPGeneration(ctx context.Context, tx pgx.Tx, u db.User) (*int64, error) {
	generation, err := db.New(tx).CurrentTOTPGeneration(ctx, u.ID)
	if errors.Is(err, pgx.ErrNoRows) && !u.IsMfaEnabled {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !u.IsMfaEnabled || generation <= 0 {
		return nil, ErrAccountIneligible
	}
	return &generation, nil
}

func equalHash(a, b *string) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

// ActivateTx is the audit-only foundation for disposable repair fixtures. It
// stages the barrier and the existing T40B repair audit intent only
// after the named mutation and its version change. Call after grant consumption
// and resulting-state validation, then stage any other mandatory intents and
// call CheckDecisionDeadlineTx with the original deadline immediately before
// COMMIT. The future grant writer owns all those effects in this same tx.
func (r *LockedRepair) ActivateTx(ctx context.Context) error {
	return r.activateTx(ctx, nil, notification.English)
}

// ActivateWithNoticeTx uses the existing combined audit/notice writer for
// future T29 integrations once their notification authority is approved.
// A failed or missing writer never falls back to audit-only activation.
func (r *LockedRepair) ActivateWithNoticeTx(ctx context.Context, writer *securitynotice.Writer, locale notification.Locale) error {
	if writer == nil || !locale.Valid() {
		return ErrAccountIneligible
	}
	return r.activateTx(ctx, writer, locale)
}

func (r *LockedRepair) activateTx(ctx context.Context, writer *securitynotice.Writer, locale notification.Locale) error {
	if r == nil || r.tx == nil {
		return ErrAccountIneligible
	}
	d, tx := r.decision, r.tx
	q := db.New(tx)
	live, err := q.GetUserByID(ctx, d.Account)
	if err != nil {
		return err
	}
	handleOK := bytes.Equal(live.WebauthnUserHandle, r.before.WebauthnUserHandle) ||
		d.Factor == RepairPasskey && len(r.before.WebauthnUserHandle) == 0 && len(live.WebauthnUserHandle) == 8
	if live.AuthVersion != r.before.AuthVersion+1 || live.AuthEpoch <= r.before.AuthEpoch ||
		live.IsMfaEnabled != r.before.IsMfaEnabled || live.PrivilegedGoverned || live.Status != "active" ||
		!equalHash(live.Email, r.before.Email) || !bytes.Equal(live.PhoneEncrypted, r.before.PhoneEncrypted) ||
		!bytes.Equal(live.UsernameKey, r.before.UsernameKey) || !handleOK {
		return ErrAccountIneligible
	}
	if err := RequireRepairBarrierClearTx(ctx, tx, d.Account); err != nil {
		return err
	}
	generation, err := repairTOTPGeneration(ctx, tx, live)
	if err != nil {
		return err
	}
	if d.Factor != RepairPassword && !equalHash(live.PasswordHash, r.before.PasswordHash) ||
		d.Factor != RepairTOTP && (!bytes.Equal(live.MfaTotpSecretEncrypted, r.before.MfaTotpSecretEncrypted) ||
			!equalGeneration(generation, r.totpGeneration)) {
		return ErrAccountIneligible
	}
	keys, err := q.ListWebauthnCredentialsByUser(ctx, live.ID)
	if err != nil {
		return err
	}
	if !r.sameSurvivingKeys(keys) {
		return ErrAccountIneligible
	}
	var ref, previousRef []byte
	factorGeneration := live.AuthVersion
	switch d.Factor {
	case RepairPassword:
		if live.PasswordHash == nil || !password.SupportedHash(*live.PasswordHash) || equalHash(live.PasswordHash, r.before.PasswordHash) {
			return ErrAccountIneligible
		}
	case RepairPasskey:
		key, err := q.GetWebauthnCredential(ctx, d.CredentialID)
		if err != nil {
			return err
		}
		if key.UserID != live.ID || !key.UserVerified || !key.UserPresent || len(key.PublicKey) == 0 {
			return ErrAccountIneligible
		}
		digest := sha256.Sum256(d.CredentialID)
		ref = digest[:]
		if len(d.PreviousCredentialID) != 0 {
			digest := sha256.Sum256(d.PreviousCredentialID)
			previousRef = digest[:]
		}
	case RepairTOTP:
		if generation == nil || r.totpGeneration == nil || *generation != *r.totpGeneration+1 ||
			len(live.MfaTotpSecretEncrypted) == 0 || bytes.Equal(live.MfaTotpSecretEncrypted, r.before.MfaTotpSecretEncrypted) {
			return ErrAccountIneligible
		}
		factorGeneration = *generation
	default:
		return ErrAccountIneligible
	}
	if _, err := tx.Exec(ctx, `INSERT INTO session_auth.repair_barrier
		(repair_id,account,factor,credential_ref,previous_credential_ref,generation,repair_version,repair_epoch,policy_revision,requires_mfa,totp_generation)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, d.RepairID, live.ID, string(d.Factor), ref, previousRef,
		factorGeneration, live.AuthVersion, live.AuthEpoch, d.PolicyRevision, live.IsMfaEnabled, generation); err != nil {
		return err
	}
	metadata := map[string]string{"operation": "repaired", "factor": string(d.Factor), "family_generation": strconv.FormatInt(d.FamilyGeneration, 10)}
	if writer != nil {
		if _, err := writer.Record(ctx, tx, securitynotice.Change{Subject: live.ID, Actor: live.ID, Category: "arc", Revision: live.AuthVersion, Metadata: metadata, Locale: locale}); err != nil {
			return err
		}
	} else if err := audit.EnqueueSecurityChangeTx(ctx, tx, audit.SecurityIntentSubject(ctx), live.ID, live.ID, "arc", live.AuthVersion, metadata); err != nil {
		return err
	}
	return CheckDecisionDeadlineTx(ctx, tx, d.Deadline)
}

// Compare the full set of surviving credential identities and security material.
// The designated new key is the only possible addition and the exact named old
// key the only possible removal. Assertion counters and names are metadata.
func (r *LockedRepair) sameSurvivingKeys(after []db.WebauthnCredential) bool {
	expected := make(map[string]db.WebauthnCredential, len(r.credentials))
	for _, key := range r.credentials {
		if !bytes.Equal(key.ID, r.decision.PreviousCredentialID) {
			expected[string(key.ID)] = key
		}
	}
	count := len(expected)
	if r.decision.Factor == RepairPasskey {
		count++
	}
	if len(after) != count {
		return false
	}
	for _, key := range after {
		if bytes.Equal(key.ID, r.decision.CredentialID) {
			continue
		}
		old, ok := expected[string(key.ID)]
		if !ok || !bytes.Equal(key.PublicKey, old.PublicKey) || key.UserID != old.UserID ||
			key.UserPresent != old.UserPresent || key.UserVerified != old.UserVerified ||
			key.BackupEligible != old.BackupEligible || key.BackupState != old.BackupState ||
			key.Aaguid != old.Aaguid || key.AttestationType != old.AttestationType {
			return false
		}
	}
	return true
}

func equalGeneration(a, b *int64) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

// clearRepairBarrierTx is the mandatory part of FreshLoginHookTx. The database
// guard fills the clearing evidence from the exact newly staged normal graph.
// The account lock has been held since before any source/credential decision.
func clearRepairBarrierTx(ctx context.Context, tx pgx.Tx, account, attempt, sid uuid.UUID) error {
	_, err := tx.Exec(ctx, `UPDATE session_auth.repair_barrier SET reset_attempt=$2, reset_sid=$3
		WHERE account=$1 AND reset_attempt IS NULL`, account, attempt, sid)
	return err
}
