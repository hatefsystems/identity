// Package contactmanager owns the primary-contact maintenance transaction boundary.
package contactmanager

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/actionproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactcode"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/emailaddress"
	"github.com/hatefsystems/identity/apps/identity-api/internal/lifecycle"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification/securitynotice"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/smsotp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

// Errors are fixed public categories; underlying diagnostics may contain PII.
var (
	ErrInvalid                 = errors.New("contactmanager: invalid request")
	ErrUnauthorized            = errors.New("contactmanager: fresh authority unavailable")
	ErrConflict                = errors.New("contactmanager: contact conflicts with account state")
	ErrUnavailable             = errors.New("contactmanager: dependency unavailable")
	ErrOutcomeUnknown          = errors.New("contactmanager: outcome unknown")
	ErrEmailRemovalUnavailable = errors.New("contactmanager: email removal unavailable")
	ErrExpired                 = errors.New("contactmanager: authority or ownership expired")
	ErrInvalidCode             = errors.New("contactmanager: invalid ownership code")
	ErrRateLimited             = errors.New("contactmanager: bounded quota exhausted")
)

// Beginner opens short transactions, without automatic retries.
type Beginner interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}

// SessionReader checks live Redis authority without renewal or SQL locking.
type SessionReader interface {
	LookupByID(context.Context, string, string) (session.Session, error)
}

// Indexer preserves the existing, distinct email and maintenance-phone indexing rules.
type Indexer interface {
	Compute(string) string
	ComputeEmail(string) (string, error)
}

// Proofs consumes start authority once and revalidates its frozen bindings read-only.
type Proofs interface {
	ConsumeContactStartTx(context.Context, pgx.Tx, session.Session, string, string, string, username.GuardAuthority) (actionproof.ContactAuthorization, error)
	ValidateContactTx(context.Context, pgx.Tx, session.Session, actionproof.ContactAuthorization, username.GuardAuthority) error
}

// Deps shares current account, session, evidence and bounded code infrastructure.
type Deps struct {
	DB        Beginner
	Primary   *session.PrimaryDB
	Authority *session.SQLAuthority
	Grants    session.ActionGrantAuthority
	Queries   *db.Queries
	Sessions  SessionReader
	Cipher    contactproof.Cipher
	Indexer   Indexer
	Codes     *contactcode.Service
	Proofs    Proofs
	Policy    accountpolicy.Policy
	Notices   *securitynotice.Writer
}

// StrongAuthorization is genuinely earned and spent by the HTTP Step-up boundary.
// It is not an action-scoped grant and must never be reconstructed from a session.
type StrongAuthorization struct {
	UserID, SessionID, DPoPJKT string
	AuthVersion                int64
	Method                     string
	ExpiresAt                  time.Time
}

// Authorization carries exactly one SQL Step-up token, scoped action proof or
// already-spent grant from the non-SQL regression composition.
type Authorization struct {
	Grant    *StrongAuthorization
	Proof    string
	SQLToken string
}

// StartResult escapes only after acknowledged pending commit and exact code activation.
type StartResult struct {
	VerificationID string
	ExpiresAt      time.Time
}

// Contact reports current canonical value and only authenticated verification evidence.
type Contact struct {
	Value              string     `json:"value"`
	Verified           bool       `json:"verified"`
	VerifiedAt         *time.Time `json:"verified_at"`
	RecoveryStatus     string     `json:"recovery_status"`
	RecoveryEligibleAt *time.Time `json:"recovery_eligible_at"`
}

// Contacts excludes backup data, pending handles and authentication evidence.
type Contacts struct {
	Email *Contact `json:"email"`
	Phone *Contact `json:"phone"`
}

// Service owns contact transactions, never issuing sessions or nesting store mutations.
type Service struct{ deps Deps }

func missing(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	return (r.Kind() == reflect.Pointer || r.Kind() == reflect.Interface) && r.IsNil()
}

// New retains read/remove operation even when delivery and proof issuance are off.
func New(deps Deps) (*Service, error) {
	if deps.Queries == nil || missing(deps.Cipher) || deps.Notices == nil || deps.Notices.PolicyRevision < 1 || missing(deps.Notices.ContactKey) ||
		deps.Primary == nil && (missing(deps.DB) || missing(deps.Sessions)) ||
		deps.Primary != nil && (deps.Primary.Pool == nil || deps.Authority == nil || deps.Grants.Consume == nil || deps.Grants.Validate == nil) {
		return nil, ErrUnavailable
	}
	if missing(deps.Indexer) {
		deps.Indexer = nil
	}
	if missing(deps.Proofs) {
		deps.Proofs = nil
	}
	return &Service{deps}, nil
}

func validHandle(value string) bool {
	if len(value) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == value
}
func validTarget(target string) bool {
	return target == contactproof.Email || target == contactproof.Phone
}
func channelFor(target string) string {
	if target == contactproof.Phone {
		return contactcode.ChannelSMS
	}
	return contactcode.ChannelEmail
}
func stamp(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }
func rollback(ctx context.Context, tx pgx.Tx) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = tx.Rollback(cleanup)
}

// Preflight must precede irreversible Step-up consumption, including SMS.ir policy.
func (s *Service) Preflight(target, value, sourceIP string) (string, error) {
	if s == nil || !validTarget(target) {
		return "", ErrInvalid
	}
	var canonical string
	var err error
	if target == contactproof.Email {
		canonical, err = emailaddress.Canonicalize(value)
	} else {
		canonical, err = smsotp.NormalizePhone(value)
	}
	if err != nil {
		return "", ErrInvalid
	}
	if target == contactproof.Phone && s.deps.Indexer == nil {
		return "", ErrUnavailable
	}
	if target == contactproof.Email && s.deps.Indexer != nil {
		if _, err = s.deps.Indexer.ComputeEmail(canonical); err != nil {
			return "", ErrInvalid
		}
	}
	if s.deps.Codes == nil {
		return "", contactcode.ErrDisabled
	}
	if !s.deps.Codes.HasDurableClaims() {
		return "", ErrUnavailable
	}
	if !contactcode.OwnershipDestinationSupported(target, canonical) {
		return "", ErrInvalid
	}
	if !s.deps.Codes.OwnershipChannelEnabled(channelFor(target)) {
		return "", contactcode.ErrDisabled
	}
	if sourceIP == "" || len(sourceIP) > 128 || strings.HasPrefix(ratelimit.Subnet(sourceIP), "invalid/") {
		return "", ErrInvalid
	}
	return canonical, nil
}

func (s *Service) live(ctx context.Context, sess session.Session, user db.User) (session.Session, error) {
	id, err := uuid.Parse(sess.UserID)
	if err != nil || id == uuid.Nil || id.String() != sess.UserID || user.ID != id || user.Status != "active" || user.DeletedAt.Valid || !sess.AuthVersionSet || sess.AuthVersion < 0 || user.AuthVersion != sess.AuthVersion || sess.Kind != session.KindAuthenticated || len(sess.ID) == 0 || len(sess.ID) > 128 || !validHandle(sess.DPoPJKT) {
		return session.Session{}, ErrUnauthorized
	}
	current, err := s.deps.Sessions.LookupByID(ctx, sess.UserID, sess.ID)
	if err != nil {
		if errors.Is(err, session.ErrSessionNotFound) || errors.Is(err, session.ErrAccountIneligible) {
			return session.Session{}, ErrUnauthorized
		}
		return session.Session{}, ErrUnavailable
	}
	now := time.Now()
	if current.UserID != sess.UserID || current.ID != sess.ID || current.DPoPJKT != sess.DPoPJKT || !current.AuthVersionSet || current.AuthVersion != sess.AuthVersion || current.Kind != session.KindAuthenticated || !now.Before(current.IdleExpiry) || !now.Before(current.AbsoluteExpiry) || !now.Before(sess.IdleExpiry) || !now.Before(sess.AbsoluteExpiry) {
		return session.Session{}, ErrUnauthorized
	}
	return current, nil
}

// transaction uses the fenced primary for every SQL action, retaining the
// existing regression transaction path for the non-SQL composition.
func (s *Service) transaction(ctx context.Context, run func(context.Context, pgx.Tx) error) error {
	if s.deps.Primary != nil {
		err := s.deps.Primary.Transaction(ctx, run)
		if errors.Is(err, session.ErrSQLCommitUnknown) {
			return ErrOutcomeUnknown
		}
		if errors.Is(err, session.ErrNoSession) || errors.Is(err, session.ErrAccountIneligible) {
			return ErrUnauthorized
		}
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.deps.DB.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return ErrUnavailable
	}
	defer rollback(ctx, tx)
	if err := run(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrOutcomeUnknown
	}
	return nil
}

func (s *Service) held(ctx context.Context, tx pgx.Tx, sess session.Session, user db.User) (session.Session, error) {
	if s.deps.Primary != nil {
		if sess.SQLSource() == uuid.Nil || user.ID.String() != sess.UserID {
			return session.Session{}, ErrUnauthorized
		}
		return sess, session.RecheckActionTx(ctx, tx, sess)
	}
	return s.live(ctx, sess, user)
}

func (s *Service) deadline(ctx context.Context, tx pgx.Tx, sess session.Session, expires time.Time) error {
	if s.deps.Primary != nil {
		return session.CheckDecisionDeadlineTx(ctx, tx, session.ActionDeadline(sess, expires))
	}
	if !time.Now().Before(expires) {
		return ErrExpired
	}
	return nil
}

// lock uses the shared username -> account -> row order before separate deciding reads.
func (s *Service) lock(ctx context.Context, tx pgx.Tx, sess session.Session) (*db.Queries, db.User, username.GuardAuthority, session.Session, error) {
	authority, err := s.deps.Policy.ManagementGuard(ctx, tx)
	if err != nil {
		return nil, db.User{}, authority, session.Session{}, ErrUnavailable
	}
	id, err := uuid.Parse(sess.UserID)
	if err != nil || id == uuid.Nil || id.String() != sess.UserID {
		return nil, db.User{}, authority, session.Session{}, ErrUnauthorized
	}
	if s.deps.Primary != nil {
		if err := s.deps.Authority.GuardIdentifierSourceTx(ctx, tx, sess.SQLSource()); err != nil {
			return nil, db.User{}, authority, session.Session{}, err
		}
		u, err := session.LockActionTx(ctx, tx, sess)
		if err != nil {
			return nil, db.User{}, authority, session.Session{}, err
		}
		if err := session.LockActionContactEvidenceTx(ctx, tx, u.ID); err != nil {
			return nil, db.User{}, authority, session.Session{}, err
		}
		q := s.deps.Queries.WithTx(tx)
		if err := s.deps.Authority.CheckOrdinaryEligibility(ctx, q, u, sess.AuthVersion); err != nil {
			return nil, db.User{}, authority, session.Session{}, err
		}
		return q, u, authority, sess, nil
	}
	if sess.SQLSource() != uuid.Nil {
		return nil, db.User{}, authority, session.Session{}, ErrUnauthorized
	}
	if err := pglock.LockSessionPolicy(ctx, tx); err != nil {
		return nil, db.User{}, authority, session.Session{}, ErrUnavailable
	}
	if err := pglock.LockAccount(ctx, tx, id); err != nil {
		return nil, db.User{}, authority, session.Session{}, ErrUnavailable
	}
	q := s.deps.Queries.WithTx(tx)
	u, err := q.GetUserByIDForUpdate(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, db.User{}, authority, session.Session{}, ErrUnauthorized
	}
	if err != nil {
		return nil, db.User{}, authority, session.Session{}, ErrUnavailable
	}
	if err := session.RequireRepairBarrierClearTx(ctx, tx, u.ID); err != nil {
		return nil, db.User{}, authority, session.Session{}, err
	}
	if err := session.LockActionContactEvidenceTx(ctx, tx, u.ID); err != nil {
		return nil, db.User{}, authority, session.Session{}, err
	}
	live, err := s.live(ctx, sess, u)
	return q, u, authority, live, err
}

func strong(sess session.Session, grant *StrongAuthorization) error {
	if grant == nil || grant.UserID != sess.UserID || grant.SessionID != sess.ID || grant.DPoPJKT != sess.DPoPJKT || grant.AuthVersion != sess.AuthVersion || grant.Method != "webauthn_uv" && grant.Method != "totp" {
		return ErrUnauthorized
	}
	if !time.Now().Before(grant.ExpiresAt) {
		return ErrExpired
	}
	return nil
}
func (s *Service) readProtection(ctx context.Context, tx pgx.Tx, user db.User, guard username.GuardAuthority) (accountpolicy.ManagementState, error) {
	policy := s.deps.Policy
	policy.ContactCipher = s.deps.Cipher
	return policy.ReadManagement(ctx, tx, user, guard)
}

func authorizeFactor(state accountpolicy.ManagementState, method string) error {
	if state.Privileged {
		return accountpolicy.ErrLastFactor
	}
	if method == "webauthn_uv" && state.Passkeys == 0 || method == "totp" && !state.TOTP {
		return ErrUnauthorized
	}
	return state.Check()
}

type contactDecision struct {
	actionproof.ContactAuthorization
	SQLGrant *session.ActionGrant
}

func (s *Service) authorize(ctx context.Context, tx pgx.Tx, sess session.Session, state accountpolicy.ManagementState, guard username.GuardAuthority, auth Authorization, action, target string) (contactDecision, string, error) {
	if s.deps.Primary != nil {
		if auth.Grant != nil || (auth.SQLToken == "") == (auth.Proof == "") {
			return contactDecision{}, "", ErrUnauthorized
		}
		if auth.SQLToken != "" {
			grant, err := s.deps.Grants.Consume(ctx, tx, sess, auth.SQLToken)
			if err != nil {
				return contactDecision{}, "", err
			}
			if err := authorizeFactor(state, grant.Method); err != nil {
				return contactDecision{}, "", err
			}
			return contactDecision{ContactAuthorization: actionproof.ContactAuthorization{Action: action, Target: target, SessionID: sess.ID, DPoPJKT: sess.DPoPJKT,
				AuthVersion: sess.AuthVersion, ExpiresAt: grant.Deadline}, SQLGrant: &grant}, grant.Method, nil
		}
	} else if auth.SQLToken != "" {
		return contactDecision{}, "", ErrUnauthorized
	}
	if (auth.Grant == nil) == (auth.Proof == "") {
		return contactDecision{}, "", ErrUnauthorized
	}
	method := "password_contact"
	if auth.Grant != nil {
		method = auth.Grant.Method
		if err := strong(sess, auth.Grant); err != nil {
			return contactDecision{}, "", err
		}
	}
	if err := authorizeFactor(state, method); err != nil {
		return contactDecision{}, "", err
	}
	if auth.Grant != nil {
		return contactDecision{ContactAuthorization: actionproof.ContactAuthorization{Action: action, Target: target, SessionID: sess.ID, DPoPJKT: sess.DPoPJKT, AuthVersion: sess.AuthVersion, ExpiresAt: auth.Grant.ExpiresAt}}, method, nil
	}
	if s.deps.Proofs == nil || !validHandle(auth.Proof) {
		return contactDecision{}, "", ErrUnauthorized
	}
	proof, err := s.deps.Proofs.ConsumeContactStartTx(ctx, tx, sess, auth.Proof, action, target, guard)
	return contactDecision{ContactAuthorization: proof}, method, safeError(err)
}

// Read returns only current primary contacts, with truthful evidence from one snapshot.
func (s *Service) Read(ctx context.Context, sess session.Session) (Contacts, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	id, err := uuid.Parse(sess.UserID)
	if err != nil || id == uuid.Nil {
		return Contacts{}, ErrUnauthorized
	}
	var out Contacts
	err = s.transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		q, user, _, _, err := s.lock(ctx, tx, sess)
		if err != nil {
			return err
		}
		row, err := q.GetCurrentPrimaryContacts(ctx, id)
		if err != nil {
			return err
		}
		if row.Email != nil {
			out.Email = s.contact(ctx, id, contactproof.Email, *row.Email, row.EmailEvidence)
		}
		if len(row.PhoneEncrypted) != 0 {
			plain, err := s.deps.Cipher.Decrypt(ctx, row.PhoneEncrypted)
			defer clear(plain)
			if err != nil {
				return ErrUnavailable
			}
			out.Phone = s.contact(ctx, id, contactproof.Phone, string(plain), row.PhoneEvidence)
		}
		for _, item := range []struct {
			channel string
			view    *Contact
		}{{contactproof.Email, out.Email}, {contactproof.Phone, out.Phone}} {
			if item.view == nil || !item.view.Verified {
				continue
			}
			decision, err := contactproof.RecoveryTx(ctx, tx, s.deps.Cipher, user, item.channel)
			if errors.Is(err, contactproof.ErrInvalid) {
				continue
			}
			if err != nil {
				return ErrUnavailable
			}
			item.view.RecoveryStatus = decision.State()
			if !decision.EligibleAt.IsZero() {
				item.view.RecoveryEligibleAt = &decision.EligibleAt
			}
		}
		if _, err := s.held(ctx, tx, sess, user); err != nil {
			return err
		}
		return s.deadline(ctx, tx, sess, session.ActionDeadline(sess))
	})
	if err != nil {
		return Contacts{}, safeError(err)
	}
	return out, nil
}
func (s *Service) contact(ctx context.Context, id uuid.UUID, channel, value string, evidence []byte) *Contact {
	contact := &Contact{Value: value, RecoveryStatus: "unknown"}
	proof, err := contactproof.Open(ctx, s.deps.Cipher, evidence, id, channel, value)
	if err == nil && proof != nil {
		contact.Verified = true
		at := proof.VerifiedAt
		contact.VerifiedAt = &at
	}
	return contact
}

// pendingEnvelope authenticates the exact destination and every frozen row binding.
type pendingEnvelope struct {
	Purpose                string    `json:"purpose"`
	Digest                 string    `json:"digest"`
	UserID                 uuid.UUID `json:"user_id"`
	SessionID              string    `json:"session_id"`
	DPoPJKT                string    `json:"dpop_jkt"`
	AuthVersion            int64     `json:"auth_version"`
	Target                 string    `json:"target"`
	Method                 string    `json:"method"`
	AuthorizationExpiresAt time.Time `json:"authorization_expires_at"`
	Channel                *string   `json:"channel"`
	ContactMAC             []byte    `json:"contact_mac"`
	OriginalState          []byte    `json:"original_state"`
	ExpiresAt              time.Time `json:"expires_at"`
	Destination            string    `json:"destination"`
	SQLAuthority           []byte    `json:"sql_authority,omitempty"`
}

func envelopeFor(row db.ContactChangeAttempt, destination string) pendingEnvelope {
	// SQL preserves the instant, not Go's location; sealed bytes are canonical UTC.
	return pendingEnvelope{"contact_change_destination:v1", hex.EncodeToString(row.Digest), row.UserID, row.SessionID, row.DpopJkt, row.AuthVersion, row.Target, row.AuthorizationMethod, row.AuthorizationExpiresAt.Time.UTC(), row.Channel, row.ContactMac, row.OriginalStateDigest, row.ExpiresAt.Time.UTC(), destination, row.SqlAuthority}
}
func (s *Service) seal(ctx context.Context, row db.ContactChangeAttempt, destination string) ([]byte, error) {
	plain, err := json.Marshal(envelopeFor(row, destination))
	if err != nil {
		return nil, ErrUnavailable
	}
	defer clear(plain)
	blob, err := s.deps.Cipher.Encrypt(ctx, plain)
	if err != nil || len(blob) < 90 || len(blob) > 4096 {
		clear(blob)
		return nil, ErrUnavailable
	}
	return blob, nil
}
func (s *Service) open(ctx context.Context, row db.ContactChangeAttempt) (string, error) {
	if len(row.DestinationEncrypted) < 90 || len(row.DestinationEncrypted) > 4096 || !row.ExpiresAt.Valid || !row.AuthorizationExpiresAt.Valid || row.ExpiresAt.InfinityModifier != 0 || row.AuthorizationExpiresAt.InfinityModifier != 0 {
		return "", ErrUnauthorized
	}
	plain, err := s.deps.Cipher.Decrypt(ctx, row.DestinationEncrypted)
	defer clear(plain)
	if err != nil || len(plain) > 4007 {
		return "", ErrUnauthorized
	}
	var decoded pendingEnvelope
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&decoded) != nil || decoder.Decode(new(any)) != io.EOF {
		return "", ErrUnauthorized
	}
	expected, err := json.Marshal(envelopeFor(row, decoded.Destination))
	defer clear(expected)
	if err != nil || !bytes.Equal(plain, expected) {
		return "", ErrUnauthorized
	}
	if row.Target == contactproof.Email {
		canonical, err := emailaddress.Canonicalize(decoded.Destination)
		if err != nil || canonical != decoded.Destination {
			return "", ErrUnauthorized
		}
	} else {
		canonical, err := smsotp.NormalizePhone(decoded.Destination)
		if row.Target != contactproof.Phone || err != nil || canonical != decoded.Destination {
			return "", ErrUnauthorized
		}
	}
	return decoded.Destination, nil
}
func (s *Service) originalState(ctx context.Context, q *db.Queries, u db.User, target string) ([]byte, error) {
	row, err := q.GetCurrentContactEvidence(ctx, db.GetCurrentContactEvidenceParams{UserID: u.ID, Channel: target})
	if err != nil || row.ID != u.ID {
		return nil, ErrUnavailable
	}
	association, err := q.CurrentRecoveryContact(ctx, db.CurrentRecoveryContactParams{UserID: u.ID, Channel: target})
	revision := association.PolicyRevision
	if errors.Is(err, pgx.ErrNoRows) {
		// An empty or unproven slot still freezes the current policy.
		policy, err := q.SessionAuthorityPolicy(ctx)
		if err != nil || policy.Revision <= 0 {
			return nil, ErrUnavailable
		}
		revision = policy.Revision
	} else if err != nil {
		return nil, ErrUnavailable
	}
	state := struct {
		Association uuid.UUID
		Generation  []byte
		Policy      int64
		UserID      uuid.UUID
		Target      string
		Email       *string
		Phone       []byte
		Index       *string
		Evidence    []byte
	}{Association: association.AssociationID, Generation: association.VerificationSha256, Policy: revision, UserID: u.ID, Target: target, Evidence: row.EvidenceEncrypted}
	if target == contactproof.Email {
		state.Email = u.Email
	} else {
		state.Phone = u.PhoneEncrypted
		state.Index = u.PhoneBlindIndex
	}
	plain, err := json.Marshal(state)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer clear(plain)
	digest := sha256.Sum256(plain)
	return digest[:], nil
}
func attemptParams(sess session.Session, target, handle string) db.GetContactChangeAttemptParams {
	digest := sha256.Sum256([]byte(handle))
	id, _ := uuid.Parse(sess.UserID)
	return db.GetContactChangeAttemptParams{Digest: digest[:], UserID: id, SessionID: sess.ID, DpopJkt: sess.DPoPJKT, AuthVersion: sess.AuthVersion, Target: target}
}
func (s *Service) validatePending(ctx context.Context, tx pgx.Tx, q *db.Queries, sess session.Session, u db.User, row db.ContactChangeAttempt, guard username.GuardAuthority, protection accountpolicy.ManagementState) error {
	if !time.Now().Before(row.ExpiresAt.Time) || !time.Now().Before(row.AuthorizationExpiresAt.Time) {
		return ErrExpired
	}
	live, err := s.held(ctx, tx, sess, u)
	if err != nil {
		return err
	}
	if live.IdleExpiry.Before(row.ExpiresAt.Time) || live.AbsoluteExpiry.Before(row.ExpiresAt.Time) {
		return ErrExpired
	}
	state, err := s.originalState(ctx, q, u, row.Target)
	if err != nil {
		return err
	}
	if !bytes.Equal(state, row.OriginalStateDigest) {
		return ErrUnauthorized
	}
	if err := authorizeFactor(protection, row.AuthorizationMethod); err != nil {
		return err
	}
	if s.deps.Primary != nil && row.AuthorizationMethod != "password_contact" {
		var grant session.ActionGrant
		if json.Unmarshal(row.SqlAuthority, &grant) != nil || grant.Method != row.AuthorizationMethod || !row.AuthorizationExpiresAt.Time.Equal(grant.Deadline) || row.ExpiresAt.Time.After(grant.Deadline) {
			return ErrUnauthorized
		}
		if err := s.deps.Grants.Validate(ctx, tx, sess, grant); err != nil {
			return err
		}
	}
	if row.AuthorizationMethod == "password_contact" {
		if s.deps.Proofs == nil || row.Channel == nil {
			return ErrUnauthorized
		}
		authorization := actionproof.ContactAuthorization{Action: "contact_change", Target: row.Target, Channel: *row.Channel, EvidenceMAC: row.ContactMac, SessionID: row.SessionID, DPoPJKT: row.DpopJkt, AuthVersion: row.AuthVersion, ExpiresAt: row.AuthorizationExpiresAt.Time}
		if s.deps.Primary != nil {
			if json.Unmarshal(row.SqlAuthority, &authorization.SourceDigest) != nil || authorization.SourceDigest == ([32]byte{}) {
				return ErrUnauthorized
			}
		}
		if err := s.deps.Proofs.ValidateContactTx(ctx, tx, sess, authorization, guard); err != nil {
			return safeError(err)
		}
	} else if row.AuthorizationMethod != "webauthn_uv" && row.AuthorizationMethod != "totp" {
		return ErrUnauthorized
	}
	if !time.Now().Before(row.ExpiresAt.Time) {
		return ErrExpired
	}
	return nil
}

// Start spends old authority once, commits pending state, then admits one exact send.
func (s *Service) Start(ctx context.Context, sess session.Session, target, value string, auth Authorization, sourceIP string) (StartResult, error) {
	destination, err := s.Preflight(target, value, sourceIP)
	if err != nil {
		return StartResult{}, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return StartResult{}, ErrUnavailable
	}
	handle := base64.RawURLEncoding.EncodeToString(raw)
	clear(raw)
	digest := sha256.Sum256([]byte(handle))
	var prepared *contactcode.PreparedOwnership
	// Waiting for the deciding locks must not move the channel ceiling.
	expires := time.Now().UTC().Add(s.deps.Codes.OwnershipTTL(channelFor(target)))
	err = s.transaction(ctx, func(deadlineCtx context.Context, tx pgx.Tx) error {
		q, u, guard, live, err := s.lock(deadlineCtx, tx, sess)
		if err != nil {
			return err
		}
		protection, err := s.readProtection(deadlineCtx, tx, u, guard)
		if err != nil {
			return ErrUnavailable
		}
		if s.deps.Primary != nil {
			if _, err := q.DeleteCurrentContactChangeAttempt(deadlineCtx, db.DeleteCurrentContactChangeAttemptParams{UserID: u.ID, Target: target}); err != nil {
				return ErrUnavailable
			}
		}
		authority, method, err := s.authorize(deadlineCtx, tx, sess, protection, guard, auth, "contact_change", target)
		if err != nil {
			return err
		}
		expires = session.ActionDeadline(sess, expires, authority.ExpiresAt, live.IdleExpiry, live.AbsoluteExpiry).UTC().Truncate(time.Millisecond)
		if !time.Now().Before(expires) {
			return ErrExpired
		}
		original, err := s.originalState(deadlineCtx, q, u, target)
		if err != nil {
			return err
		}
		row := db.ContactChangeAttempt{Digest: digest[:], UserID: u.ID, SessionID: sess.ID, DpopJkt: sess.DPoPJKT, AuthVersion: sess.AuthVersion, Target: target, AuthorizationMethod: method, AuthorizationExpiresAt: stamp(authority.ExpiresAt.UTC().Truncate(time.Microsecond)), OriginalStateDigest: original, ExpiresAt: stamp(expires)}
		if authority.SQLGrant != nil {
			row.SqlAuthority, err = json.Marshal(authority.SQLGrant)
			if err != nil {
				return err
			}
		}
		if method == "password_contact" {
			if s.deps.Primary != nil {
				row.SqlAuthority, err = json.Marshal(authority.SourceDigest)
				if err != nil {
					return err
				}
			}
			row.Channel = &authority.Channel
			row.ContactMac = authority.EvidenceMAC
		}
		row.DestinationEncrypted, err = s.seal(deadlineCtx, row, destination)
		if err != nil {
			return err
		}
		defer clear(row.DestinationEncrypted)
		binding := contactcode.OwnershipBinding{DeletionBinding: contactcode.DeletionBinding{AccountID: u.ID, AuthVersion: sess.AuthVersion, SessionID: sess.ID, JKT: sess.DPoPJKT}, Target: target, Destination: destination}
		prepared, err = s.deps.Codes.PrepareOwnership(deadlineCtx, binding, handle, expires, sourceIP)
		if err != nil {
			return safeError(err)
		}
		if !prepared.ExpiresAt().Equal(expires) {
			return ErrUnavailable
		}
		if s.deps.Primary == nil {
			if _, err := q.DeleteCurrentContactChangeAttempt(deadlineCtx, db.DeleteCurrentContactChangeAttemptParams{UserID: u.ID, Target: target}); err != nil {
				return ErrUnavailable
			}
		}
		count, err := q.CreateContactChangeAttempt(deadlineCtx, db.CreateContactChangeAttemptParams{Digest: row.Digest, UserID: row.UserID, SessionID: row.SessionID, DpopJkt: row.DpopJkt, AuthVersion: row.AuthVersion, Target: row.Target, AuthorizationMethod: row.AuthorizationMethod, AuthorizationExpiresAt: row.AuthorizationExpiresAt, Channel: row.Channel, ContactMac: row.ContactMac, OriginalStateDigest: row.OriginalStateDigest, DestinationEncrypted: row.DestinationEncrypted, ExpiresAt: row.ExpiresAt, SqlAuthority: row.SqlAuthority})
		if err != nil || count != 1 {
			return ErrUnavailable
		}
		if !time.Now().Before(expires) {
			return ErrExpired
		}
		return s.deadline(deadlineCtx, tx, sess, expires)
	})
	if prepared != nil {
		defer prepared.Clear()
	}
	if err != nil {
		return StartResult{}, safeError(err)
	}
	err = s.deps.Codes.DispatchOwnership(ctx, prepared, func(checkCtx context.Context) error {
		return s.transaction(checkCtx, func(checkCtx context.Context, checkTx pgx.Tx) error {
			currentQ, currentUser, currentGuard, _, err := s.lock(checkCtx, checkTx, sess)
			if err != nil {
				return err
			}
			current, err := currentQ.GetContactChangeAttempt(checkCtx, attemptParams(sess, target, handle))
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrExpired
			}
			if err != nil {
				return ErrUnavailable
			}
			currentDestination, err := s.open(checkCtx, current)
			if err != nil || currentDestination != destination || !current.ExpiresAt.Time.Equal(expires) {
				return ErrUnauthorized
			}
			protection, err := s.readProtection(checkCtx, checkTx, currentUser, currentGuard)
			if err != nil {
				return ErrUnavailable
			}
			if err := s.validatePending(checkCtx, checkTx, currentQ, sess, currentUser, current, currentGuard, protection); err != nil {
				return err
			}
			return s.deadline(checkCtx, checkTx, sess, current.ExpiresAt.Time)
		})
	})
	if err != nil {
		return StartResult{}, safeError(err)
	}
	session.OutcomeCommitted(ctx)
	return StartResult{handle, expires}, nil
}

// A blind index can change independently of the association. Classify a first
// verification by the actual stored value, even when it has no evidence yet.
func (s *Service) ownershipOperation(ctx context.Context, u db.User, target, destination string, prior *contactproof.Evidence) (string, error) {
	if prior != nil {
		if prior.Destination == destination {
			return "", nil // Preserve the original evidence, including its origin.
		}
		return "replaced", nil
	}
	if target == contactproof.Email {
		if u.Email == nil {
			return "added", nil
		}
		if *u.Email == destination {
			return "verified", nil
		}
	} else {
		if len(u.PhoneEncrypted) == 0 {
			return "added", nil
		}
		plain, err := s.deps.Cipher.Decrypt(ctx, u.PhoneEncrypted)
		defer clear(plain)
		if err != nil || len(plain) == 0 {
			return "", ErrUnavailable
		}
		if string(plain) == destination {
			return "verified", nil
		}
	}
	return "replaced", nil
}

func (s *Service) recordChange(ctx context.Context, tx pgx.Tx, u db.User, target, operation string, before *securitynotice.BeforeContactChange, locales []notification.Locale) error {
	committed, err := s.deps.Queries.WithTx(tx).GetUserByID(ctx, u.ID)
	if err != nil || committed.AuthVersion != u.AuthVersion+1 {
		return ErrUnavailable
	}
	if operation == "" {
		return nil // Reverification fences stale authority but establishes no new fact.
	}
	channel := "mobile"
	if target == contactproof.Email {
		channel = "email"
	}
	locale := notification.English
	if len(locales) == 1 && locales[0].Valid() {
		locale = locales[0]
	}
	writer := *s.deps.Notices
	writer.AuditSubject = audit.SecurityIntentSubject(ctx)
	if _, err := writer.Record(ctx, tx, securitynotice.Change{
		Subject: u.ID, Actor: u.ID, Category: "contact", Revision: committed.AuthVersion, Before: before, Locale: locale,
		Metadata: map[string]string{"channel": channel, "operation": operation},
	}); err != nil {
		return ErrUnavailable
	}
	// Addition and replacement also earn a verification fact, not a second alert.
	if operation == "added" || operation == "replaced" {
		if err := audit.EnqueueSecurityChangeTx(ctx, tx, writer.AuditSubject, u.ID, u.ID, "contact", committed.AuthVersion,
			map[string]string{"channel": channel, "operation": "verified"}); err != nil {
			return ErrUnavailable
		}
	}
	if operation != "removed" {
		if err := audit.EnqueueSecurityChangeTx(ctx, tx, writer.AuditSubject, u.ID, u.ID, "contact", committed.AuthVersion,
			map[string]string{"channel": channel, "operation": "cooldown_started"}); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

// Finish rejects foreign bindings before the one irreversible ownership consume.
// SQL finalization revalidates frozen authority read-only, never replaying start proofs.
func (s *Service) Finish(ctx context.Context, sess session.Session, target, handle, code string, locales ...notification.Locale) (bool, error) {
	if !validTarget(target) || !validHandle(handle) || len(code) != 6 || strings.IndexFunc(code, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return false, ErrInvalid
	}
	if !s.deps.Codes.HasDurableClaims() {
		return false, ErrUnavailable
	}
	if target == contactproof.Phone && s.deps.Indexer == nil {
		return false, ErrUnavailable
	}
	row, err := s.deps.Queries.GetContactChangeAttempt(ctx, attemptParams(sess, target, handle))
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrExpired
	}
	if err != nil {
		return false, ErrUnavailable
	}
	destination, err := s.open(ctx, row)
	if err != nil {
		return false, err
	}
	owned, err := s.deps.Codes.VerifyOwnership(ctx, contactcode.OwnershipBinding{DeletionBinding: contactcode.DeletionBinding{AccountID: row.UserID, AuthVersion: row.AuthVersion, SessionID: row.SessionID, JKT: row.DpopJkt}, Target: target, Destination: destination}, handle, code)
	if err != nil {
		return false, safeError(err)
	}
	if !owned.ExpiresAt.Equal(row.ExpiresAt.Time) {
		return false, ErrUnauthorized
	}
	method := contactproof.SMSOTP
	if target == contactproof.Email {
		method = contactproof.EmailOTP
	}
	evidence, err := contactproof.Seal(ctx, s.deps.Cipher, row.UserID, target, destination, method, owned.VerifiedAt(), contactproof.OriginMaintenance)
	if err != nil {
		return false, ErrUnavailable
	}
	defer clear(evidence)
	verified, err := contactproof.Open(ctx, s.deps.Cipher, evidence, row.UserID, target, destination)
	if err != nil {
		return false, ErrUnavailable
	}
	var encrypted []byte
	var index string
	if target == contactproof.Phone {
		encrypted, err = s.deps.Cipher.Encrypt(ctx, []byte(destination))
		if err != nil {
			return false, ErrUnavailable
		}
		defer clear(encrypted)
		index = s.deps.Indexer.Compute(destination)
	} else if s.deps.Indexer != nil {
		if _, err = s.deps.Indexer.ComputeEmail(destination); err != nil {
			return false, ErrUnavailable
		}
	}
	err = s.transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		q, u, guard, _, err := s.lock(ctx, tx, sess)
		if err != nil {
			return err
		}
		if s.deps.Primary != nil {
			if err := owned.SpendTx(ctx, tx); err != nil {
				return safeError(err)
			}
		}
		var current db.ContactChangeAttempt
		if s.deps.Primary != nil {
			current, err = q.TakeContactChangeAttempt(ctx, db.TakeContactChangeAttemptParams(attemptParams(sess, target, handle)))
		} else {
			current, err = q.GetContactChangeAttempt(ctx, attemptParams(sess, target, handle))
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrExpired
		}
		if err != nil {
			return ErrUnavailable
		}
		if !bytes.Equal(current.DestinationEncrypted, row.DestinationEncrypted) {
			return ErrUnauthorized
		}
		currentDestination, err := s.open(ctx, current)
		if err != nil || currentDestination != destination {
			return ErrUnauthorized
		}
		protection, err := s.readProtection(ctx, tx, u, guard)
		if err != nil {
			return ErrUnavailable
		}
		if err := s.validatePending(ctx, tx, q, sess, u, current, guard, protection); err != nil {
			return err
		}
		result := protection
		prior := protection.Phone
		if target == contactproof.Email {
			prior = protection.Email
			result.Email = verified
		} else {
			result.Phone = verified
		}
		if err := result.CheckResulting(); err != nil {
			return err
		}
		operation, err := s.ownershipOperation(ctx, u, target, destination, prior)
		if err != nil {
			return err
		}
		soleEligibleAt, err := accountpolicy.CheckContactTransitionTx(ctx, tx, s.deps.Cipher, u, target, operation)
		if err != nil {
			return err
		}
		var before *securitynotice.BeforeContactChange
		if operation != "" {
			before, err = s.deps.Notices.CaptureContactChange(ctx, tx, u.ID, securitynotice.Channel(channelFor(target)))
			if err != nil {
				return ErrUnavailable
			}
			var count int64
			if target == contactproof.Email {
				count, err = q.SetUserEmailIfAuthorized(ctx, db.SetUserEmailIfAuthorizedParams{UserID: u.ID, Email: destination, AuthVersion: u.AuthVersion, ExpiresAt: current.ExpiresAt})
			} else {
				count, err = q.SetManagedUserPhone(ctx, db.SetManagedUserPhoneParams{UserID: u.ID, PhoneEncrypted: encrypted, PhoneBlindIndex: index, AuthVersion: u.AuthVersion, ExpiresAt: current.ExpiresAt})
			}
			if err != nil {
				return writeError(err)
			}
			if count != 1 {
				return ErrExpired
			}
			// Contact UPDATE must run first: the existing trigger invalidates old evidence.
			if err := q.PutContactVerificationEvidence(ctx, db.PutContactVerificationEvidenceParams{UserID: u.ID, Channel: target, EvidenceEncrypted: evidence}); err != nil {
				return ErrUnavailable
			}
		}
		if err := q.RevokeUserCredentials(ctx, u.ID); err != nil {
			return ErrUnavailable
		}
		if operation != "" {
			if err := q.RecordMaintenanceContact(ctx, db.RecordMaintenanceContactParams{UserID: u.ID, Channel: target, VerifiedAt: stamp(verified.VerifiedAt)}); err != nil {
				return ErrUnavailable
			}
		}
		if target == contactproof.Email && (operation == "added" || operation == "replaced") {
			if _, err := lifecycle.EnqueueEmailChange(ctx, q, u.ID, u.Status); err != nil {
				return ErrUnavailable
			}
		}
		if s.deps.Primary == nil {
			count, err := q.ConsumeContactChangeAttempt(ctx, db.ConsumeContactChangeAttemptParams{Digest: current.Digest, UserID: u.ID, SessionID: current.SessionID, DpopJkt: current.DpopJkt, AuthVersion: current.AuthVersion, Target: current.Target})
			if err != nil {
				return ErrUnavailable
			}
			if count != 1 || !time.Now().Before(current.ExpiresAt.Time) {
				return ErrExpired
			}
			if err := owned.SpendTx(ctx, tx); err != nil {
				return safeError(err)
			}
		}
		if err := s.recordChange(ctx, tx, u, target, operation, before, locales); err != nil {
			return err
		}
		if soleEligibleAt.IsZero() {
			return s.deadline(ctx, tx, sess, current.ExpiresAt.Time)
		}
		// Only disclose a newly applicable survivor conflict if the original
		// authority is still live at the same post-write decision instant.
		deadline := session.ActionDeadline(sess, current.ExpiresAt.Time, current.AuthorizationExpiresAt.Time)
		now, err := session.CheckedDecisionTimeTx(ctx, tx, deadline)
		if err != nil {
			return err
		}
		if !now.Before(soleEligibleAt) {
			return accountpolicy.ErrLastRecoveryContact
		}
		return nil
	})
	if err != nil {
		return false, safeError(err)
	}
	session.SecurityChangeCommitted(ctx)
	return true, nil
}

// Remove remains provider-free. Present primary email is temporarily operation-gated.
func (s *Service) Remove(ctx context.Context, sess session.Session, target string, auth Authorization, locales ...notification.Locale) (bool, error) {
	if !validTarget(target) {
		return false, ErrInvalid
	}
	var removed bool
	err := s.transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		q, u, guard, live, err := s.lock(ctx, tx, sess)
		if err != nil {
			return err
		}
		if target == contactproof.Email && u.Email != nil {
			return ErrEmailRemovalUnavailable
		}
		protection, err := s.readProtection(ctx, tx, u, guard)
		if err != nil {
			return ErrUnavailable
		}
		present := target == contactproof.Phone && (len(u.PhoneEncrypted) != 0 || u.PhoneBlindIndex != nil)
		if s.deps.Primary != nil && present {
			if _, err := q.DeleteCurrentContactChangeAttempt(ctx, db.DeleteCurrentContactChangeAttemptParams{UserID: u.ID, Target: target}); err != nil {
				return ErrUnavailable
			}
		}
		authority, _, err := s.authorize(ctx, tx, sess, protection, guard, auth, "contact_remove", target)
		if err != nil {
			return err
		}
		if present {
			result := protection
			result.Phone = nil
			if err := result.CheckResulting(); err != nil {
				return err
			}
		}
		currentLive, err := s.held(ctx, tx, sess, u)
		if err != nil {
			return err
		}
		expires := session.ActionDeadline(sess, authority.ExpiresAt, live.IdleExpiry, live.AbsoluteExpiry,
			currentLive.IdleExpiry, currentLive.AbsoluteExpiry).UTC().Truncate(time.Millisecond)
		if !time.Now().Before(expires) {
			return ErrExpired
		}
		if !present {
			return s.deadline(ctx, tx, sess, expires)
		}
		if _, err := accountpolicy.CheckContactTransitionTx(ctx, tx, s.deps.Cipher, u, target, "removed"); err != nil {
			return err
		}
		before, err := s.deps.Notices.CaptureContactChange(ctx, tx, u.ID, securitynotice.SMS)
		if err != nil {
			return ErrUnavailable
		}
		count, err := q.RemoveManagedUserPhone(ctx, db.RemoveManagedUserPhoneParams{UserID: u.ID, AuthVersion: u.AuthVersion, ExpiresAt: stamp(expires)})
		if err != nil {
			return ErrUnavailable
		}
		if count != 1 {
			return ErrExpired
		}
		if err := q.RevokeUserCredentials(ctx, u.ID); err != nil {
			return ErrUnavailable
		}
		if s.deps.Primary == nil {
			if _, err := q.DeleteCurrentContactChangeAttempt(ctx, db.DeleteCurrentContactChangeAttemptParams{UserID: u.ID, Target: target}); err != nil {
				return ErrUnavailable
			}
		}
		if err := s.recordChange(ctx, tx, u, target, "removed", before, locales); err != nil {
			return err
		}
		removed = true
		return s.deadline(ctx, tx, sess, expires)
	})
	if err != nil {
		return false, safeError(err)
	}
	if removed {
		session.SecurityChangeCommitted(ctx)
	} else {
		session.OutcomeCommitted(ctx)
	}
	return removed, nil
}

// CleanupExpired removes only bounded expired SQL state, without refunding authority.
func (s *Service) CleanupExpired(ctx context.Context, batchSize int32) (int64, error) {
	if batchSize < 1 || batchSize > 1000 {
		return 0, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	n, err := s.deps.Queries.CleanupExpiredContactChangeAttempts(ctx, batchSize)
	if err != nil {
		return 0, ErrUnavailable
	}
	return n, nil
}
func writeError(err error) error {
	var e *pgconn.PgError
	if errors.As(err, &e) && e.Code == "23505" {
		return ErrConflict
	}
	return ErrUnavailable
}
func safeError(err error) error {
	if err == nil {
		return nil
	}
	for _, known := range []error{ErrInvalid, ErrUnauthorized, ErrConflict, ErrUnavailable, ErrOutcomeUnknown, ErrEmailRemovalUnavailable, ErrExpired, accountpolicy.ErrLastCredential, accountpolicy.ErrLastFactor, accountpolicy.ErrLastVerifiedContact, accountpolicy.ErrLastRecoveryContact} {
		if errors.Is(err, known) {
			return known
		}
	}
	if errors.Is(err, contactcode.ErrInvalidCode) {
		return ErrInvalidCode
	}
	if errors.Is(err, contactcode.ErrNoActiveCode) {
		return ErrExpired
	}
	if errors.Is(err, contactcode.ErrRateLimited) || errors.Is(err, contactcode.ErrLockedOut) {
		return ErrRateLimited
	}
	if errors.Is(err, contactcode.ErrInvalid) {
		return ErrInvalid
	}
	if errors.Is(err, contactcode.ErrDisabled) {
		return contactcode.ErrDisabled
	}
	if errors.Is(err, contactcode.ErrOutcomeUnknown) {
		return ErrOutcomeUnknown
	}
	if errors.Is(err, contactcode.ErrSendFailed) {
		return contactcode.ErrSendFailed
	}
	if errors.Is(err, stepup.ErrInvalidGrant) || errors.Is(err, stepup.ErrGrantConsumed) || errors.Is(err, stepup.ErrNoGrant) ||
		errors.Is(err, session.ErrNoSession) || errors.Is(err, session.ErrAccountIneligible) || errors.Is(err, actionproof.ErrInvalid) || errors.Is(err, actionproof.ErrUnauthorized) {
		return ErrUnauthorized
	}
	if errors.Is(err, actionproof.ErrContactExpired) {
		return ErrExpired
	}
	if errors.Is(err, actionproof.ErrOutcomeUnknown) {
		return ErrOutcomeUnknown
	}
	if errors.Is(err, actionproof.ErrRateLimited) {
		return ErrRateLimited
	}
	if errors.Is(err, actionproof.ErrEmailRemovalUnavailable) {
		return ErrEmailRemovalUnavailable
	}
	return ErrUnavailable
}
