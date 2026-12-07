package registration

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactadmission"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/smsotp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

type signupLimiter struct {
	keys   []string
	denyAt int
	err    error
}

func (l *signupLimiter) Allow(_ context.Context, key string, _ int, _ time.Duration) (bool, error) {
	l.keys = append(l.keys, key)
	return l.denyAt != len(l.keys), l.err
}

type signupAdmission struct {
	keys   []string
	denyAt int
	err    error
}

func (l *signupAdmission) Charge(_ context.Context, budgets []contactadmission.Budget) error {
	for _, budget := range budgets {
		l.keys = append(l.keys, budget.Key)
		if l.denyAt == len(l.keys) {
			return contactadmission.ErrLimited
		}
	}
	return l.err
}

type signupPhone struct {
	sends, consumes, spends int
	id                      string
	claim                   contactadmission.Claim
	err, spendErr           error
	onClaim, onSend         func()
	onActivate              func(pgx.Tx, string) error
}

func (p *signupPhone) SendSignupCode(ctx context.Context, _ uuid.UUID, _, _, _ string, _ time.Time, admit, activate func(context.Context, string) error) (string, error) {
	p.sends++
	if err := admit(ctx, p.id); err != nil {
		return "", err
	}
	if p.onSend != nil {
		p.onSend()
	}
	if p.err != nil {
		return "", p.err
	}
	if err := activate(ctx, p.id); err != nil {
		return "", smsotp.ErrOutcomeUnknown
	}
	return p.id, nil
}
func (p *signupPhone) ActivateSignupCodeTx(_ context.Context, tx pgx.Tx, id string) error {
	return p.onActivate(tx, id)
}
func (p *signupPhone) ConsumeSignupCode(context.Context, uuid.UUID, string, string, string, string) (contactadmission.Claim, error) {
	p.consumes++
	if p.onClaim != nil {
		p.onClaim()
	}
	return p.claim, p.err
}
func (p *signupPhone) SpendSignupCodeTx(_ context.Context, tx pgx.Tx, claim contactadmission.Claim) error {
	p.spends++
	if !claim.VerifiedAt.Equal(p.claim.VerifiedAt) || !claim.Deadline.Equal(p.claim.Deadline) {
		return smsotp.ErrNoActiveCode
	}
	tx.(*testTx).ops = append(tx.(*testTx).ops, "SpendSignupCode")
	return p.spendErr
}

type signupPasskey struct {
	calls      int
	err        error
	onVerify   func()
	credential db.CreateWebauthnCredentialParams
}

func (p *signupPasskey) BeginSignup(context.Context, string, []byte, string, time.Time) (*protocol.CredentialCreation, json.RawMessage, error) {
	p.calls++
	return &protocol.CredentialCreation{}, json.RawMessage(`{"purpose":"registration"}`), p.err
}
func (p *signupPasskey) VerifySignup(context.Context, string, []byte, string, json.RawMessage, []byte) (db.CreateWebauthnCredentialParams, error) {
	p.calls++
	if p.onVerify != nil {
		p.onVerify()
	}
	return p.credential, p.err
}

type signupIndexer struct{}

func (signupIndexer) Compute(s string) string { return digest(s) }

type valueRow struct {
	value any
	err   error
}

func (r valueRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	value := reflect.ValueOf(r.value)
	for i := range dest {
		if value.Kind() == reflect.Struct {
			reflect.ValueOf(dest[i]).Elem().Set(value.Field(i))
		} else {
			reflect.ValueOf(dest[i]).Elem().Set(value)
		}
	}
	return nil
}

func signupFixture(t *testing.T) (*Service, Authority, *testDatabase, *testTx, *signupPasskey, *signupPhone, *recordingMail) {
	t.Helper()
	store, attempt, capability := pendingFixture(t)
	now := store.now()
	attempt.Record.EmailTokenIssuedAt = timestamp(now.Add(-30 * time.Second))
	attempt.Record.EmailTokenExpiresAt = timestamp(now.Add(9 * time.Minute))
	attempt.Record.EmailVerifiedAt = timestamp(now.Add(-20 * time.Second))
	attempt.Record.PhoneVerifiedAt = timestamp(now.Add(-10 * time.Second))
	id := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	ref, _ := verificationReference(id)
	attempt.Record.SmsVerificationRef = uuid.NullUUID{UUID: ref, Valid: true}
	attempt.Record.ChallengeRevision = 1
	attempt.Record.PasskeyCreatedAt = timestamp(now)
	attempt.Record.PasskeyExpiresAt = timestamp(now.Add(PasskeyLifetime))
	attempt.Details.Ceremony = json.RawMessage(`{"purpose":"registration"}`)
	attempt.Details.CeremonyRevision = 1
	attempt.Record.DetailsEncrypted, _ = store.seal(t.Context(), attempt.Details)
	tx := &testTx{record: attempt.Record, affected: 1, failures: map[string]error{}}
	database := &testDatabase{read: attempt.Record, txs: []*testTx{tx}}
	store.database = database
	mail := &recordingMail{}
	email, _ := NewEmail(EmailConfig{From: "identity@example.com", PublicOrigin: "https://identity.example.com"}, mail)
	passkey := &signupPasskey{credential: db.CreateWebauthnCredentialParams{ID: []byte{1}, PublicKey: []byte{2}, UserVerified: true, UserPresent: true}}
	phone := &signupPhone{id: id, claim: contactadmission.Claim{VerifiedAt: now.Add(-time.Second), Deadline: now.Add(time.Minute)}}
	service, err := NewService(Deps{Store: store, Database: database, Usernames: store.usernames, Email: email, Phone: phone, WebAuthn: passkey, Encryptor: store.cipher, Indexer: signupIndexer{}, Admission: &signupAdmission{}, Limiter: &signupLimiter{}, GlobalDailyLimit: 10, EmailHourlyLimit: 5})
	if err != nil {
		t.Fatal(err)
	}
	service.now = store.now
	user := db.User{ID: uuid.New(), Email: &attempt.Details.Email, Status: "active", AuthVersion: 1}
	tx.onQuery = func(name string, args []any) pgx.Row {
		if err := tx.failures[name]; err != nil {
			return valueRow{err: err}
		}
		switch name {
		case "CreateUser":
			return valueRow{value: user}
		case "AdvanceUserLifecycleRevision":
			return valueRow{value: int64(1)}
		case "CreateWebauthnCredential":
			return valueRow{value: db.WebauthnCredential{ID: []byte{1}, UserID: user.ID}}
		case "CompleteRegistrationAttempt":
			r := tx.record
			r.State = "completed"
			r.DetailsEncrypted = nil
			r.EmailTokenHash = nil
			r.EmailTokenIssuedAt.Valid = false
			r.EmailTokenExpiresAt.Valid = false
			r.SmsVerificationRef = uuid.NullUUID{}
			r.PasskeyCreatedAt.Valid = false
			r.PasskeyExpiresAt.Valid = false
			r.TerminalAt = timestamp(now)
			r.ReceiptExpiresAt = timestamp(now.Add(ReceiptLifetime))
			r.CompletionFingerprint = args[2].([]byte)
			r.ResultUserID = args[3].(uuid.NullUUID)
			return registrationRow{record: r}
		default:
			return registrationRow{record: tx.record}
		}
	}
	return service, Authority{attempt.Record.ID, capability, attempt.Record.Jkt}, database, tx, passkey, phone, mail
}

func TestSignupAtomicBirthWriteOrderAndFailureIsolation(t *testing.T) {
	for _, failure := range []string{"", "username_guard", "CreateUser", "AdvanceUserLifecycleRevision", "InsertLifecycleEvent", "username_assign", "SetWebauthnUserHandle", "CreateWebauthnCredential", "SetUserPhone", "PutContactVerificationEvidence", "EnqueueSecurityChange", "CompleteRegistrationAttempt", "commit"} {
		t.Run("failure_"+failure, func(t *testing.T) {
			s, a, _, tx, _, _, _ := signupFixture(t)
			if failure != "" {
				tx.failures[failure] = errors.New("private@example.com secret SQL")
			}
			result, err := s.Complete(t.Context(), a, []byte(`{"id":"credential"}`))
			if failure == "" {
				if err != nil || result.State != "completed" || result.Next != "login" || tx.commits != 1 {
					t.Fatalf("complete: %v", err)
				}
				want := []string{"username_guard", "LockRegistrationAttempt", "CreateUser", "AdvanceUserLifecycleRevision", "InsertLifecycleEvent", "username_assign", "SetWebauthnUserHandle", "CreateWebauthnCredential", "SetUserPhone", "PutContactVerificationEvidence", "EnqueueSecurityChange", "CompleteRegistrationAttempt"}
				last := -1
				for _, op := range want {
					index := -1
					for i, name := range tx.ops {
						if name == op {
							index = i
							break
						}
					}
					if index <= last {
						t.Fatalf("wrong birth order %v", tx.ops)
					}
					last = index
				}
				n := s.deps.Usernames.(*signupUsernames)
				if n.assignments != 1 || n.assignedID == uuid.Nil || n.assignedAuthVersion != 1 || n.assignedValue.Display() != fixtureUsername || n.assignedValue.Authority() != n.normalizer.Authority() {
					t.Fatal("username assignment lost new account/auth-version/frozen display binding")
				}
			} else if err == nil || tx.commits != 0 || tx.rollbacks == 0 || strings.Contains(err.Error(), "secret") || result.State != "" {
				t.Fatal("failed birth leaked state/diagnostic or committed")
			}
		})
	}
}
func TestSignupCompletionLockedSnapshotAndReplay(t *testing.T) {
	t.Run("revision changed outside lock", func(t *testing.T) {
		s, a, _, tx, p, _, _ := signupFixture(t)
		p.onVerify = func() { tx.record.RowRevision++ }
		if _, err := s.Complete(t.Context(), a, []byte(`{"id":"credential"}`)); !errors.Is(err, ErrConflict) {
			t.Fatal(err)
		}
		for _, op := range tx.ops {
			if op == "CreateUser" {
				t.Fatal("stale ceremony created user")
			}
		}
	})
	t.Run("identical durable receipt", func(t *testing.T) {
		s, a, d, _, p, _, _ := signupFixture(t)
		body := []byte(`{"id":"credential"}`)
		fingerprint, _ := completionFingerprint(body)
		r := d.read
		r.State = "completed"
		r.DetailsEncrypted = nil
		r.EmailTokenHash = nil
		r.EmailTokenIssuedAt.Valid = false
		r.EmailTokenExpiresAt.Valid = false
		r.SmsVerificationRef = uuid.NullUUID{}
		r.PasskeyCreatedAt.Valid = false
		r.PasskeyExpiresAt.Valid = false
		r.TerminalAt = timestamp(s.now())
		r.ReceiptExpiresAt = timestamp(s.now().Add(ReceiptLifetime))
		r.CompletionFingerprint = fingerprint
		r.ResultUserID = uuid.NullUUID{UUID: uuid.New(), Valid: true}
		d.read = r
		n := s.deps.Usernames.(*signupUsernames)
		n.guardErr = username.ErrPolicyMismatch
		n.epoch++
		if result, err := s.Complete(t.Context(), a, body); err != nil || result.Next != "login" || p.calls != 0 || d.begins != 0 {
			t.Fatal("receipt repeated birth or crypto")
		}
		if result, err := s.Result(t.Context(), a); err != nil || result.State != "completed" || result.Next != "login" || n.guards != 0 || n.assignments != 0 {
			t.Fatal("policy mismatch invalidated durable receipt or repeated assignment")
		}
		if _, err := s.Complete(t.Context(), a, []byte(`{"id":"changed"}`)); !errors.Is(err, ErrConflict) {
			t.Fatal("changed completion accepted")
		}
	})
}
func TestSignupUnprovenContactsAndAdmissionNeverAllocateUser(t *testing.T) {
	for _, proof := range []string{"email", "phone", "expiry", "binding"} {
		t.Run(proof, func(t *testing.T) {
			s, a, d, tx, p, _, _ := signupFixture(t)
			switch proof {
			case "email":
				d.read.EmailVerifiedAt.Valid = false
				d.read.PhoneVerifiedAt.Valid = false
				d.read.SmsVerificationRef = uuid.NullUUID{}
				d.read.PasskeyCreatedAt.Valid = false
				d.read.PasskeyExpiresAt.Valid = false
			case "phone":
				d.read.PhoneVerifiedAt.Valid = false
				d.read.PasskeyCreatedAt.Valid = false
				d.read.PasskeyExpiresAt.Valid = false
			case "expiry":
				s.now = func() time.Time { return d.read.EmailTokenExpiresAt.Time }
				s.deps.Store.now = s.now
			case "binding":
				a.JKT = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
			}
			if _, err := s.Complete(t.Context(), a, []byte(`{"id":"credential"}`)); err == nil || d.begins != 0 || p.calls != 0 || tx.commits != 0 {
				t.Fatal("unproven signup progressed")
			}
		})
	}
	for budget := 1; budget <= 4; budget++ {
		s, a, d, _, _, _, _ := signupFixture(t)
		l := &signupAdmission{denyAt: budget}
		s.deps.Admission = l
		if _, err := s.Start(t.Context(), "Person@EXAMPLE.COM", "+989123456789", fixtureUsername, a.JKT, "203.0.113.9"); !errors.Is(err, ErrRateLimited) || d.begins != 0 {
			t.Fatal("admission allocated before budgets")
		}
		for _, key := range l.keys {
			if strings.Contains(key, "person@") || strings.Contains(key, "+989") {
				t.Fatal("admission key retained contacts")
			}
		}
	}
}
func undoFixturePhoneProof(t *testing.T, s *Service, d *testDatabase, tx *testTx) {
	t.Helper()
	d.read.PhoneVerifiedAt.Valid = false
	d.read.PasskeyCreatedAt.Valid = false
	d.read.PasskeyExpiresAt.Valid = false
	details := Details{}
	plain, _ := s.deps.Store.cipher.Decrypt(t.Context(), d.read.DetailsEncrypted)
	_ = json.Unmarshal(plain, &details)
	details.Ceremony = nil
	details.CeremonyRevision = 0
	d.read.DetailsEncrypted, _ = s.deps.Store.seal(t.Context(), details)
	tx.record = d.read
}

func TestSignupPhoneClaimAndSpendInDecidingTransaction(t *testing.T) {
	for _, step := range []string{"success", "match unknown", "superseded", "expired", "write rejected", "spend rejected", "commit unknown"} {
		t.Run(step, func(t *testing.T) {
			s, a, d, tx, _, phone, _ := signupFixture(t)
			undoFixturePhoneProof(t, s, d, tx)
			var verifiedAt time.Time
			tx.onQuery = func(name string, args []any) pgx.Row {
				if err := tx.failures[name]; err != nil {
					return registrationRow{err: err}
				}
				if name == "SaveRegistrationAttempt" {
					verifiedAt = args[6].(pgtype.Timestamptz).Time
				}
				return registrationRow{record: tx.record}
			}
			phone.onClaim = func() {
				if d.begins != 0 {
					t.Fatal("registration transaction held while matching proof")
				}
				if step == "superseded" {
					tx.record.SmsVerificationRef.UUID = uuid.New()
					tx.record.RowRevision++
				}
			}
			want, spends := error(nil), 1
			switch step {
			case "match unknown":
				phone.err, want, spends = smsotp.ErrOutcomeUnknown, ErrOutcomeUnknown, 0
			case "superseded":
				want, spends = ErrUnauthorized, 0
			case "expired":
				phone.claim.Deadline = s.now()
				want, spends = ErrExpired, 0
			case "write rejected":
				tx.failures["SaveRegistrationAttempt"] = errors.New("SQL failed after claim")
				want, spends = ErrRestartRequired, 0
			case "spend rejected":
				phone.spendErr, want = smsotp.ErrNoActiveCode, ErrRestartRequired
			case "commit unknown":
				tx.failures["commit"] = errors.New("commit not acknowledged")
				want = ErrOutcomeUnknown
			}
			if err := s.VerifyPhone(t.Context(), a, phone.id, "000123"); !errors.Is(err, want) || phone.consumes != 1 || phone.spends != spends || (want == nil) != (tx.commits == 1) {
				t.Fatalf("verify = %v (want %v), claims=%d spends=%d commits=%d", err, want, phone.consumes, phone.spends, tx.commits)
			}
			if spends > 0 && (!verifiedAt.Equal(phone.claim.VerifiedAt) || tx.ops[len(tx.ops)-1] != "SpendSignupCode") {
				t.Fatal("deciding transaction did not record the original claim timestamp and spend the claim")
			}
		})
	}
}

func TestSignupActivationRechecksGenerationAfterProviderAcceptance(t *testing.T) {
	for _, superseded := range []bool{false, true} {
		s, a, d, tx, _, phone, _ := signupFixture(t)
		undoFixturePhoneProof(t, s, d, tx)
		phone.id = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
		current := &testTx{failures: map[string]error{}}
		d.txs = append(d.txs, current)
		ref, _ := verificationReference(phone.id)
		var saved db.RegistrationAttempt
		tx.onQuery = func(name string, args []any) pgx.Row {
			r := tx.record
			if name == "SaveRegistrationAttempt" {
				r.DetailsEncrypted = bytes.Clone(args[0].([]byte))
				r.SmsVerificationRef = args[5].(uuid.NullUUID)
				r.ChallengeRevision = args[7].(int64)
				r.RowRevision++
				saved = r
			}
			return registrationRow{record: r}
		}
		phone.onSend = func() {
			if tx.commits != 1 || d.begins != 1 {
				t.Fatal("provider called without known pre-send commit or while activation tx open")
			}
			if !saved.SmsVerificationRef.Valid || saved.SmsVerificationRef.UUID != ref {
				t.Fatal("pre-send fence did not persist the generation reference")
			}
			current.record = saved
			if superseded {
				current.record.SmsVerificationRef.UUID = uuid.New()
				current.record.ChallengeRevision++
				current.record.RowRevision++
			}
			d.read = current.record
		}
		activations := 0
		phone.onActivate = func(locked pgx.Tx, id string) error {
			activations++
			if locked != current || id != phone.id || current.ops[len(current.ops)-1] != "LockRegistrationAttempt" {
				t.Fatal("activation did not use the locked current generation")
			}
			return nil
		}
		id, err := s.SendPhone(t.Context(), a, "203.0.113.9")
		if superseded {
			if id != "" || !errors.Is(err, ErrSubmissionUnknown) || activations != 0 || current.commits != 0 {
				t.Fatalf("superseded provider acceptance was published: %v", err)
			}
		} else if id != phone.id || err != nil || activations != 1 || current.commits != 1 {
			t.Fatalf("current provider acceptance did not commit activation: %v", err)
		}
	}
}
func TestSignupDatabaseConflictsAreSanitized(t *testing.T) {
	s, a, _, tx, _, _, _ := signupFixture(t)
	tx.failures["CreateUser"] = &pgconn.PgError{Code: "23505", Detail: "private@example.com"}
	if _, err := s.Complete(t.Context(), a, []byte(`{"id":"credential"}`)); !errors.Is(err, ErrConflict) || strings.Contains(err.Error(), "private") {
		t.Fatal(err)
	}
}

func TestSignupCriticalAdmissionFailureDoesNotUseAdvisoryLimiterOrSend(t *testing.T) {
	for _, failure := range []error{contactadmission.ErrOutcomeUnknown, contactadmission.ErrUnavailable} {
		s, a, d, _, _, _, mail := signupFixture(t)
		admission := &signupAdmission{err: failure}
		s.deps.Admission = admission
		if _, err := s.Start(t.Context(), "person@example.com", "+989123456789", fixtureUsername, a.JKT, "203.0.113.9"); err != ErrUnavailable {
			t.Fatalf("start with unavailable admission: %v", err)
		}
		if err := s.ResendEmail(t.Context(), a); err != ErrUnavailable {
			t.Fatalf("resend with unavailable admission: %v", err)
		}
		if d.begins != 0 || len(mail.message) != 0 || len(s.deps.Limiter.(*signupLimiter).keys) != 0 || len(admission.keys) != 6 ||
			admission.keys[4] != admission.keys[0] || admission.keys[5] != "rate:registration:email:"+digest("person@example.com") {
			t.Fatal("critical admission fell back to advisory or progressed after SQL failure")
		}
	}
}

func TestSignupEmailCommitBeforeSendAndResendPreservesAbsoluteDeadline(t *testing.T) {
	s, a, d, tx, _, _, mail := signupFixture(t)
	expires := d.read.ExpiresAt.Time
	tx.onQuery = func(name string, args []any) pgx.Row {
		if name == "SaveRegistrationAttempt" {
			r := tx.record
			r.DetailsEncrypted = bytes.Clone(args[0].([]byte))
			r.EmailTokenHash = bytes.Clone(args[1].([]byte))
			r.EmailTokenIssuedAt = args[2].(pgtype.Timestamptz)
			r.EmailTokenExpiresAt = args[3].(pgtype.Timestamptz)
			r.EmailVerifiedAt = args[4].(pgtype.Timestamptz)
			r.SmsVerificationRef = args[5].(uuid.NullUUID)
			r.PhoneVerifiedAt = args[6].(pgtype.Timestamptz)
			r.ChallengeRevision = args[7].(int64)
			r.PasskeyCreatedAt = args[8].(pgtype.Timestamptz)
			r.PasskeyExpiresAt = args[9].(pgtype.Timestamptz)
			r.RowRevision++
			tx.record = r
			d.read = r
			return registrationRow{record: r}
		}
		return registrationRow{record: tx.record}
	}
	mail.before = func() {
		if tx.commits != 1 {
			t.Error("SMTP sent before token hash SQL commit")
		}
	}
	if err := s.ResendEmail(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	if !d.read.ExpiresAt.Time.Equal(expires) || d.read.EmailVerifiedAt.Valid || d.read.PhoneVerifiedAt.Valid || d.read.SmsVerificationRef.Valid || d.read.PasskeyExpiresAt.Valid || len(d.read.EmailTokenHash) != 32 || d.read.RowRevision != 1 {
		t.Fatal("resend extended lifetime or kept stale proofs/ceremony")
	}
	if bytes.Contains(d.read.DetailsEncrypted, a.Capability) || bytes.Contains(mail.message, a.Capability) {
		t.Fatal("capability stored/sent in email")
	}
	if d.read.EmailTokenExpiresAt.Time.After(s.now().Add(EmailLifetime)) {
		t.Fatal("resend token clock unbounded")
	}
	mail.err = errors.New("provider private failure")
	tx.commits = 0
	d.begins = 0
	if err := s.ResendEmail(t.Context(), a); !errors.Is(err, ErrSubmissionUnknown) || d.read.EmailVerifiedAt.Valid || tx.commits != 1 {
		t.Fatal("send failure claimed ownership or undid committed token")
	}
}

func TestSignupConstructorAndUnsupportedMobileFailBeforeAllocation(t *testing.T) {
	s, a, d, _, _, _, _ := signupFixture(t)
	var phone *signupPhone
	deps := s.deps
	deps.Phone = phone
	if _, err := NewService(deps); err == nil {
		t.Fatal("typed nil phone admitted")
	}
	deps = s.deps
	var admission *signupAdmission
	deps.Admission = admission
	if _, err := NewService(deps); err == nil {
		t.Fatal("missing durable admission accepted")
	}
	deps = s.deps
	var namespaces *signupUsernames
	deps.Usernames = namespaces
	if _, err := NewService(deps); err == nil {
		t.Fatal("typed nil username namespace admitted")
	}
	var mail *recordingMail
	if _, err := NewEmail(EmailConfig{From: "identity@example.com", PublicOrigin: "https://identity.example.com"}, mail); err == nil {
		t.Fatal("typed nil sender admitted")
	}
	for _, phone := range []string{"+12025550123", "+982112345678", "bad"} {
		if _, err := s.Start(t.Context(), "person@example.com", phone, fixtureUsername, a.JKT, "203.0.113.9"); !errors.Is(err, ErrInvalid) || d.begins != 0 {
			t.Fatal("unsupported mobile allocated pending PII")
		}
	}
}

func TestSignupFrozenUsernameAndPolicyRejectBeforeNativeOrCommit(t *testing.T) {
	for _, operation := range []string{"options", "complete"} {
		for _, mismatch := range []string{"legacy missing", "security", "policy ID", "fingerprint", "key ID", "key verifier", "epoch", "active guard"} {
			t.Run(operation+"/"+mismatch, func(t *testing.T) {
				s, a, d, tx, p, _, _ := signupFixture(t)
				n := s.deps.Usernames.(*signupUsernames)
				details := Details{}
				plain, err := s.deps.Store.cipher.Decrypt(t.Context(), d.read.DetailsEncrypted)
				if err != nil || json.Unmarshal(plain, &details) != nil {
					t.Fatal("fixture envelope unreadable")
				}
				want := ErrUsernamePolicyChanged
				switch mismatch {
				case "legacy missing":
					details.UsernameDisplay, details.UsernameSecurity = "", ""
					details.UsernameAuthority = username.Authority{}
					details.UsernameEpoch = 0
				case "security":
					details.UsernameSecurity += "\u06cc"
				case "policy ID":
					details.UsernameAuthority.PolicyID = uuid.New()
				case "fingerprint":
					details.UsernameAuthority.Fingerprint[0] ^= 1
				case "key ID":
					details.UsernameAuthority.KeyID += "-stale"
				case "key verifier":
					details.UsernameAuthority.KeyVerifier[0] ^= 1
				case "epoch":
					n.epoch++
				case "active guard":
					n.guardErr = username.ErrPolicyMismatch
					want = ErrUnavailable
				}
				d.read.DetailsEncrypted, err = s.deps.Store.seal(t.Context(), details)
				if err != nil {
					t.Fatal(err)
				}
				tx.record = d.read
				if result, err := s.Result(t.Context(), a); err != nil || result.State != "pending" {
					t.Fatal("bounded pending receipt became unreadable", err)
				}
				if operation == "options" {
					_, err = s.PasskeyOptions(t.Context(), a)
				} else {
					_, err = s.Complete(t.Context(), a, []byte(`{"id":"credential"}`))
				}
				if !errors.Is(err, want) || p.calls != 0 || tx.commits != 0 || n.assignments != 0 {
					t.Fatalf("mismatched frozen username progressed: err=%v native=%d commits=%d", err, p.calls, tx.commits)
				}
				for _, op := range tx.ops {
					if op == "CreateUser" || (mismatch == "active guard" && op == "LockRegistrationAttempt") {
						t.Fatalf("guard did not fail before locked birth: %v", tx.ops)
					}
				}
			})
		}
	}
}

func TestSignupUsernameValidationIsAdvisoryBoundedAndDoesNotAllocate(t *testing.T) {
	for _, available := range []bool{true, false} {
		s, _, d, tx, p, phone, mail := signupFixture(t)
		n := s.deps.Usernames.(*signupUsernames)
		n.unavailable = !available
		result, err := s.ValidateUsername(t.Context(), fixtureUsername, "203.0.113.9")
		if err != nil || result.Display != fixtureUsername || result.Available != available || n.availability != 1 || n.assignments != 0 || d.begins != 0 || tx.commits != 0 || p.calls != 0 || phone.sends != 0 || len(mail.message) != 0 {
			t.Fatalf("validation reserved identity or issued proofs: %v", err)
		}
	}
	for _, failure := range []string{"invalid", "rate", "lookup"} {
		s, _, d, _, _, _, _ := signupFixture(t)
		n := s.deps.Usernames.(*signupUsernames)
		input, want := fixtureUsername, ErrUnavailable
		switch failure {
		case "invalid":
			input, want = "latin.invalid", ErrInvalidUsername
		case "rate":
			s.deps.Limiter = &signupLimiter{denyAt: 1}
			want = ErrRateLimited
		case "lookup":
			n.availableErr = errors.New("private username SQL")
		}
		if _, err := s.ValidateUsername(t.Context(), input, "203.0.113.9"); !errors.Is(err, want) || d.begins != 0 || n.assignments != 0 || strings.Contains(err.Error(), "private") {
			t.Fatalf("validation failure unsafe: %v", err)
		}
	}
}

func TestSignupUnavailableOrInvalidUsernameNeverStartsProofs(t *testing.T) {
	for _, mode := range []string{"invalid", "unavailable", "policy"} {
		s, a, d, _, p, phone, mail := signupFixture(t)
		n := s.deps.Usernames.(*signupUsernames)
		input, want := fixtureUsername, ErrUsernameUnavailable
		switch mode {
		case "invalid":
			input, want = "latin", ErrInvalidUsername
		case "unavailable":
			n.unavailable = true
		case "policy":
			n.availableErr, want = username.ErrPolicyMismatch, ErrUnavailable
		}
		result, err := s.Start(t.Context(), "person@example.com", "+989123456789", input, a.JKT, "203.0.113.9")
		if !errors.Is(err, want) || len(result.Capability) != 0 || d.begins != 0 || p.calls != 0 || phone.sends != 0 || len(mail.message) != 0 || n.assignments != 0 {
			t.Fatalf("invalid username issued pending authority: %v", err)
		}
	}
}
