//go:build integration

package privileged

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/adminaction"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/envelope"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/kms"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/password"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/dbprivilege"
	"github.com/hatefsystems/identity/apps/identity-api/internal/fixturefault"
	"github.com/hatefsystems/identity/apps/identity-api/internal/legalpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification/securitynotice"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/keys"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privacy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/rbac"
	"github.com/hatefsystems/identity/apps/identity-api/internal/recovery"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
	"github.com/hatefsystems/identity/apps/identity-api/internal/webauthn"
)

// CloseoutOperator holds an enrolled privileged operator and its two attested
// hardware credentials for cross-package integration tests.
type CloseoutOperator struct {
	Account       uuid.UUID
	Email         string
	PrimaryDevice uuid.UUID
	BackupDevice  uuid.UUID
	SignPrimary   func(challenge []byte) []byte
	SignBackup    func(challenge []byte) []byte
	primary       *webauthnFixture
	backup        *webauthnFixture
	mu            sync.Mutex
}

// CloseoutEnv provisions an owned database with migrations 1–26, all restricted
// CP03 SQL logins, disposable governance + workflow policies, and MDS trust.
type CloseoutEnv struct {
	Owner       *pgxpool.Pool
	Admin       *pgxpool.Pool
	Operator    *pgxpool.Pool
	Witness     *pgxpool.Pool
	Ceremony    *pgxpool.Pool
	Session     *pgxpool.Pool
	Containment *pgxpool.Pool
	Cipher      *envelope.Encryptor
	Hardware    HardwareLogin
	Ceremonies  EnrollmentCeremonies
	PolicyID    uuid.UUID
	AuditLane   string
	OperatorID  uuid.UUID
	Workload    string
	VerifierID  uuid.UUID
	ProfileID   uuid.UUID
	attester    certificateFixture
	profile     Profile
	snapshot    Snapshot
	lists       []*x509.RevocationList
	trust       EnrollmentTrust
	origin      string
	rpid        string
	now         time.Time
}

// NewCloseoutEnv creates a fresh disposable database and restricted CP03 roles.
func NewCloseoutEnv(t *testing.T) *CloseoutEnv {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	owner := enrollmentDatabase(ctx, t)
	operator := enrollmentLogin(ctx, t, owner)
	witness := enrollmentLogin(ctx, t, owner)
	ceremony := enrollmentLogin(ctx, t, owner)
	sessionLogin := enrollmentLogin(ctx, t, owner)
	admin := enrollmentLogin(ctx, t, owner)
	containment := enrollmentLogin(ctx, t, owner)
	loginName := func(pool *pgxpool.Pool) string { return pool.Config().ConnConfig.User }

	enrollGrants, err := os.ReadFile("../../db/roles/privileged_enrollment.sql")
	if err != nil {
		t.Fatal(err)
	}
	enrollmentExec(ctx, t, owner, strings.NewReplacer(
		`:"operator_login"`, pgx.Identifier{loginName(operator)}.Sanitize(),
		`:"verifier_login"`, pgx.Identifier{loginName(witness)}.Sanitize(),
		`:"ceremony_login"`, pgx.Identifier{loginName(ceremony)}.Sanitize(),
		`:"session_login"`, pgx.Identifier{loginName(sessionLogin)}.Sanitize(),
	).Replace(string(enrollGrants)))

	sessionGrants, err := os.ReadFile("../../db/roles/session.sql")
	if err != nil {
		t.Fatal(err)
	}
	enrollmentExec(ctx, t, owner, strings.NewReplacer(
		`:"api_role"`, pgx.Identifier{loginName(sessionLogin)}.Sanitize(),
		`:"cleanup_role"`, pgx.Identifier{loginName(enrollmentLogin(ctx, t, owner))}.Sanitize(),
	).Replace(string(sessionGrants)))

	adminGrants, err := os.ReadFile("../../db/roles/privileged_admin.sql")
	if err != nil {
		t.Fatal(err)
	}
	enrollmentExec(ctx, t, owner, strings.ReplaceAll(string(adminGrants), `:"admin_login"`, pgx.Identifier{loginName(admin)}.Sanitize()))
	if err := dbprivilege.Check(ctx, admin, session.PrivilegedAdminRoleContract()); err != nil {
		t.Fatalf("effective privileged admin grant check: %v", err)
	}

	containmentGrants, err := os.ReadFile("../../db/roles/privileged_containment.sql")
	if err != nil {
		t.Fatal(err)
	}
	enrollmentExec(ctx, t, owner, strings.ReplaceAll(string(containmentGrants), `:"containment_role"`, pgx.Identifier{loginName(containment)}.Sanitize()))

	operatorRole := pgx.Identifier{loginName(operator)}.Sanitize()
	for _, grant := range []string{
		"SELECT ON public.legal_governance_policies, public.legal_governance_baseline",
		"SELECT (id,status,deleted_at,email,phone_encrypted) ON public.users",
		"SELECT (user_id,channel,evidence_encrypted) ON public.contact_verification_evidence",
		"INSERT ON public.admin_action_contexts",
		`EXECUTE ON FUNCTION public.security_notice_policy_v1(integer), public.security_notice_routes_v1(integer),
		 public.inspect_operator_role_notice_v1(uuid,uuid), public.lock_operator_role_target_v1(text,uuid,text,uuid,text,boolean),
		 public.record_operator_role_notice_v1(uuid,text,text,timestamptz,uuid,integer,text,public.security_notice_channel,uuid,text,bytea,bytea,text,text)`,
	} {
		enrollmentExec(ctx, t, owner, "GRANT "+grant+" TO "+operatorRole)
	}

	const lane, workload = "identity.audit.closeout", "spiffe://identity.test/operator/closeout"
	enrollmentExec(ctx, t, owner, `INSERT INTO public.security_intent_access(role_name,subject,capability) VALUES($1,$2,'enqueue')`, loginName(sessionLogin), lane)
	if err := dbprivilege.Check(ctx, sessionLogin, session.PrivilegedSessionRoleContract()); err != nil {
		t.Fatalf("effective privileged session grant check: %v", err)
	}

	actor, verifier := uuid.New(), uuid.New()
	provider, err := kms.NewMockProvider(bytes.Repeat([]byte{11}, kms.KEKSize), 1)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := envelope.New(provider)
	if err != nil {
		t.Fatal(err)
	}

	policyID := uuid.New()
	actions, err := adminaction.New(owner, cipher, lane, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	op, err := actions.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = op.Rollback(ctx) }()
	op.Event = audit.Event{ActorID: actor, ActorSPIFFEID: workload}
	policy := legalpolicy.Policy{
		ID: policyID, ApprovalReference: "closeout-workflow-fixture", Fixture: true,
		ContextRetentionSeconds: 3600, ReleasedHoldRetentionSeconds: 3600,
		ContextClock: legalpolicy.ClockCreatedAt, ReleasedHoldClock: legalpolicy.ClockReleasedAt,
		HoldTombstoneFields: legalpolicy.HoldTombstoneFields(), HoldTombstoneLifetime: legalpolicy.LifetimeNoExpiry,
		LegacyInventoryReference: "closeout-workflow-fixture",
		Workflow: &legalpolicy.WorkflowPolicy{
			MaxCaseAgeSeconds: 30 * 24 * 3600, ClosedCaseRetentionSeconds: 7 * 24 * 3600,
			CaseClock: legalpolicy.ClockCaseExpiry, ReplayFields: legalpolicy.WorkflowReplayFields(),
			ReplayLifetime: legalpolicy.LifetimeNoExpiry,
		},
	}
	if err := legalpolicy.Install(ctx, op, policy, "test"); err != nil {
		t.Fatal(err)
	}
	if err := op.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	enrollmentExec(ctx, t, owner, `INSERT INTO public.audit_log_head(singleton,seq,chain_hash) VALUES(true,0,$1)`, audit.Genesis().Bytes())
	enrollmentExec(ctx, t, owner, `INSERT INTO public.security_ledger_head(singleton,seq,chain_hash) VALUES(true,0,$1)`, audit.LedgerGenesis().Bytes())

	enrollmentExec(ctx, t, owner, `INSERT INTO public.operator_role_notice_binding(login, actor_id, actor_spiffe_id, audit_subject)
		VALUES ($1,$2,$3,$4), ($5,$2,$3,$4)`, loginName(operator), actor, workload, lane, loginName(containment))
	enrollmentExec(ctx, t, owner, `INSERT INTO public.security_notice_policies(revision,admit_new) VALUES (1,true)`)
	enrollmentExec(ctx, t, owner, `INSERT INTO privileged_auth.enrollment_verifier(login,actor) VALUES ($1,$2)`, loginName(witness), verifier)

	now := time.Now().UTC()
	metadataSigner, attester := newCertificateFixture(t, now), newCertificateFixture(t, now)
	sample := newWebAuthnFixture(t, now)
	profileID := uuid.New()
	profile := Profile{
		AAGUID: sample.id, Format: "packed", Root: sha256.Sum256(attester.root.Raw), PackedBatch: sha256.Sum256(attester.leaf.Raw),
		Firmware: 1, RequiredStatus: "FIDO_CERTIFIED_L2", StatementAlgorithm: webauthncose.AlgES256,
		CertificateAlgorithms: []x509.SignatureAlgorithm{x509.ECDSAWithSHA256},
	}
	snapshot, err := verifyMetadata(signMetadata(t, metadataSigner, now, metadataEntry(sample.id, attester.root)),
		metadataSigner.root, []*x509.RevocationList{metadataSigner.issue(t, 1, false)}, now)
	if err != nil {
		t.Fatal(err)
	}
	lists := []*x509.RevocationList{attester.issue(t, 1, false)}
	enrollmentExec(ctx, t, owner, `SELECT privileged_auth.publish_metadata_v1($1,$2,$3,$4,$5)`,
		snapshot.number, snapshot.digest[:], snapshot.validated, snapshot.nextUpdate, snapshot.validUntil)
	enrollmentExec(ctx, t, owner, `INSERT INTO privileged_auth.profile
		(id,aaguid,format,attestation_root,attestation_batch,firmware,approved_revision)
		VALUES ($1,$2,'packed',$3,$4,1,sha256('closeout-enrollment-approval'))`,
		profileID, profile.AAGUID, profile.Root[:], profile.PackedBatch[:])
	trust := EnrollmentTrust{Snapshot: snapshot, Profiles: map[uuid.UUID]Profile{profileID: profile}, CRLs: lists}

	const origin, rpid = "https://identity.fixture.invalid", "identity.fixture.invalid"
	ceremonies := EnrollmentCeremonies{
		Primary: session.PrimaryDB{Pool: ceremony}, RPID: rpid, Origin: origin, RPDisplayName: "Fixture",
		Trust: func(context.Context) (EnrollmentTrust, error) { return trust, nil },
	}
	hardware := HardwareLogin{
		Primary: session.PrimaryDB{Pool: sessionLogin}, RPID: rpid, Origin: origin,
		Authority: &session.SQLAuthority{VerifyContact: func(ctx context.Context, q *db.Queries, account uuid.UUID) error {
			evidence, err := contactproof.Read(ctx, q, cipher, account, contactproof.Email)
			if err != nil {
				return err
			}
			if evidence == nil {
				return ErrDenied
			}
			return nil
		}},
	}
	return &CloseoutEnv{
		Owner: owner, Admin: admin, Operator: operator, Witness: witness, Ceremony: ceremony,
		Session: sessionLogin, Containment: containment, Cipher: cipher, Hardware: hardware,
		Ceremonies: ceremonies, PolicyID: policyID, AuditLane: lane, OperatorID: actor,
		Workload: workload, VerifierID: verifier, ProfileID: profileID, attester: attester,
		profile: profile, snapshot: snapshot, lists: lists, trust: trust, origin: origin, rpid: rpid, now: now,
	}
}

// EnrollOperator creates an active account with verified email, completes
// witnessed two-device hardware enrollment, and admits the initial privileged role.
func (e *CloseoutEnv) EnrollOperator(t *testing.T, role, email string) *CloseoutOperator {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	account := uuid.New()
	scope := EnrollmentScope{Operation: uuid.New(), Account: account}
	enrollmentExec(ctx, t, e.Owner, `INSERT INTO public.users(id,email,status) VALUES ($1,$2,'active')`, account, email)
	enrollmentExec(ctx, t, e.Owner, `INSERT INTO privileged_auth.enrollment_designation VALUES ($1,$2)`, account, role)
	sealed, err := contactproof.Seal(ctx, e.Cipher, account, contactproof.Email, email, contactproof.EmailLink, e.now, contactproof.OriginRegistration)
	if err != nil {
		t.Fatal(err)
	}
	enrollmentExec(ctx, t, e.Owner, `INSERT INTO public.contact_verification_evidence(user_id,channel,evidence_encrypted) VALUES ($1,'email',$2)`, account, sealed)

	var version int64
	if err := e.Owner.QueryRow(ctx, `SELECT auth_version FROM public.users WHERE id=$1`, account).Scan(&version); err != nil {
		t.Fatal(err)
	}
	token, err := AuthorizeEnrollment(ctx, session.PrimaryDB{Pool: e.Operator}, e.Cipher, scope, role, version)
	if err != nil {
		t.Fatalf("EnrollOperator AuthorizeEnrollment: %v", err)
	}

	jktSum := sha256.Sum256(account[:])
	jkt := base64.RawURLEncoding.EncodeToString(jktSum[:])
	browser := dpop.WithProof(ctx, &dpop.Proof{JKT: jkt, JTI: uuid.NewString()})
	if err := e.Ceremonies.Redeem(browser, scope, token); err != nil {
		t.Fatalf("EnrollOperator Redeem: %v", err)
	}

	primary, backup := newWebAuthnFixture(t, e.now), newWebAuthnFixture(t, e.now)
	primary.id, backup.id = e.profile.AAGUID, e.profile.AAGUID
	primary.handle, backup.handle = account[:], account[:]
	primary.ceremony.RPID, primary.ceremony.Origin = e.rpid, e.origin
	backup.ceremony.RPID, backup.ceremony.Origin = e.rpid, e.origin
	primary.credential = append([]byte("prim-"), account[:8]...)
	backup.credential = append([]byte("back-"), account[:8]...)
	flags := protocol.FlagUserPresent | protocol.FlagUserVerified

	stage := func(slot EnrollmentSlot, hw *webauthnFixture) WitnessedDevice {
		regOpt, err := e.Ceremonies.Begin(browser, scope, slot, EnrollmentRegister)
		if err != nil {
			t.Fatal(err)
		}
		hw.ceremony.Challenge = base64.RawURLEncoding.EncodeToString(regOpt.Creation.Challenge)
		devID, err := e.Ceremonies.FinishRegistration(browser, scope, e.ProfileID, hw.makeResponse(t, &e.attester, "packed", e.origin, flags))
		if err != nil {
			t.Fatal(err)
		}
		posOpt, err := e.Ceremonies.Begin(browser, scope, slot, EnrollmentPossess)
		if err != nil {
			t.Fatal(err)
		}
		hw.ceremony.Challenge = base64.RawURLEncoding.EncodeToString(posOpt.Assertion.Challenge)
		hw.counter++
		if err := e.Ceremonies.FinishAssertion(browser, scope, EnrollmentPossess, hw.makeResponse(t, nil, "", e.origin, flags)); err != nil {
			t.Fatal(err)
		}
		return WitnessedDevice{Device: devID, Asset: uuid.New(), Custody: uuid.New(), Dependencies: []uuid.UUID{uuid.New()}}
	}
	first := stage(EnrollmentPrimary, &primary)
	second := stage(EnrollmentBackup, &backup)
	if err := ApproveEnrollment(ctx, session.PrimaryDB{Pool: e.Witness}, scope, first, second); err != nil {
		t.Fatal(err)
	}
	grantOpt, err := e.Ceremonies.Begin(browser, scope, EnrollmentPrimary, EnrollmentGrant)
	if err != nil {
		t.Fatal(err)
	}
	primary.ceremony.Challenge = base64.RawURLEncoding.EncodeToString(grantOpt.Assertion.Challenge)
	primary.counter++
	if err := e.Ceremonies.FinishAssertion(browser, scope, EnrollmentGrant, primary.makeResponse(t, nil, "", e.origin, flags)); err != nil {
		t.Fatal(err)
	}
	grantBackupOpt, err := e.Ceremonies.Begin(browser, scope, EnrollmentBackup, EnrollmentGrant)
	if err != nil {
		t.Fatal(err)
	}
	backup.ceremony.Challenge = base64.RawURLEncoding.EncodeToString(grantBackupOpt.Assertion.Challenge)
	backup.counter++
	if err := e.Ceremonies.FinishAssertion(browser, scope, EnrollmentGrant, backup.makeResponse(t, nil, "", e.origin, flags)); err != nil {
		t.Fatal(err)
	}

	actions, err := adminaction.New(e.Operator, e.Cipher, e.AuditLane, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	notices := rbac.OperatorNotices{Primary: e.Operator, Writer: securitynotice.Writer{PolicyRevision: 1, AuditSubject: e.AuditLane, ContactKey: e.Cipher}}
	if err := notices.AdmitEnrollment(ctx, actions, e.OperatorID, e.Workload, account, role, "test", scope.Operation, accountpolicy.Policy{}); err != nil {
		t.Fatalf("EnrollOperator AdmitEnrollment: %v", err)
	}

	op := &CloseoutOperator{
		Account: account, Email: email, PrimaryDevice: first.Device, BackupDevice: second.Device,
		primary: &primary, backup: &backup,
	}
	op.SignPrimary = func(challenge []byte) []byte {
		op.mu.Lock()
		defer op.mu.Unlock()
		hw := *op.primary
		op.primary.counter++
		hw.counter = op.primary.counter
		hw.ceremony.Challenge = base64.RawURLEncoding.EncodeToString(challenge)
		return hw.makeResponse(t, nil, "", e.origin, flags)
	}
	op.SignBackup = func(challenge []byte) []byte {
		op.mu.Lock()
		defer op.mu.Unlock()
		hw := *op.backup
		op.backup.counter++
		hw.counter = op.backup.counter
		hw.ceremony.Challenge = base64.RawURLEncoding.EncodeToString(challenge)
		return hw.makeResponse(t, nil, "", e.origin, flags)
	}
	return op
}

func TestCrossCeremonyReauthAndActionProofIsolation(t *testing.T) {
	env := NewCloseoutEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()

	mod := env.EnrollOperator(t, "moderator", "cross-ceremony-mod@fixture.invalid")
	target := uuid.New()
	enrollmentExec(ctx, t, env.Owner, `INSERT INTO public.users(id,email,status) VALUES ($1,$2,'active')`, target, "cross-target@fixture.invalid")

	jkt := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	bound := dpop.WithProof(audit.WithSecurityIntentSubject(ctx, env.AuditLane), &dpop.Proof{JKT: jkt, JTI: uuid.NewString()})

	loginOpt, err := env.Hardware.Begin(bound, mod.Account, mod.PrimaryDevice)
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := env.Hardware.Finish(bound, mod.Account, loginOpt.Attempt, mod.SignPrimary(loginOpt.Assertion.Challenge), session.Metadata{})
	if err != nil {
		t.Fatal(err)
	}

	// Attack #1: Submit a scoped action-proof attempt to FinishReauthentication
	// (both while parent is fresh and after parent becomes stale).
	scope := ActionScope{Purpose: ActionUserStatusWrite, Target: target}
	apOpt, err := env.Hardware.BeginActionProof(bound, mod.Account, delivery.SID, delivery.Cookie, scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Hardware.FinishReauthentication(bound, mod.Account, delivery.SID, apOpt.Attempt, delivery.Cookie, mod.SignPrimary(apOpt.Assertion.Challenge)); !errors.Is(err, ErrDenied) {
		t.Fatalf("cross-ceremony FinishReauthentication accepted action-proof attempt while fresh: %v", err)
	}
	// Mint the second proof far enough after login to observe a stale parent
	// while the scoped proof still has time remaining. Keep the SQL clock and
	// the immutable issuance lineage intact.
	var staleAt time.Time
	if err := env.Owner.QueryRow(ctx, `SELECT l.verified + interval '5 minutes'
		FROM privileged_auth.login_source l JOIN session_auth.browser_session s ON s.attempt_id=l.attempt
		WHERE s.sid=$1`, delivery.SID).Scan(&staleAt); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Second)
	apOpt2, err := env.Hardware.BeginActionProof(bound, mod.Account, delivery.SID, delivery.Cookie, scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Hardware.FinishActionProof(bound, mod.Account, delivery.SID, apOpt2.Attempt, delivery.Cookie, mod.SignPrimary(apOpt2.Assertion.Challenge), scope); err != nil {
		t.Fatal(err)
	}
	timer := time.NewTimer(time.Until(staleAt.Add(100 * time.Millisecond)))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if !time.Now().Before(apOpt2.Deadline) {
		t.Fatal("did not observe a stale parent with an unexpired scoped proof")
	}
	if err := env.Hardware.FinishReauthentication(bound, mod.Account, delivery.SID, apOpt.Attempt, delivery.Cookie, mod.SignPrimary(apOpt.Assertion.Challenge)); !errors.Is(err, ErrDenied) {
		t.Fatalf("cross-ceremony FinishReauthentication accepted action-proof attempt while parent stale: %v", err)
	}
	if err := env.Hardware.Primary.Transaction(bound, func(ctx context.Context, tx pgx.Tx) error {
		return env.Hardware.AuthorizeParentTx(ctx, tx, mod.Account, delivery.SID, delivery.Cookie)
	}); !errors.Is(err, ErrDenied) {
		t.Fatalf("scoped action proof improperly extended parent freshness: %v", err)
	}
	if err := (session.PrimaryDB{Pool: env.Admin}).Transaction(bound, func(ctx context.Context, tx pgx.Tx) error {
		return env.Hardware.ConsumeActionProofTx(ctx, tx, mod.Account, delivery.SID, apOpt2.Attempt, delivery.Cookie, scope)
	}); !errors.Is(err, ErrDenied) {
		t.Fatalf("action proof with stale parent was not denied: %v", err)
	}

	// Dedicated reauthentication (purpose IS NULL) must restore freshness.
	reauthOpt, err := env.Hardware.BeginReauthentication(bound, mod.Account, delivery.SID, delivery.Cookie)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Hardware.FinishReauthentication(bound, mod.Account, delivery.SID, reauthOpt.Attempt, delivery.Cookie, mod.SignPrimary(reauthOpt.Assertion.Challenge)); err != nil {
		t.Fatalf("dedicated reauthentication failed to refresh parent: %v", err)
	}
	if err := env.Hardware.Primary.Transaction(bound, func(ctx context.Context, tx pgx.Tx) error {
		return env.Hardware.AuthorizeParentTx(ctx, tx, mod.Account, delivery.SID, delivery.Cookie)
	}); err != nil {
		t.Fatalf("fresh parent rejected after dedicated reauthentication: %v", err)
	}

	// Regression #3: duplicate JSON keys in FinishRegistration / FinishAssertion
	// must be rejected BEFORE reserving/burning the active ceremony attempt.
	pending := uuid.New()
	enrScope := EnrollmentScope{Operation: uuid.New(), Account: pending}
	enrollmentExec(ctx, t, env.Owner, `INSERT INTO public.users(id,email,status) VALUES ($1,$2,'active')`, pending, "dup-json-enr@fixture.invalid")
	enrollmentExec(ctx, t, env.Owner, `INSERT INTO privileged_auth.enrollment_designation VALUES ($1,'support')`, pending)
	sealed, err := contactproof.Seal(ctx, env.Cipher, pending, contactproof.Email, "dup-json-enr@fixture.invalid", contactproof.EmailLink, env.now, contactproof.OriginRegistration)
	if err != nil {
		t.Fatal(err)
	}
	enrollmentExec(ctx, t, env.Owner, `INSERT INTO public.contact_verification_evidence(user_id,channel,evidence_encrypted) VALUES ($1,'email',$2)`, pending, sealed)
	var ver int64
	if err := env.Owner.QueryRow(ctx, `SELECT auth_version FROM public.users WHERE id=$1`, pending).Scan(&ver); err != nil {
		t.Fatal(err)
	}
	tok, err := AuthorizeEnrollment(ctx, session.PrimaryDB{Pool: env.Operator}, env.Cipher, enrScope, "support", ver)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Ceremonies.Redeem(bound, enrScope, tok); err != nil {
		t.Fatal(err)
	}
	regOpt, err := env.Ceremonies.Begin(bound, enrScope, EnrollmentPrimary, EnrollmentRegister)
	if err != nil {
		t.Fatal(err)
	}
	dupBody := []byte(`{"id":"a","id":"b","rawId":"a","type":"public-key","response":{}}`)
	if _, err := env.Ceremonies.FinishRegistration(bound, enrScope, env.ProfileID, dupBody); !errors.Is(err, ErrDenied) {
		t.Fatalf("duplicate JSON key in FinishRegistration not denied: %v", err)
	}
	hw := newWebAuthnFixture(t, env.now)
	hw.id, hw.handle = env.profile.AAGUID, pending[:]
	hw.ceremony.RPID, hw.ceremony.Origin = env.rpid, env.origin
	hw.ceremony.Challenge = base64.RawURLEncoding.EncodeToString(regOpt.Creation.Challenge)
	flags := protocol.FlagUserPresent | protocol.FlagUserVerified
	if _, err := env.Ceremonies.FinishRegistration(bound, enrScope, env.ProfileID, hw.makeResponse(t, &env.attester, "packed", env.origin, flags)); err != nil {
		t.Fatalf("duplicate JSON burned open registration attempt: %v", err)
	}
	posOpt, err := env.Ceremonies.Begin(bound, enrScope, EnrollmentPrimary, EnrollmentPossess)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Ceremonies.FinishAssertion(bound, enrScope, EnrollmentPossess, dupBody); !errors.Is(err, ErrDenied) {
		t.Fatalf("duplicate JSON key in FinishAssertion not denied: %v", err)
	}
	hw.ceremony.Challenge = base64.RawURLEncoding.EncodeToString(posOpt.Assertion.Challenge)
	hw.counter++
	if err := env.Ceremonies.FinishAssertion(bound, enrScope, EnrollmentPossess, hw.makeResponse(t, nil, "", env.origin, flags)); err != nil {
		t.Fatalf("duplicate JSON burned open possession attempt: %v", err)
	}
}

func TestCompleteConsumerRecoveryAndTotalLossDenial(t *testing.T) {
	env := NewCloseoutEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	passHash, err := password.Hash("Correct-Horse-Battery-99!")
	if err != nil {
		t.Fatal(err)
	}

	pendingID := uuid.New()
	pendingEmail := "pending-gov@fixture.invalid"
	enrollmentExec(ctx, t, env.Owner, `INSERT INTO public.users(id,email,password_hash,status) VALUES ($1,$2,$3,'active')`, pendingID, pendingEmail, passHash)
	enrollmentExec(ctx, t, env.Owner, `INSERT INTO privileged_auth.enrollment_designation VALUES ($1,'support')`, pendingID)
	sealedPending, err := contactproof.Seal(ctx, env.Cipher, pendingID, contactproof.Email, pendingEmail, contactproof.EmailLink, env.now, contactproof.OriginRegistration)
	if err != nil {
		t.Fatal(err)
	}
	enrollmentExec(ctx, t, env.Owner, `INSERT INTO public.contact_verification_evidence(user_id,channel,evidence_encrypted) VALUES ($1,'email',$2)`, pendingID, sealedPending)
	var pendingVer int64
	if err := env.Owner.QueryRow(ctx, `SELECT auth_version FROM public.users WHERE id=$1`, pendingID).Scan(&pendingVer); err != nil {
		t.Fatal(err)
	}
	if _, err := AuthorizeEnrollment(ctx, session.PrimaryDB{Pool: env.Operator}, env.Cipher, EnrollmentScope{Operation: uuid.New(), Account: pendingID}, "support", pendingVer); err != nil {
		t.Fatalf("pending AuthorizeEnrollment: %v", err)
	}

	activeOp := env.EnrollOperator(t, "dpo", "active-dpo-loss@fixture.invalid")
	totalLossOp := env.EnrollOperator(t, "dpo", "total-loss-dpo@fixture.invalid")
	postRemovalOp := env.EnrollOperator(t, "moderator", "post-removal-loss@fixture.invalid")

	for _, id := range []uuid.UUID{activeOp.Account, totalLossOp.Account, postRemovalOp.Account} {
		enrollmentExec(ctx, t, env.Owner, `UPDATE public.users SET password_hash=$2 WHERE id=$1`, id, passHash)
	}
	containDB := session.PrimaryDB{Pool: env.Containment}
	for _, op := range []*CloseoutOperator{totalLossOp, postRemovalOp} {
		if err := ContainHardware(ctx, containDB, uuid.New(), op.Account, op.PrimaryDevice); err != nil {
			t.Fatal(err)
		}
		if err := ContainHardware(ctx, containDB, uuid.New(), op.Account, op.BackupDevice); err != nil {
			t.Fatal(err)
		}
	}
	enrollmentExec(ctx, t, env.Owner, `DELETE FROM public.user_roles WHERE user_id=$1`, postRemovalOp.Account)

	q := db.New(env.Owner)
	recSvc, err := recovery.New(recovery.Config{HashPepper: bytes.Repeat([]byte{3}, 32)}, q, recovery.WithTransacter(env.Owner))
	if err != nil {
		t.Fatal(err)
	}
	txStore := &memRecoveryTxStore{items: map[string]recovery.TransactionSubject{}}
	flowSvc, err := recovery.NewFlowService(recSvc, q, txStore, time.Millisecond,
		func(_ context.Context, _ contactproof.EvidenceReader, user db.User) (string, error) {
			t.Fatalf("FlowService.Start must NEVER read contact evidence for privileged_governed user %s", user.ID)
			return "", nil
		})
	if err != nil {
		t.Fatal(err)
	}
	waSvc, err := webauthn.New(webauthn.Config{
		RPID: env.rpid, RPDisplayName: "Identity", RPOrigins: []string{env.origin},
		ChallengeTTL: 5 * time.Minute, MockChallengeKey: bytes.Repeat([]byte{5}, 32),
	}, q, q, &memWebAuthnStore{}, webauthn.WithTransacter(env.Owner))
	if err != nil {
		t.Fatal(err)
	}
	mfaSvc, err := mfa.New(mfa.Config{Issuer: "Identity"}, q, env.Cipher, mfa.WithTransacter(env.Owner))
	if err != nil {
		t.Fatal(err)
	}
	stepupSvc, err := stepup.New(stepup.Config{Issuer: env.origin}, &memStepUpKeys{}, q, waSvc, mfaSvc, &memReplayGuard{})
	if err != nil {
		t.Fatal(err)
	}
	loginSvc, err := login.New(login.Deps{
		Users: q, Pending: &memPendingStore{}, TOTP: mfaSvc, Replay: &memReplayGuard{},
		Accounts: session.NewDBAccountState(env.Owner), Limiter: allowAllLimiter{},
		Usernames: staticUsernameLookup{users: map[string]uuid.UUID{
			"pendinggov":  pendingID,
			"activedpo":   activeOp.Account,
			"totalloss":   totalLossOp.Account,
			"postremoval": postRemovalOp.Account,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	privSvc, err := privacy.New(privacy.Config{
		GracePeriod: 14 * 24 * time.Hour, ReclaimMaxAttempts: 5,
	}, q, env.Cipher, noopAuditRecorder{}, privacy.WithTransacter(env.Owner))
	if err != nil {
		t.Fatal(err)
	}

	governed := []struct {
		name  string
		id    uuid.UUID
		email string
		uname string
	}{
		{"pending_enrollment", pendingID, pendingEmail, "pendinggov"},
		{"active_privileged", activeOp.Account, activeOp.Email, "activedpo"},
		{"total_loss_contained", totalLossOp.Account, totalLossOp.Email, "totalloss"},
		{"post_role_removal_unresolved_loss", postRemovalOp.Account, postRemovalOp.Email, "postremoval"},
	}

	for _, tc := range governed {
		t.Run(tc.name, func(t *testing.T) {
			var authVer int64
			if err := env.Owner.QueryRow(ctx, `SELECT auth_version FROM public.users WHERE id=$1`, tc.id).Scan(&authVer); err != nil {
				t.Fatal(err)
			}
			// 1. Anonymous recovery Start binds only a decoy subject, never tc.id.
			if _, err := flowSvc.Start(ctx, tc.email); err != nil {
				t.Fatalf("FlowService.Start failed unexpectedly: %v", err)
			}
			for _, subj := range txStore.items {
				if subj.UserID == tc.id {
					t.Fatalf("FlowService.Start bound real governed user %s in recovery store", tc.id)
				}
			}
			// 2. Recovery code Status, Generate, VerifyWithVersion all denied.
			if _, err := recSvc.Status(ctx, tc.id); !errors.Is(err, recovery.ErrAccountNotActive) {
				t.Fatalf("recovery.Status allowed governed account: %v", err)
			}
			if _, err := recSvc.Generate(ctx, tc.id, authVer, "192.0.2.1"); !errors.Is(err, recovery.ErrAccountNotActive) {
				t.Fatalf("recovery.Generate allowed governed account: %v", err)
			}
			if _, err := recSvc.VerifyWithVersion(ctx, tc.id, "AAAA-BBBB", "192.0.2.1"); !errors.Is(err, recovery.ErrAccountNotActive) {
				t.Fatalf("recovery.VerifyWithVersion did not deny governed account: %v", err)
			}
			// 3. Consumer WebAuthn recovery registration, normal registration, and step-up denied.
			if _, err := waSvc.BeginRecoveryRegistration(ctx, tc.id, "sess-1"); !errors.Is(err, webauthn.ErrAccountNotActive) {
				t.Fatalf("webauthn.BeginRecoveryRegistration allowed governed account: %v", err)
			}
			if _, err := waSvc.BeginRegistration(ctx, tc.id, "sess-1", "key"); !errors.Is(err, webauthn.ErrAccountNotActive) {
				t.Fatalf("webauthn.BeginRegistration allowed governed account: %v", err)
			}
			if _, err := waSvc.BeginStepUp(ctx, tc.id, "sess-1"); !errors.Is(err, webauthn.ErrAccountNotActive) {
				t.Fatalf("webauthn.BeginStepUp allowed governed account: %v", err)
			}
			// 4. Ordinary password login denied.
			if _, err := loginSvc.Password(ctx, tc.uname, "Correct-Horse-Battery-99!", "", "192.0.2.1"); !errors.Is(err, login.ErrInvalidCredentials) {
				t.Fatalf("ordinary password login allowed governed account: %v", err)
			}
			// 5. Generic consumer step-up denied.
			if _, err := stepupSvc.Challenge(ctx, tc.id, "sess-1"); !errors.Is(err, stepup.ErrAccountNotActive) {
				t.Fatalf("consumer stepup allowed governed account: %v", err)
			}
			// 6. Consumer MFA self-service denied.
			if _, err := mfaSvc.GenerateSetup(ctx, session.Session{
				ID: "sess-1", UserID: tc.id.String(), Kind: session.KindAuthenticated, AuthVersion: authVer, AuthVersionSet: true,
			}, mfa.Authorization{}); err == nil {
				t.Fatalf("consumer MFA setup allowed governed account")
			}
			// 7. Consumer GDPR self-deletion denied.
			if _, err := privSvc.RequestDeletion(ctx, tc.id, authVer, "192.0.2.1"); !errors.Is(err, privacy.ErrStaleAuthority) {
				t.Fatalf("consumer RequestDeletion allowed governed account: %v", err)
			}
		})
	}

	// Verify hardware login and replacement are both denied on total-loss accounts.
	jkt := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	bound := dpop.WithProof(ctx, &dpop.Proof{JKT: jkt, JTI: uuid.NewString()})
	for _, op := range []*CloseoutOperator{totalLossOp, postRemovalOp} {
		if _, err := env.Hardware.Begin(bound, op.Account, op.PrimaryDevice); !errors.Is(err, ErrDenied) {
			t.Fatalf("contained primary device login not denied: %v", err)
		}
		if _, err := env.Hardware.Begin(bound, op.Account, op.BackupDevice); !errors.Is(err, ErrDenied) {
			t.Fatalf("contained backup device login not denied: %v", err)
		}
		if _, err := env.Ceremonies.BeginReplacement(bound, EnrollmentScope{Operation: uuid.New(), Account: op.Account}, op.PrimaryDevice); !errors.Is(err, ErrDenied) {
			t.Fatalf("replacement permitted after total hardware loss: %v", err)
		}
	}
}

func assertContainmentSerializesProofs(ctx context.Context, t *testing.T, env *CloseoutEnv, jkt string, containmentFirst bool) {
	t.Helper()
	mod := env.EnrollOperator(t, "moderator", "race-"+uuid.NewString()+"@fixture.invalid")
	target := uuid.New()
	enrollmentExec(ctx, t, env.Owner, `INSERT INTO public.users(id,email,status) VALUES ($1,$2,'active')`, target, target.String()+"@fixture.invalid")
	var originalVersion, originalEpoch int64
	if err := env.Owner.QueryRow(ctx, `SELECT auth_version,auth_epoch FROM public.users WHERE id=$1`, mod.Account).
		Scan(&originalVersion, &originalEpoch); err != nil {
		t.Fatal(err)
	}

	bound := dpop.WithProof(audit.WithSecurityIntentSubject(ctx, env.AuditLane), &dpop.Proof{JKT: jkt, JTI: uuid.NewString()})
	loginOpt, err := env.Hardware.Begin(bound, mod.Account, mod.PrimaryDevice)
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := env.Hardware.Finish(bound, mod.Account, loginOpt.Attempt, mod.SignPrimary(loginOpt.Assertion.Challenge), session.Metadata{})
	if err != nil {
		t.Fatal(err)
	}

	proofs := make([]uuid.UUID, 6)
	scope := ActionScope{Purpose: ActionUserStatusWrite, Target: target}
	for i := range proofs {
		opt, err := env.Hardware.BeginActionProof(bound, mod.Account, delivery.SID, delivery.Cookie, scope)
		if err != nil {
			t.Fatal(err)
		}
		if err := env.Hardware.FinishActionProof(bound, mod.Account, delivery.SID, opt.Attempt, delivery.Cookie, mod.SignPrimary(opt.Assertion.Challenge), scope); err != nil {
			t.Fatal(err)
		}
		proofs[i] = opt.Attempt
	}

	containmentID := uuid.New()
	admin := session.PrimaryDB{Pool: env.Admin}
	containment := session.PrimaryDB{Pool: env.Containment}
	consume := func(ctx context.Context, tx pgx.Tx, proof uuid.UUID) error {
		return env.Hardware.ConsumeActionProofTx(ctx, tx, mod.Account, delivery.SID, proof, delivery.Cookie, scope)
	}
	runConsume := func(proof uuid.UUID) error {
		return admin.Transaction(bound, func(ctx context.Context, tx pgx.Tx) error {
			return consume(ctx, tx, proof)
		})
	}
	runContainment := func() error {
		return ContainHardware(ctx, containment, containmentID, mod.Account, mod.PrimaryDevice)
	}

	// Stage the first real SQL decision in its restricted transaction so the
	// other decision must wait on its locks. Release it only after PostgreSQL
	// reports the blocking relationship.
	first, second := env.Admin, env.Containment
	applyFirst := func(tx pgx.Tx) error { return consume(bound, tx, proofs[0]) }
	applySecond := runContainment
	var expectedSecond error
	expectedConsumed := 1
	if containmentFirst {
		first, second = second, first
		applyFirst = func(tx pgx.Tx) error {
			ok, err := db.New(tx).ContainPrivilegedHardware(ctx, db.ContainPrivilegedHardwareParams{
				OperationID: containmentID, Account: mod.Account, Device: mod.PrimaryDevice,
			})
			if err == nil && !ok {
				return ErrDenied
			}
			return err
		}
		applySecond = func() error { return runConsume(proofs[0]) }
		expectedSecond = ErrDenied
		expectedConsumed = 0
	}
	tx, err := first.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	var blocker int32
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&blocker); err != nil {
		t.Fatal(err)
	}
	if err := applyFirst(tx); err != nil {
		t.Fatalf("stage first decision: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- applySecond() }()
	observe, stop := context.WithTimeout(ctx, 160*time.Millisecond)
	defer stop()
	waitForAuthorityWaiters(observe, t, env.Owner, blocker, 1, second.Config().ConnConfig.User)
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit first decision: %v", err)
	}
	if err := <-done; !errors.Is(err, expectedSecond) {
		t.Fatalf("second decision returned %v, want %v", err, expectedSecond)
	}

	// Every original proof remains fenced after containment, including the
	// already-spent proof in the consume-first order.
	for _, proof := range proofs {
		if err := runConsume(proof); !errors.Is(err, ErrDenied) {
			t.Fatalf("post-containment proof use returned %v, want denial", err)
		}
	}
	var total, consumed, firstConsumed, outsideRevocation int
	if err := env.Owner.QueryRow(ctx, `SELECT count(*),count(r.consumed),
		count(r.consumed) FILTER (WHERE r.attempt=$5),
		count(r.consumed) FILTER (WHERE h.revoked_at IS NULL OR r.consumed>=h.revoked_at)
		FROM privileged_auth.reauthentication r
		JOIN privileged_auth.hardware h ON h.id=$4
		WHERE r.attempt=ANY($1::uuid[]) AND r.sid=$2 AND r.target=$3
		  AND r.purpose='admin.users.status.write' AND r.verified IS NOT NULL`,
		proofs, delivery.SID, target, mod.PrimaryDevice, proofs[0]).
		Scan(&total, &consumed, &firstConsumed, &outsideRevocation); err != nil ||
		total != len(proofs) || consumed != expectedConsumed || firstConsumed != expectedConsumed || outsideRevocation != 0 {
		t.Fatalf("committed proof inventory: total=%d consumed=%d ordered=%d after revocation=%d err=%v",
			total, consumed, firstConsumed, outsideRevocation, err)
	}
	var committed bool
	if err := env.Owner.QueryRow(ctx, `SELECT EXISTS (
		SELECT FROM public.users u
		JOIN privileged_auth.hardware h ON h.account=u.id AND h.id=$2
		JOIN privileged_auth.hardware backup ON backup.account=u.id AND backup.id=$3
		JOIN privileged_auth.containment_receipt r ON r.account=u.id AND r.device=h.id AND r.operation=$4
		JOIN public.event_outbox e ON e.id=r.operation AND e.admin_action
		WHERE u.id=$1 AND u.auth_version=$5 AND u.auth_epoch>$6
		  AND h.revoked_at=r.committed_at AND backup.revoked_at IS NULL
		  AND e.payload::json->>'event_type'='admin.privileged.hardware.revoked'
		  AND e.payload::json->>'subject_id'=u.id::text
		  AND e.payload::json->>'action_status'='success')`,
		mod.Account, mod.PrimaryDevice, mod.BackupDevice, containmentID, originalVersion+1, originalEpoch).
		Scan(&committed); err != nil || !committed {
		t.Fatalf("containment did not commit revocation, authority fences, receipt and audit together: %v", err)
	}
	if _, err := env.Hardware.Begin(bound, mod.Account, mod.PrimaryDevice); !errors.Is(err, ErrDenied) {
		t.Fatalf("contained primary device still accepted login: %v", err)
	}
	if err := env.Hardware.Primary.Transaction(bound, func(ctx context.Context, tx pgx.Tx) error {
		return env.Hardware.AuthorizeParentTx(ctx, tx, mod.Account, delivery.SID, delivery.Cookie)
	}); !errors.Is(err, ErrDenied) {
		t.Fatalf("contained parent still authorized: %v", err)
	}
}

func TestPrivilegedConcurrencyDependencyLossAndUncertainCommit(t *testing.T) {
	env := NewCloseoutEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	jkt := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{13}, 32))
	t.Run("consume-first", func(t *testing.T) {
		assertContainmentSerializesProofs(ctx, t, env, jkt, false)
	})
	t.Run("containment-first", func(t *testing.T) {
		assertContainmentSerializesProofs(ctx, t, env, jkt, true)
	})

	// 2. Uncertain commit outcome via fixturefault on HardwareLogin.Finish:
	//    complete_login_v1 commits in PostgreSQL, the connection drops the
	//    COMMIT acknowledgement, and Finish fails without fabricating success.
	//    Note: HardwareLogin.Finish performs two commits (reserve + complete),
	//    so we test dropped commit reply directly on the second commit by running
	//    Begin on the normal pool, then arming CommitPool on a fresh login whose
	//    reserve uses a normal connection? Even cleaner: CommitPool drops the
	//    very next COMMIT (reserve_login_v1 on Finish, or CommitReplacement which
	//    performs a SINGLE commit)! Let's test BOTH: dropped COMMIT on
	//    CommitReplacement (single-tx commit -> delivers commit, drops reply,
	//    ConfirmReplacement reconciles committed=true!) AND undelivered COMMIT on
	//    CommitReplacement (deliver=false -> ConfirmReplacement reconciles committed=false!).
	mod2 := env.EnrollOperator(t, "moderator", "fault-commit-mod@fixture.invalid")
	bound2 := dpop.WithProof(audit.WithSecurityIntentSubject(ctx, env.AuditLane), &dpop.Proof{JKT: jkt, JTI: uuid.NewString()})
	if err := ContainHardware(ctx, session.PrimaryDB{Pool: env.Containment}, uuid.New(), mod2.Account, mod2.BackupDevice); err != nil {
		t.Fatal(err)
	}
	repScope := EnrollmentScope{Operation: uuid.New(), Account: mod2.Account}
	repOpt, err := env.Ceremonies.BeginReplacement(bound2, repScope, mod2.PrimaryDevice)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Ceremonies.FinishAssertion(bound2, repScope, ReplacementSurvivor, mod2.SignPrimary(repOpt.Assertion.Challenge)); err != nil {
		t.Fatal(err)
	}
	regOpt, err := env.Ceremonies.Begin(bound2, repScope, EnrollmentBackup, EnrollmentRegister)
	if err != nil {
		t.Fatal(err)
	}
	newBackup := newWebAuthnFixture(t, env.now)
	newBackup.id, newBackup.handle = env.profile.AAGUID, mod2.Account[:]
	newBackup.ceremony.RPID, newBackup.ceremony.Origin = env.rpid, env.origin
	newBackup.credential = append([]byte("repl-"), mod2.Account[:8]...)
	newBackup.ceremony.Challenge = base64.RawURLEncoding.EncodeToString(regOpt.Creation.Challenge)
	flags := protocol.FlagUserPresent | protocol.FlagUserVerified
	newDevID, err := env.Ceremonies.FinishRegistration(bound2, repScope, env.ProfileID, newBackup.makeResponse(t, &env.attester, "packed", env.origin, flags))
	if err != nil {
		t.Fatal(err)
	}
	posOpt, err := env.Ceremonies.Begin(bound2, repScope, EnrollmentBackup, EnrollmentPossess)
	if err != nil {
		t.Fatal(err)
	}
	newBackup.ceremony.Challenge = base64.RawURLEncoding.EncodeToString(posOpt.Assertion.Challenge)
	newBackup.counter++
	if err := env.Ceremonies.FinishAssertion(bound2, repScope, EnrollmentPossess, newBackup.makeResponse(t, nil, "", env.origin, flags)); err != nil {
		t.Fatal(err)
	}
	if err := ApproveReplacement(ctx, session.PrimaryDB{Pool: env.Witness}, repScope, WitnessedDevice{
		Device: newDevID, Asset: uuid.New(), Custody: uuid.New(), Dependencies: []uuid.UUID{uuid.New()},
	}); err != nil {
		t.Fatal(err)
	}
	// Undelivered COMMIT (deliver=false): fails closed, receipt reports committed=false!
	undeliveredPool, undeliveredFired, err := fixturefault.CommitPool(ctx, env.Ceremony, false)
	if err != nil {
		t.Fatal(err)
	}
	defer undeliveredPool.Close()
	undeliveredCerem := env.Ceremonies
	undeliveredCerem.Primary = session.PrimaryDB{Pool: undeliveredPool}
	if err := undeliveredCerem.CommitReplacement(bound2, repScope); err == nil || !undeliveredFired() {
		t.Fatalf("undelivered CommitReplacement did not fail cleanly: err=%v fired=%v", err, undeliveredFired())
	}
	if committed, err := env.Ceremonies.ConfirmReplacement(bound2, repScope); err != nil || committed {
		t.Fatalf("ConfirmReplacement reported committed after undelivered COMMIT: committed=%v err=%v", committed, err)
	}
	// Delivered COMMIT with dropped reply (deliver=true): fails without fabricating
	// success, and read-only ConfirmReplacement reconciles committed=true!
	deliveredPool, deliveredFired, err := fixturefault.CommitPool(ctx, env.Ceremony, true)
	if err != nil {
		t.Fatal(err)
	}
	defer deliveredPool.Close()
	deliveredCerem := env.Ceremonies
	deliveredCerem.Primary = session.PrimaryDB{Pool: deliveredPool}
	if err := deliveredCerem.CommitReplacement(bound2, repScope); err == nil || !deliveredFired() {
		t.Fatalf("dropped-reply CommitReplacement fabricated success: err=%v fired=%v", err, deliveredFired())
	}
	committed, err := env.Ceremonies.ConfirmReplacement(bound2, repScope)
	if err != nil || !committed {
		t.Fatalf("ConfirmReplacement failed to reconcile committed replacement: committed=%v err=%v", committed, err)
	}
	if err := env.Ceremonies.CommitReplacement(bound2, repScope); !errors.Is(err, ErrDenied) {
		t.Fatalf("duplicate CommitReplacement was not denied: %v", err)
	}
}

type memRecoveryTxStore struct {
	mu    sync.Mutex
	items map[string]recovery.TransactionSubject
}

func (m *memRecoveryTxStore) Save(_ context.Context, tokenHash string, subject recovery.TransactionSubject, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[tokenHash] = subject
	return nil
}

func (m *memRecoveryTxStore) Take(_ context.Context, tokenHash string) (recovery.TransactionSubject, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	subj, ok := m.items[tokenHash]
	if !ok {
		return recovery.TransactionSubject{}, recovery.ErrInvalidCode
	}
	delete(m.items, tokenHash)
	return subj, nil
}

type memWebAuthnStore struct{}

func (*memWebAuthnStore) Save(context.Context, string, webauthn.PendingChallenge) error { return nil }
func (*memWebAuthnStore) Take(context.Context, string, webauthn.ChallengeBinding) (webauthn.PendingChallenge, error) {
	return webauthn.PendingChallenge{}, webauthn.ErrChallengeNotFound
}

type memStepUpKeys struct{}

func (*memStepUpKeys) ActiveSigner() *keys.SigningKey          { return nil }
func (*memStepUpKeys) VerificationKey(string) *keys.SigningKey { return nil }

type memReplayGuard struct{}

func (*memReplayGuard) Remember(context.Context, string, time.Time) (bool, error) { return true, nil }

type memPendingStore struct{}

func (*memPendingStore) Create(context.Context, string, login.Pending) error { return nil }
func (*memPendingStore) Claim(context.Context, string, string, string) (login.Pending, error) {
	return login.Pending{}, login.ErrChallengeExpired
}
func (*memPendingStore) Release(context.Context, string, string) error { return nil }
func (*memPendingStore) Consume(context.Context, string, string) error { return nil }

type allowAllLimiter struct{}

func (allowAllLimiter) Allow(context.Context, string, int, time.Duration) (bool, error) {
	return true, nil
}

type staticUsernameLookup struct {
	users map[string]uuid.UUID
}

func (s staticUsernameLookup) Lookup(_ context.Context, canonical string) (uuid.UUID, error) {
	id, ok := s.users[canonical]
	if !ok {
		return uuid.Nil, username.ErrNotFound
	}
	return id, nil
}

func (staticUsernameLookup) NormalizeLookup(string) (username.Value, error) {
	return username.Value{}, nil
}

type noopAuditRecorder struct{}

func (noopAuditRecorder) Record(context.Context, audit.Event) error { return nil }
