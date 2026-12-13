//go:build integration

package privileged

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/adminaction"
	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/envelope"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/kms"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/dbprivilege"
	"github.com/hatefsystems/identity/apps/identity-api/internal/legalpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa/totp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/migrate"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification/securitynotice"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
	"github.com/hatefsystems/identity/apps/identity-api/internal/rbac"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func enrollmentExec(ctx context.Context, t *testing.T, db *pgxpool.Pool, statement string, args ...any) {
	t.Helper()
	if _, err := db.Exec(ctx, statement, args...); err != nil {
		t.Fatal(err)
	}
}

func enrollmentDatabase(ctx context.Context, t *testing.T) *pgxpool.Pool {
	t.Helper()
	if os.Getenv("DATABASE_URL") == "" {
		t.Fatal("enrollment integration requires the owned-service harness")
	}
	control, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		t.Fatal("invalid owned database configuration")
	}
	t.Cleanup(control.Close)
	if control.Config().ConnConfig.Host != "127.0.0.1" ||
		!strings.HasPrefix(control.Config().ConnConfig.Database, "portal_browser_") {
		t.Fatal("enrollment integration requires a disposable local postgres instance")
	}
	var cluster string
	if err := control.QueryRow(ctx, "SHOW cluster_name").Scan(&cluster); err != nil || cluster != "identity-acceptance" {
		t.Fatal("cannot verify the owned integration database")
	}
	name := "enrollment_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	identifier := pgx.Identifier{name}.Sanitize()
	enrollmentExec(ctx, t, control, "CREATE DATABASE "+identifier+" TEMPLATE template0")
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := control.Exec(cleanup, "DROP DATABASE "+identifier); err != nil {
			t.Error(err)
		}
	})
	config := control.Config()
	config.ConnConfig.Database = name
	driver := stdlib.OpenDB(*config.ConnConfig)
	if err := migrate.Up(ctx, driver); err != nil {
		_ = driver.Close()
		t.Fatal(err)
	}
	if err := driver.Close(); err != nil {
		t.Fatal(err)
	}
	owner, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	return owner
}

func enrollmentLogin(ctx context.Context, t *testing.T, owner *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	login := "enrollment_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	role := pgx.Identifier{login}.Sanitize()
	password := rand.Text()
	enrollmentExec(ctx, t, owner, "CREATE ROLE "+role+
		" LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '"+password+"'")
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := owner.Exec(cleanup, "DROP OWNED BY "+role+"; DROP ROLE "+role); err != nil {
			t.Error(err)
		}
	})
	config := owner.Config()
	config.ConnConfig.User, config.ConnConfig.Password = login, password
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var restricted bool
	if err := pool.QueryRow(ctx, `SELECT session_user=current_user AND session_user=$1 AND EXISTS (
		SELECT FROM pg_roles WHERE rolname=session_user AND rolcanlogin AND NOT rolsuper AND NOT rolinherit
			AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication AND NOT rolbypassrls)
		AND NOT EXISTS(SELECT FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member WHERE r.rolname=session_user)`,
		login).Scan(&restricted); err != nil || !restricted {
		t.Fatal("fixture role is not physically authenticated and restricted")
	}
	return pool
}

func installEnrollmentPolicy(ctx context.Context, t *testing.T, owner *pgxpool.Pool, cipher *envelope.Encryptor, actor uuid.UUID, workload, lane string) {
	t.Helper()
	a, err := adminaction.New(owner, cipher, lane, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	op, err := a.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = op.Rollback(ctx) }()
	op.Event = audit.Event{ActorID: actor, ActorSPIFFEID: workload}
	policy := legalpolicy.Policy{ID: uuid.New(), ApprovalReference: "enrollment-fixture", Fixture: true,
		ContextRetentionSeconds: 3600, ReleasedHoldRetentionSeconds: 3600,
		ContextClock: legalpolicy.ClockCreatedAt, ReleasedHoldClock: legalpolicy.ClockReleasedAt,
		HoldTombstoneFields: legalpolicy.HoldTombstoneFields(), HoldTombstoneLifetime: legalpolicy.LifetimeNoExpiry,
		LegacyInventoryReference: "enrollment-fixture"}
	if err := legalpolicy.Install(ctx, op, policy, "test"); err != nil {
		t.Fatal(err)
	}
	if err := op.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// ExerciseDisposableLifecycle drives the SQL lifecycle and transfers the HTTP probe a signed fixture.
func ExerciseDisposableLifecycle(t *testing.T, httpProbe func(*testing.T, HardwareLogin, contactproof.Cipher, *pgxpool.Pool, *pgxpool.Pool, uuid.UUID, uuid.UUID, uuid.UUID, int64, string, func([]byte) []byte)) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	owner := enrollmentDatabase(ctx, t)
	operator, witness, ceremony := enrollmentLogin(ctx, t, owner), enrollmentLogin(ctx, t, owner), enrollmentLogin(ctx, t, owner)
	sessionLogin := enrollmentLogin(ctx, t, owner)
	loginName := func(pool *pgxpool.Pool) string { return pool.Config().ConnConfig.User }
	grants, err := os.ReadFile("../../db/roles/privileged_enrollment.sql")
	if err != nil {
		t.Fatal(err)
	}
	enrollmentExec(ctx, t, owner, strings.NewReplacer(
		`:"operator_login"`, pgx.Identifier{loginName(operator)}.Sanitize(),
		`:"verifier_login"`, pgx.Identifier{loginName(witness)}.Sanitize(),
		`:"ceremony_login"`, pgx.Identifier{loginName(ceremony)}.Sanitize(),
		`:"session_login"`, pgx.Identifier{loginName(sessionLogin)}.Sanitize(),
	).Replace(string(grants)))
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
	for _, pool := range []*pgxpool.Pool{operator, witness, ceremony, sessionLogin} {
		var tableAccess bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_class c
			JOIN pg_namespace n ON n.oid=c.relnamespace
			WHERE n.nspname='privileged_auth' AND c.relkind='r' AND
			has_table_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'))`).Scan(&tableAccess); err != nil || tableAccess {
			t.Fatal("enrollment role has direct writes or reads to the evidence tables")
		}
	}

	const lane, workload = "identity.audit.enrollment", "spiffe://identity.test/operator/enrollment"
	const email, role = "enrolled@fixture.invalid", "moderator"
	actor, verifier := uuid.New(), uuid.New()
	provider, err := kms.NewMockProvider(bytes.Repeat([]byte{9}, kms.KEKSize), 1)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := envelope.New(provider)
	if err != nil {
		t.Fatal(err)
	}
	installEnrollmentPolicy(ctx, t, owner, cipher, actor, workload, lane)
	enrollmentExec(ctx, t, owner, `INSERT INTO public.operator_role_notice_binding(login, actor_id, actor_spiffe_id, audit_subject)
		VALUES ($1,$2,$3,$4)`, loginName(operator), actor, workload, lane)
	enrollmentExec(ctx, t, owner, `INSERT INTO public.security_notice_policies(revision,admit_new) VALUES (1,true)`)
	enrollmentExec(ctx, t, owner, `INSERT INTO privileged_auth.enrollment_verifier(login,actor) VALUES ($1,$2)`, loginName(witness), verifier)

	scope := EnrollmentScope{Operation: uuid.New(), Account: uuid.New()}
	enrollmentExec(ctx, t, owner, `INSERT INTO public.users(id,email,status) VALUES ($1,$2,'active')`, scope.Account, email)
	enrollmentExec(ctx, t, owner, `INSERT INTO privileged_auth.enrollment_designation VALUES ($1,$2)`, scope.Account, role)
	now := time.Now().UTC()
	sealed, err := contactproof.Seal(ctx, cipher, scope.Account, contactproof.Email, email, contactproof.EmailLink, now, contactproof.OriginRegistration)
	if err != nil {
		t.Fatal(err)
	}
	enrollmentExec(ctx, t, owner, `INSERT INTO public.contact_verification_evidence(user_id,channel,evidence_encrypted) VALUES ($1,'email',$2)`, scope.Account, sealed)

	var version int64
	if err := owner.QueryRow(ctx, "SELECT auth_version FROM public.users WHERE id=$1", scope.Account).Scan(&version); err != nil {
		t.Fatal(err)
	}
	operatorDB := session.PrimaryDB{Pool: operator}
	token, err := AuthorizeEnrollment(ctx, operatorDB, cipher, scope, role, version)
	if err != nil {
		t.Fatal(err)
	}

	metadataSigner, attester := newCertificateFixture(t, now), newCertificateFixture(t, now)
	primary, backup := newWebAuthnFixture(t, now), newWebAuthnFixture(t, now)
	primary.handle, backup.handle = scope.Account[:], scope.Account[:]
	backup.id, backup.credential = primary.id, []byte("fixture-backup")
	profileID := uuid.New()
	profile := Profile{
		AAGUID: primary.id, Format: "packed", Root: sha256.Sum256(attester.root.Raw), PackedBatch: sha256.Sum256(attester.leaf.Raw),
		Firmware: 1, RequiredStatus: "FIDO_CERTIFIED_L2", StatementAlgorithm: webauthncose.AlgES256,
		CertificateAlgorithms: []x509.SignatureAlgorithm{x509.ECDSAWithSHA256},
	}
	metadata := signMetadata(t, metadataSigner, now, metadataEntry(primary.id, attester.root))
	snapshot, err := verifyMetadata(metadata, metadataSigner.root, []*x509.RevocationList{metadataSigner.issue(t, 1, false)}, now)
	if err != nil {
		t.Fatal(err)
	}
	enrollmentExec(ctx, t, owner, `SELECT privileged_auth.publish_metadata_v1($1,$2,$3,$4,$5)`,
		snapshot.number, snapshot.digest[:], snapshot.validated, snapshot.nextUpdate, snapshot.validUntil)
	enrollmentExec(ctx, t, owner, `INSERT INTO privileged_auth.profile
		(id,aaguid,format,attestation_root,attestation_batch,firmware,approved_revision)
		VALUES ($1,$2,'packed',$3,$4,1,sha256('synthetic-enrollment-approval'))`, profileID, profile.AAGUID, profile.Root[:], profile.PackedBatch[:])
	ceremonies := EnrollmentCeremonies{Primary: session.PrimaryDB{Pool: ceremony}, RPID: primary.ceremony.RPID, Origin: primary.ceremony.Origin,
		RPDisplayName: "Fixture", Trust: func(context.Context) (EnrollmentTrust, error) {
			return EnrollmentTrust{Snapshot: snapshot, Profiles: map[uuid.UUID]Profile{profileID: profile},
				CRLs: []*x509.RevocationList{attester.issue(t, 1, false)}}, nil
		},
	}
	jkt := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	browser := dpop.WithProof(ctx, &dpop.Proof{JKT: jkt})
	if err := ceremonies.Redeem(browser, scope, token); err != nil {
		t.Fatal(err)
	}
	if err := ceremonies.Redeem(browser, scope, token); !errors.Is(err, ErrDenied) {
		t.Fatal("redeemed invitation remained usable")
	}
	otherBrowser := dpop.WithProof(ctx, &dpop.Proof{JKT: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))})
	if _, err := ceremonies.Begin(otherBrowser, scope, EnrollmentPrimary, EnrollmentRegister); !errors.Is(err, ErrDenied) {
		t.Fatal("operation used a different browser key")
	}

	flags := protocol.FlagUserPresent | protocol.FlagUserVerified
	setOptions := func(device *webauthnFixture, challenge []byte) {
		device.ceremony.Challenge = base64.RawURLEncoding.EncodeToString(challenge)
	}
	performAssertion := func(scope EnrollmentScope, device *webauthnFixture, slot EnrollmentSlot, purpose EnrollmentPurpose) {
		t.Helper()
		options, err := ceremonies.Begin(browser, scope, slot, purpose)
		if err != nil || options.Assertion == nil {
			t.Fatalf("begin %s: %v", purpose, err)
		}
		setOptions(device, options.Assertion.Challenge)
		device.counter++
		body := device.makeResponse(t, nil, "", device.ceremony.Origin, flags)
		if err := ceremonies.FinishAssertion(browser, scope, purpose, body); err != nil {
			t.Fatalf("finish %s: %v", purpose, err)
		}
	}
	stage := func(scope EnrollmentScope, device *webauthnFixture, slot EnrollmentSlot) WitnessedDevice {
		t.Helper()
		creation, err := ceremonies.Begin(browser, scope, slot, EnrollmentRegister)
		if err != nil || creation.Creation == nil {
			t.Fatalf("begin registration: %v", err)
		}
		setOptions(device, creation.Creation.Challenge)
		body := device.makeResponse(t, &attester, "packed", device.ceremony.Origin, flags)
		reference, err := ceremonies.FinishRegistration(browser, scope, profileID, body)
		if err != nil {
			t.Fatalf("finish registration: %v", err)
		}
		performAssertion(scope, device, slot, EnrollmentPossess)
		return WitnessedDevice{Device: reference, Asset: uuid.New(), Custody: uuid.New(), Dependencies: []uuid.UUID{uuid.New()}}
	}
	first, second := stage(scope, &primary, EnrollmentPrimary), stage(scope, &backup, EnrollmentBackup)
	actions, err := adminaction.New(operator, cipher, lane, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	notices := rbac.OperatorNotices{Primary: operator, Writer: securitynotice.Writer{PolicyRevision: 1, AuditSubject: lane, ContactKey: cipher}}
	admit := func() error {
		return notices.AdmitEnrollment(ctx, actions, actor, workload, scope.Account, role, "test", scope.Operation, accountpolicy.Policy{})
	}
	if !errors.Is(admit(), rbac.ErrForbidden) {
		t.Fatal("pending enrollment performed role admission")
	}
	if err := ApproveEnrollment(ctx, session.PrimaryDB{Pool: witness}, scope, first, second); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(admit(), rbac.ErrForbidden) {
		t.Fatal("approval without fresh assertions performed role admission")
	}
	performAssertion(scope, &primary, EnrollmentPrimary, EnrollmentGrant)
	performAssertion(scope, &backup, EnrollmentBackup, EnrollmentGrant)

	results := make(chan error, 2)
	for range 2 {
		go func() { results <- admit() }()
	}
	accepted := 0
	for range 2 {
		if err := <-results; err == nil {
			accepted++
		} else if !errors.Is(err, rbac.ErrForbidden) {
			t.Fatal(err)
		}
	}
	if accepted != 1 {
		t.Fatalf("expected one committed role grant, got %d", accepted)
	}
	var committed bool
	if err := owner.QueryRow(ctx, `SELECT EXISTS (
		SELECT FROM privileged_auth.enrollment e
		JOIN public.users u ON u.id=e.account AND u.auth_version=e.version+1 AND u.privileged_governed
		JOIN public.user_roles r ON r.user_id=u.id AND r.role_id=e.role_id
		JOIN privileged_auth.pair p ON p.account=u.id AND p.generation=1 AND p.ended_at IS NULL
			AND p.primary_device=$2 AND p.backup_device=$3 AND p.witness=$4 AND p.operator=$5
		JOIN public.event_outbox a ON a.id=e.grant_event AND a.security_change
		JOIN public.security_notices n ON n.source_event_id=a.id AND n.kind='role_granted'
		WHERE e.operation=$1 AND e.consumed IS NOT NULL
	) AND NOT EXISTS (SELECT FROM session_auth.browser_session WHERE account=$6)`,
		scope.Operation, first.Device, second.Device, verifier, actor, scope.Account).Scan(&committed); err != nil || !committed {
		t.Fatalf("enrollment, pair, role, fence, audit and notice were not committed together: %v", err)
	}
	sessionGrants, err := os.ReadFile("../../db/roles/session.sql")
	if err != nil {
		t.Fatal(err)
	}
	enrollmentExec(ctx, t, owner, strings.NewReplacer(
		`:"api_role"`, pgx.Identifier{loginName(sessionLogin)}.Sanitize(),
		`:"cleanup_role"`, pgx.Identifier{loginName(enrollmentLogin(ctx, t, owner))}.Sanitize(),
	).Replace(string(sessionGrants)))
	enrollmentExec(ctx, t, owner, `INSERT INTO public.security_intent_access(role_name,subject,capability) VALUES($1,$2,'enqueue')`, loginName(sessionLogin), lane)
	if err := dbprivilege.Check(ctx, sessionLogin, session.PrivilegedSessionRoleContract()); err != nil {
		t.Fatalf("effective privileged session grant check: %v", err)
	}

	l := HardwareLogin{Primary: session.PrimaryDB{Pool: sessionLogin}, RPID: ceremonies.RPID, Origin: ceremonies.Origin,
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

	var parents []session.SQLDelivery
	for _, f := range []struct {
		device   uuid.UUID
		hardware *webauthnFixture
	}{{first.Device, &primary}, {second.Device, &backup}} {
		bound := dpop.WithProof(audit.WithSecurityIntentSubject(browser, lane), &dpop.Proof{JKT: jkt, JTI: uuid.NewString()})
		options, err := l.Begin(bound, scope.Account, f.device)
		if err != nil {
			t.Fatalf("begin hardware login: %v", err)
		}
		setOptions(f.hardware, options.Assertion.Challenge)
		f.hardware.counter++
		delivery, err := l.Finish(bound, scope.Account, options.Attempt,
			f.hardware.makeResponse(t, nil, "", f.hardware.ceremony.Origin, flags), session.Metadata{})
		if err != nil || delivery.Cookie == "" || delivery.Pending != "" {
			t.Fatalf("hardware login did not issue normal delivery: %v", err)
		}
		parents = append(parents, delivery)
		parent, err := l.Parent(bound, scope.Account, delivery.SID, delivery.Cookie)
		if err != nil || parent.Credential != sha256.Sum256(f.hardware.credential) ||
			!parent.AbsoluteUntil.Equal(parent.Authenticated.Add(24*time.Hour)) {
			t.Fatalf("privileged parent had incorrect original evidence: %v", err)
		}
		if _, err := l.Parent(otherBrowser, scope.Account, delivery.SID, delivery.Cookie); !errors.Is(err, ErrDenied) {
			t.Fatal("privileged cookie accepted a different browser key")
		}
		cookieDigest, err := session.CapabilityDigest(delivery.Cookie)
		if err != nil {
			t.Fatal(err)
		}
		err = l.Primary.Transaction(bound, func(ctx context.Context, tx pgx.Tx) error {
			_, err := session.ResolveNormalTx(ctx, tx, cookieDigest, uuid.Nil, uuid.Nil, nil, time.Time{})
			return err
		})
		if !errors.Is(err, session.ErrNoSession) {
			t.Fatal("ordinary parent lookup accepted privileged evidence")
		}
	}

	admin := enrollmentLogin(ctx, t, owner)
	adminGrants, err := os.ReadFile("../../db/roles/privileged_admin.sql")
	if err != nil {
		t.Fatal(err)
	}
	enrollmentExec(ctx, t, owner, strings.ReplaceAll(string(adminGrants), `:"admin_login"`, pgx.Identifier{loginName(admin)}.Sanitize()))
	if err := dbprivilege.Check(ctx, admin, session.PrivilegedAdminRoleContract()); err != nil {
		t.Fatalf("effective privileged admin grant check: %v", err)
	}
	target := uuid.New()
	var lifecycleVersion int64
	if err := owner.QueryRow(ctx, `INSERT INTO public.users(id,email,status) VALUES($1,'mod-target@fixture.invalid','active')
		RETURNING lifecycle_revision`, target).Scan(&lifecycleVersion); err != nil {
		t.Fatal(err)
	}

	httpProbe(t, l, cipher, owner, admin, scope.Account, first.Device, target, lifecycleVersion, lane, func(challenge []byte) []byte {
		setOptions(&primary, challenge)
		primary.counter++
		return primary.makeResponse(t, nil, "", primary.ceremony.Origin, flags)
	})

	var moderated bool
	if err := owner.QueryRow(ctx, `SELECT status='suspended' AND lifecycle_revision=$2+1
		AND EXISTS(SELECT FROM public.event_outbox e WHERE e.lifecycle_user_id=$1 AND e.lifecycle_revision=$2+1)
		AND EXISTS(SELECT FROM public.admin_action_contexts a JOIN public.event_outbox e ON e.id=a.action_id
			WHERE a.account_ref=$1 AND e.admin_action AND e.payload::json->>'event_type'='admin.user.status_changed')
		FROM public.users WHERE id=$1`, target, lifecycleVersion).Scan(&moderated); err != nil || !moderated {
		t.Fatalf("protected moderation failed to commit its revision and durable intents: %v", err)
	}

	authorizeReplacement := func(replacement EnrollmentScope) EnrollmentSlot {
		t.Helper()
		options, err := ceremonies.BeginReplacement(browser, replacement, first.Device)
		if err != nil {
			t.Fatalf("begin replacement: %v", err)
		}
		if _, err := ceremonies.Begin(browser, replacement, options.Slot, EnrollmentRegister); !errors.Is(err, ErrDenied) {
			t.Fatal("replacement registration began before the survivor proved possession")
		}
		setOptions(&primary, options.Assertion.Challenge)
		primary.counter++
		if err := ceremonies.FinishAssertion(browser, replacement, ReplacementSurvivor, primary.makeResponse(t, nil, "", primary.ceremony.Origin, flags)); err != nil {
			t.Fatalf("finish replacement authorization: %v", err)
		}
		return options.Slot
	}
	interrupted := EnrollmentScope{Operation: uuid.New(), Account: scope.Account}
	_ = authorizeReplacement(interrupted)
	if !errors.Is(ceremonies.CommitReplacement(browser, interrupted), ErrDenied) {
		t.Fatal("interrupted replacement changed the admitted pair")
	}
	if _, err := l.Parent(browser, scope.Account, parents[0].SID, parents[0].Cookie); err != nil {
		t.Fatalf("interrupted replacement invalidated the original pair: %v", err)
	}

	replacement := EnrollmentScope{Operation: uuid.New(), Account: scope.Account}
	slot := authorizeReplacement(replacement)
	next := newWebAuthnFixture(t, now)
	next.id, next.handle, next.credential = primary.id, scope.Account[:], []byte("fixture-new-backup")
	newWitness := stage(replacement, &next, slot)
	shared := newWitness
	shared.Dependencies = first.Dependencies
	witnessDB := session.PrimaryDB{Pool: witness}
	if !errors.Is(ApproveReplacement(ctx, witnessDB, replacement, shared), ErrDenied) {
		t.Fatal("dependent replacement device was approved")
	}
	if err := ApproveReplacement(ctx, witnessDB, replacement, newWitness); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Parent(browser, scope.Account, parents[0].SID, parents[0].Cookie); err != nil {
		t.Fatalf("planned replacement changed authority before commit: %v", err)
	}
	signIn := dpop.WithProof(audit.WithSecurityIntentSubject(browser, lane), &dpop.Proof{JKT: jkt, JTI: uuid.NewString()})
	beforeSwap, err := l.Begin(signIn, scope.Account, second.Device)
	if err != nil {
		t.Fatal(err)
	}
	setOptions(&backup, beforeSwap.Assertion.Challenge)
	backup.counter++
	proofBeforeSwap := backup.makeResponse(t, nil, "", backup.ceremony.Origin, flags)
	swapping, err := ceremony.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = swapping.Rollback(context.Background()) }()
	if err := pglock.LockSessionPolicy(ctx, swapping); err != nil {
		t.Fatal(err)
	}
	if err := pglock.LockAccount(ctx, swapping, scope.Account); err != nil {
		t.Fatal(err)
	}
	var blocker int32
	if err := swapping.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&blocker); err != nil {
		t.Fatal(err)
	}
	issueResult := make(chan error, 1)
	go func() {
		_, err := l.Finish(signIn, scope.Account, beforeSwap.Attempt, proofBeforeSwap, session.Metadata{})
		issueResult <- err
	}()
	go func() { results <- ceremonies.CommitReplacement(browser, replacement) }()
	observedCtx, cancelWait := context.WithTimeout(ctx, 175*time.Millisecond)
	defer cancelWait()
	waitForReplacementWaiters(observedCtx, t, owner, blocker, loginName(ceremony), loginName(sessionLogin))
	browserKey, err := session.DecodeThumbprint(jkt)
	if err != nil {
		t.Fatal(err)
	}
	if err := enrollmentDecision(ctx, swapping, `SELECT privileged_auth.commit_replacement_v1($1,$2,$3)`,
		replacement.Operation, replacement.Account, browserKey); err != nil {
		t.Fatal(err)
	}
	if err := swapping.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-results; !errors.Is(err, ErrDenied) {
		t.Fatalf("concurrent request consumed the same replacement authority: %v", err)
	}
	if err := <-issueResult; !errors.Is(err, ErrDenied) {
		t.Fatalf("blocked old-device assertion completed after replacement: %v", err)
	}

	if ok, err := ceremonies.ConfirmReplacement(browser, replacement); err != nil || !ok {
		t.Fatalf("replacement receipt did not match the original caller: %v", err)
	}
	if ok, err := ceremonies.ConfirmReplacement(otherBrowser, replacement); err != nil || ok {
		t.Fatalf("replacement receipt escaped the original caller binding: %v", err)
	}
	for _, delivery := range parents {
		if _, err := l.Parent(browser, scope.Account, delivery.SID, delivery.Cookie); !errors.Is(err, ErrDenied) {
			t.Fatalf("old pair retained parent authority after replacement: %v", err)
		}
	}
	if err := owner.QueryRow(ctx, `SELECT EXISTS(
        SELECT FROM privileged_auth.enrollment e
        JOIN public.users u ON u.id=e.account AND u.auth_version=e.version+1
        JOIN privileged_auth.pair p ON p.account=u.id AND p.generation=e.replaces_generation+1 AND p.ended_at IS NULL
          AND p.primary_device=$2 AND p.backup_device=$3
        JOIN privileged_auth.hardware old ON old.id=$4 AND old.revoked_at IS NOT NULL
        JOIN public.event_outbox a ON a.id=e.grant_event AND a.admin_action
        WHERE e.operation=$1 AND e.consumed IS NOT NULL
    )`, replacement.Operation, first.Device, newWitness.Device, second.Device).Scan(&committed); err != nil || !committed {
		t.Fatalf("replacement, generation, revocation, account fence and audit did not commit together: %v", err)
	}

	secret, err := totp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	secretCiphertext, err := cipher.Encrypt(ctx, []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	enrollmentExec(ctx, t, owner, `UPDATE public.users SET is_mfa_enabled=true,
        mfa_totp_secret_encrypted=$2,auth_version=auth_version+1 WHERE id=$1`, scope.Account, secretCiphertext)
	enrollmentExec(ctx, t, owner, `INSERT INTO session_auth.factor_generation(account,generation,enabled)
        VALUES($1,1,true) ON CONFLICT (account) DO NOTHING`, scope.Account)
	options, err := l.Begin(dpop.WithProof(signIn, &dpop.Proof{JKT: jkt, JTI: uuid.NewString()}), scope.Account, newWitness.Device)
	if err != nil {
		t.Fatal(err)
	}
	setOptions(&next, options.Assertion.Challenge)
	next.counter++
	pending, err := l.Finish(signIn, scope.Account, options.Attempt, next.makeResponse(t, nil, "", next.ceremony.Origin, flags), session.Metadata{})
	if err != nil || pending.Pending == "" || pending.Cookie != "" {
		t.Fatalf("privileged login did not honor the additional independent factor: %v", err)
	}
	admission, err := session.NewSQLAdmission(l.Primary, "browser:"+l.Origin, bytes.Repeat([]byte{29}, 32))
	if err != nil {
		t.Fatal(err)
	}
	mfaLogin := login.SQLLogin{Admission: admission, Authority: l.Authority, MFA: &login.SQLMFA{
		Keys: []session.CodeKey{{Version: 1, Key: bytes.Repeat([]byte{21}, 32)}}, Decrypt: cipher.Decrypt,
	}}
	code, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	completed, err := mfaLogin.CompleteMFA(signIn, pending.Pending, jkt, code, session.Metadata{})
	if err != nil || completed.Cookie == "" {
		t.Fatalf("complete the independent factor: %v", err)
	}
	if _, err := l.Parent(signIn, scope.Account, completed.SID, completed.Cookie); err != nil {
		t.Fatalf("completed hardware and TOTP did not earn a live parent: %v", err)
	}
	var completePolicy bool
	if err := owner.QueryRow(ctx, `SELECT c.mechanism='totp' AND c.backup_ref IS NULL AND p.category='privileged'
        AND c.factor_at>=p.verified FROM session_auth.completion c
        JOIN session_auth.primary_evidence p USING(attempt_id,account) WHERE c.attempt_id=$1`,
		options.Attempt).Scan(&completePolicy); err != nil || !completePolicy {
		t.Fatalf("independent factor and hardware completion evidence: %v", err)
	}

	containment := enrollmentLogin(ctx, t, owner)
	containmentRole := pgx.Identifier{loginName(containment)}.Sanitize()
	enrollmentExec(ctx, t, owner, "GRANT USAGE ON SCHEMA privileged_auth TO "+containmentRole)
	enrollmentExec(ctx, t, owner, "GRANT EXECUTE ON FUNCTION privileged_auth.contain_hardware_v1(uuid,uuid,uuid) TO "+containmentRole)
	enrollmentExec(ctx, t, owner, `INSERT INTO public.operator_role_notice_binding(login, actor_id, actor_spiffe_id, audit_subject)
        VALUES($1,$2,$3,$4)`, loginName(containment), uuid.New(), "spiffe://identity.test/operator/incident", lane)
	contain := func(device uuid.UUID) {
		t.Helper()
		if err := ContainHardware(ctx, session.PrimaryDB{Pool: containment}, uuid.New(), scope.Account, device); err != nil {
			t.Fatal(err)
		}
	}
	contain(newWitness.Device)
	loss := EnrollmentScope{Operation: uuid.New(), Account: scope.Account}
	if _, err := ceremonies.BeginReplacement(browser, loss, newWitness.Device); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked hardware began a replacement: %v", err)
	}
	_ = authorizeReplacement(loss)
	contain(first.Device)
	if _, err := ceremonies.Begin(browser, loss, EnrollmentBackup, EnrollmentRegister); !errors.Is(err, ErrDenied) {
		t.Fatalf("survivor revocation left a usable replacement: %v", err)
	}
	if err := notices.ProvisionRole(ctx, actions, actor, workload, scope.Account, role, true, "test", accountpolicy.Policy{}); err != nil {
		t.Fatalf("total loss prevented denial-only role removal: %v", err)
	}
	if err := owner.QueryRow(ctx, "SELECT auth_version FROM public.users WHERE id=$1", scope.Account).Scan(&version); err != nil {
		t.Fatal(err)
	}
	loss.Operation = uuid.New()
	if _, err := AuthorizeEnrollment(ctx, operatorDB, cipher, loss, role, version); !errors.Is(err, ErrDenied) {
		t.Fatalf("role removal reopened initial enrollment: %v", err)
	}

}

func waitForReplacementWaiters(ctx context.Context, t *testing.T, observer *pgxpool.Pool, blocker int32, logins ...string) {
	t.Helper()
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked int
		if err := observer.QueryRow(ctx, `SELECT count(DISTINCT usename) FROM pg_stat_activity
            WHERE datname=current_database() AND usename=ANY($1::name[]) AND $2=ANY(pg_blocking_pids(pid))`,
			logins, blocker).Scan(&blocked); err != nil {
			t.Fatalf("observe blocked replacement and login decisions: %v", err)
		}
		if blocked == len(logins) {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("did not observe both decisions waiting on the account guard")
		case <-ticker.C:
		}
	}
}
