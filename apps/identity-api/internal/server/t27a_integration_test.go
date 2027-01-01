//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
	"github.com/hatefsystems/identity/apps/identity-api/internal/recovery"
	"github.com/hatefsystems/identity/apps/identity-api/internal/testaccount"
)

// Reconstruct synthetic maintenance history only in this test's owned database.
func (f *t22aFixture) maintenanceHistory(t *testing.T, a t22aActor, channel string, age time.Duration) time.Time {
	t.Helper()
	var at time.Time
	if err := f.pool.QueryRow(f.ctx, "SELECT clock_timestamp()-$1::bigint*interval '1 microsecond'", age.Microseconds()).Scan(&at); err != nil {
		t.Fatal(err)
	}
	dest, method := *a.user.Email, contactproof.EmailOTP
	if channel == "phone" {
		dest, method = a.phone, contactproof.SMSOTP
	}
	blob, err := contactproof.Seal(f.ctx, f.cipher, a.user.ID, channel, dest, method, at, contactproof.OriginMaintenance)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.New(f.pool).PutContactVerificationEvidence(f.ctx, db.PutContactVerificationEvidenceParams{UserID: a.user.ID, Channel: channel, EvidenceEncrypted: blob}); err != nil {
		t.Fatal(err)
	}
	testaccount.SeedAssociation(f.ctx, t, f.pool, f.cipher, a.user.ID, channel)
	return at.Add(24 * time.Hour)
}

func TestT27ALastContactIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	for _, tc := range []struct{ mode, target, problem string }{
		{"absent", "phone", "last_verified_contact"}, {"unverified", "phone", "last_verified_contact"},
		{"unknown", "phone", "last_recovery_contact"}, {"cooling", "phone", "last_recovery_contact"},
		{"replace", "email", "last_recovery_contact"}, {"replace", "phone", "last_recovery_contact"},
		{"unreadable", "phone", "temporarily_unavailable"},
	} {
		t.Run(tc.mode+"/"+tc.target, func(t *testing.T) {
			a := f.withoutMFA(t, "dual")
			var err error
			switch tc.mode {
			case "absent":
				_, err = f.pool.Exec(f.ctx, "UPDATE users SET email=NULL WHERE id=$1", a.user.ID)
			case "unverified":
				_, err = f.pool.Exec(f.ctx, "DELETE FROM contact_verification_evidence WHERE user_id=$1 AND channel='email'", a.user.ID)
			case "unknown":
				f.contact(t, a.user.ID, "email", *a.user.Email)
				if got := f.t27Contact(t, a, "email"); got == nil || !got.Verified || got.RecoveryStatus != "unknown" || got.RecoveryEligibleAt != nil {
					t.Fatal("unknown provenance promoted or ownership lost")
				}
			case "cooling", "replace":
				alternate := "email"
				if tc.target == "email" {
					alternate = "phone"
				}
				f.maintenanceHistory(t, a, alternate, time.Hour)
			case "unreadable":
				_, err = f.pool.Exec(f.ctx, "UPDATE contact_verification_evidence SET evidence_encrypted=$2 WHERE user_id=$1 AND channel='phone'", a.user.ID, bytes.Repeat([]byte{8}, 100))
				if got := f.t27Contact(t, a, "phone"); got == nil || got.Verified || got.RecoveryStatus != "unknown" || got.RecoveryEligibleAt != nil {
					t.Fatal("corruption promoted")
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			f.earnUV(t, &a, 1)
			a.user = f.stateVersion(t, a, false)
			before, err := db.New(f.pool).GetCurrentPrimaryContacts(f.ctx, a.user.ID)
			if err != nil {
				t.Fatal(err)
			}
			var r *httptest.ResponseRecorder
			status := 409
			if tc.mode == "replace" || tc.mode == "unreadable" {
				dest := "+989129941234"
				if tc.target == "email" {
					dest = "new@fixture.invalid"
				}
				if tc.mode == "unreadable" {
					status = 503
					dest = "+989129941235"
				}
				handle, body := t27ContentionStart(t, f, a, tc.target, dest, "")
				a.grant = ""
				r = t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "POST", "/api/v1/users/me/"+tc.target+"/verify", body, ""))
				t27ContentionOwnership(t, f, a, handle, "claimed", true)
			} else {
				r = t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "DELETE", "/api/v1/users/me/phone", "", ""))
			}
			if r.Code != status || errorBody(t, r) != tc.problem {
				t.Fatal("incorrect contact guard", r.Code, errorBody(t, r))
			}
			f.checkT27Decision(t, a, before, tc.target, "", "")
		})
	}
}

func TestT27AWaitAndReAddIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	a := f.withoutMFA(t, "dual")
	var limited bool
	if err := f.pool.QueryRow(f.ctx, `SELECT has_table_privilege($1,'contact_associations','SELECT')
        AND NOT has_table_privilege($1,'contact_associations','INSERT,UPDATE,DELETE,TRUNCATE')
        AND NOT has_table_privilege($1,'contact_recovery_fences','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
        AND NOT has_function_privilege($1,'record_registration_contacts_v1(uuid)','EXECUTE')
        AND NOT has_function_privilege($1,'reserve_recovery_fence_v1(bytea,uuid,bytea,boolean)','EXECUTE')`, f.role).Scan(&limited); err != nil || !limited {
		t.Fatal("contact writer has excessive history privileges", err)
	}
	replica, barrier := f.traceStatement(t, t27ContentionAccountLock)
	at := f.maintenanceHistory(t, a, "email", 24*time.Hour-2*time.Second)
	f.earnUV(t, &a, 1)
	a.user = f.stateVersion(t, a, false)
	if got := f.t27Contact(t, a, "email"); got == nil || got.RecoveryStatus != "cooling" || !got.RecoveryEligibleAt.Equal(at) {
		t.Fatal("expected cooling survivor")
	}
	before, err := db.New(f.pool).GetCurrentPrimaryContacts(f.ctx, a.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	req := f.maintenanceRequest(t, replica, a, "DELETE", "/api/v1/users/me/phone", "", "")
	hold, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(f.ctx) }()
	if err := pglock.LockAccount(f.ctx, hold, a.user.ID); err != nil {
		t.Fatal(err)
	}
	// Authenticate before the narrow lock window, then witness the same
	// PostgreSQL waiter on both sides of the survivor's cooldown boundary.
	if r := f.expireAtStatement(t, hold, replica, barrier, req, at); r.Code != 204 {
		t.Fatal("survivor decision", r.Code, errorBody(t, r))
	}
	a.user = f.checkT27Decision(t, a, before, "phone", "removed", "no_admitted_route")
	login := loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": a.name, "password": a.secret})
	r := sqlRequest(t, f.one, f.browser, "POST", "/api/v1/auth/login", []byte(login), nil, "", false)
	if r.Code != 204 || len(r.Result().Cookies()) != 1 {
		t.Fatal("fresh login", r.Code)
	}
	a.cookie, a.sid = r.Result().Cookies()[0], r.Header().Get(portalSessionHeader)
	f.earnUV(t, &a, 2)
	handle, body := t27ContentionStart(t, f, a, "phone", a.phone, "")
	a.grant = ""
	r = t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "POST", "/api/v1/users/me/phone/verify", body, ""))
	if r.Code != 200 {
		t.Fatal("re-add failed", r.Code)
	}
	t27ContentionOwnership(t, f, a, handle, "spent", false)
	var fresh bool
	err = f.pool.QueryRow(f.ctx, `SELECT old.end_reason='removed' AND old.initial_registration AND old.ended_at<=cur.verified_at AND
 old.association_id<>cur.association_id AND old.verification_sha256<>cur.verification_sha256 AND NOT cur.initial_registration AND
 cur.recovery_eligible_at=cur.verified_at+interval '24 hours' AND cur.recovery_eligible_at>clock_timestamp() AND cur.auth_version=$2
 FROM contact_associations old JOIN contact_associations cur USING(user_id,channel)
 WHERE old.user_id=$1 AND old.channel='phone' AND old.ended_at IS NOT NULL AND cur.ended_at IS NULL`, a.user.ID, a.user.AuthVersion+1).Scan(&fresh)
	if err != nil || !fresh {
		t.Fatal("re-added destination inherited old authority", err)
	}
}

func TestT27AAssociationRetirementIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	writer := f.one.deps.SQLSessions.Login.Admission.Primary.Pool
	q := db.New(f.pool)
	for _, tc := range []struct{ name, reason string }{
		{"replacement", "replaced"}, {"removal", "removed"}, {"revocation", "revoked"}, {"index-only", "revoked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := f.account(t, "password_only", false)
			params := db.CurrentRecoveryContactParams{UserID: a.user.ID, Channel: "phone"}
			before, err := q.CurrentRecoveryContact(f.ctx, params)
			if err != nil || !before.InitialRegistration {
				t.Fatal("missing initial phone association", err)
			}
			switch tc.name {
			case "replacement":
				const destination = "+989129941236"
				encrypted, sealErr := f.cipher.Encrypt(f.ctx, []byte(destination))
				if sealErr != nil {
					t.Fatal(sealErr)
				}
				_, err = writer.Exec(f.ctx, `UPDATE users SET phone_encrypted=$2,phone_blind_index=$3 WHERE id=$1`, a.user.ID, encrypted, phoneFakeIndexer{}.Compute(destination))
			case "removal":
				_, err = writer.Exec(f.ctx, `UPDATE users SET phone_encrypted=NULL,phone_blind_index=NULL WHERE id=$1`, a.user.ID)
			case "revocation":
				_, err = writer.Exec(f.ctx, `DELETE FROM contact_verification_evidence WHERE user_id=$1 AND channel='phone'`, a.user.ID)
			case "index-only":
				_, err = writer.Exec(f.ctx, `UPDATE users SET phone_blind_index='fixture_new_index' WHERE id=$1`, a.user.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			var retired bool
			err = f.pool.QueryRow(f.ctx, `SELECT count(*)=2 AND count(*) FILTER (WHERE channel='phone' AND association_id=$2
				AND verification_sha256=$3 AND ended_at IS NOT NULL AND end_reason=$4)=1
				AND count(*) FILTER (WHERE channel='email' AND initial_registration AND ended_at IS NULL)=1
				AND NOT EXISTS(SELECT FROM contact_verification_evidence WHERE user_id=$1 AND channel='phone')
				FROM contact_associations WHERE user_id=$1`, a.user.ID, before.AssociationID, before.VerificationSha256, tc.reason).Scan(&retired)
			if err != nil || !retired {
				t.Fatal("wrong retirement or surviving evidence", tc.reason, err)
			}
			if tc.reason == "revoked" {
				// Restoring the same evidence for the unchanged number must not restore authority.
				if err := db.New(writer).PutContactVerificationEvidence(f.ctx, db.PutContactVerificationEvidenceParams{
					UserID: a.user.ID, Channel: "phone", EvidenceEncrypted: before.EvidenceEncrypted,
				}); err != nil {
					t.Fatal(err)
				}
				if _, err := q.CurrentRecoveryContact(f.ctx, params); !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal("restored evidence revived retired association", err)
				}
			}
		})
	}
}

func TestT27AReverificationIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	for _, age := range []time.Duration{time.Hour, 25 * time.Hour} {
		a := f.withoutMFA(t, "dual")
		f.maintenanceHistory(t, a, "email", age)
		q := db.New(f.pool)
		params := db.CurrentRecoveryContactParams{UserID: a.user.ID, Channel: "email"}
		before, err := q.CurrentRecoveryContact(f.ctx, params)
		if err != nil {
			t.Fatal(err)
		}
		f.earnUV(t, &a, 1)
		handle, body := t27ContentionStart(t, f, a, "email", *a.user.Email, "")
		a.grant = ""
		r := t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "POST", "/api/v1/users/me/email/verify", body, ""))
		if r.Code != 200 {
			t.Fatal("reverification denied", r.Code)
		}
		t27ContentionOwnership(t, f, a, handle, "spent", false)
		after, err := q.CurrentRecoveryContact(f.ctx, params)
		if err != nil || before.AssociationID != after.AssociationID || !bytes.Equal(before.EvidenceEncrypted, after.EvidenceEncrypted) || !before.VerifiedAt.Time.Equal(after.VerifiedAt.Time) || !before.RecoveryEligibleAt.Time.Equal(after.RecoveryEligibleAt.Time) || after.CurrentVersion != before.CurrentVersion+1 || (after.DecisionTime.Time.Before(after.RecoveryEligibleAt.Time)) != (age < 24*time.Hour) {
			t.Fatal("reverification changed history", err)
		}
		f.checkT27Intents(t, f.stateVersion(t, a, true), "email", "", "")
	}
	t.Run("unknown", func(t *testing.T) {
		// A valid T14 registration envelope alone is not an association at birth.
		a := t22aActor{realLoginAccount: f.realLoginFixture.account(t, "password_only", false)}
		testaccount.SeedAssociation(f.ctx, t, f.pool, f.cipher, a.user.ID, "phone")
		q := db.New(f.pool)
		loginAndCheckUnknown := func() {
			t.Helper()
			login := loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": a.name, "password": a.secret})
			r := sqlRequest(t, f.one, f.browser, "POST", "/api/v1/auth/login", []byte(login), nil, "", false)
			if r.Code != 204 || len(r.Result().Cookies()) != 1 {
				t.Fatal("fresh login", r.Code)
			}
			a.cookie, a.sid = r.Result().Cookies()[0], r.Header().Get(portalSessionHeader)
			got := f.t27Contact(t, a, "email")
			if got == nil || !got.Verified || got.Value != *a.user.Email || got.VerifiedAt == nil || got.RecoveryStatus != "unknown" || got.RecoveryEligibleAt != nil {
				t.Fatal("expected verified ownership with unknown recovery provenance")
			}
			var count int
			if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM contact_associations WHERE user_id=$1 AND channel='email'`, a.user.ID).Scan(&count); err != nil || count != 0 {
				t.Fatal("fabricated email history", err)
			}
			if binding, err := contactproof.BindRecoveryEmail(f.cipher)(f.ctx, q, a.user); err != nil || binding != "" {
				t.Fatal("unknown email granted recovery authority", err)
			}
		}
		loginAndCheckUnknown()
		before, err := q.GetCurrentPrimaryContacts(f.ctx, a.user.ID)
		if err != nil {
			t.Fatal(err)
		}
		proof := f.earnProof(t, a, contactChangeProofPath, "email")
		handle, body := t27ContentionStart(t, f, a, "email", *a.user.Email, proof)
		r := t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "POST", "/api/v1/users/me/email/verify", body, ""))
		if r.Code != 200 {
			t.Fatal("unknown-history reverification denied", r.Code)
		}
		t27ContentionOwnership(t, f, a, handle, "spent", false)
		a.user = f.checkT27Decision(t, a, before, "email", "reverified", "")
		loginAndCheckUnknown()
		proof = f.earnProof(t, a, contactRemovalProofPath, "phone")
		r = t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "DELETE", "/api/v1/users/me/phone", "", proof))
		if r.Code != 409 || errorBody(t, r) != "last_recovery_contact" {
			t.Fatal("reverification relaxed the last-contact restriction", r.Code)
		}
		before.AuthVersion = a.user.AuthVersion
		f.checkT27Decision(t, a, before, "phone", "", "")
	})
}

type recoveryCommitWithoutAck struct{ recovery.Transacter }

func (c recoveryCommitWithoutAck) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := c.Transacter.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return recoveryTxWithoutAck{tx}, nil
}

type recoveryTxWithoutAck struct{ pgx.Tx }

func (tx recoveryTxWithoutAck) Commit(ctx context.Context) error {
	if err := tx.Tx.Commit(ctx); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

func TestT27ASavedCodeFencesIntegration(t *testing.T) {
	f := newT23AFixture(t)
	a := f.withoutMFA(t, "dual")
	q := db.New(f.pool)
	codes, err := recovery.New(recovery.Config{}, q, recovery.WithTransacter(f.pool))
	if err != nil {
		t.Fatal(err)
	}
	batch, err := codes.Generate(f.ctx, a.user.ID, a.user.AuthVersion, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	restart := func() *recovery.FlowService {
		store, err := recovery.NewRedisTransactionStore(f.sessionClient)
		if err != nil {
			t.Fatal(err)
		}
		flow, err := recovery.NewFlowService(codes, q, store, 0, contactproof.BindRecoveryEmail(f.cipher))
		if err != nil {
			t.Fatal(err)
		}
		return flow
	}
	flow := restart()
	start := func() (string, string) {
		result, err := flow.Start(f.ctx, *a.user.Email)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte(result.TransactionID))
		key := "recovery:transaction:v2:" + base64.RawURLEncoding.EncodeToString(digest[:])
		t.Cleanup(func() { _ = f.sessionClient.Del(f.ctx, key).Err() })
		return result.TransactionID, key
	}
	reject := func(token string) {
		grant, err := flow.VerifyEnrollment(f.ctx, token, batch.Codes[1], "127.0.0.1")
		if !errors.Is(err, recovery.ErrInvalidCode) || grant != (recovery.Enrollment{}) {
			t.Fatal("stale authority", err)
		}
	}
	lost, key := start()
	if n, err := f.sessionClient.Del(f.ctx, key).Result(); err != nil || n != 1 {
		t.Fatal("eviction", err)
	}
	flow = restart()
	reject(lost)
	token, key := start()
	saved, err := f.sessionClient.Get(f.ctx, key).Result()
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := flow.VerifyEnrollment(f.ctx, token, batch.Codes[0], "127.0.0.1")
	sid := enrollment.SessionID
	if err != nil || enrollment.UserID != a.user.ID || sid == uuid.Nil || enrollment.AuthVersion != a.user.AuthVersion {
		t.Fatal("restricted enrollment", err)
	}
	if err := f.sessionClient.Set(f.ctx, key, saved, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	flow = restart()
	reject(token)
	binding, err := contactproof.BindRecoveryEmail(f.cipher)(f.ctx, q, a.user)
	if err != nil || binding == "" {
		t.Fatal("eligible subject", err)
	}
	digest, basis := sha256.Sum256([]byte(sid.String())), sha256.Sum256([]byte(binding))
	check := func(want bool) {
		deadline, err := q.TakeRecoveryFence(f.ctx, db.TakeRecoveryFenceParams{UserID: a.user.ID, Handle: digest[:], Basis: basis[:], Enrollment: true})
		if err != nil || deadline.Valid != want || want && !deadline.Time.Equal(enrollment.Deadline) {
			t.Fatal("restricted fence", err)
		}
	}
	check(true)
	if wrong, err := q.TakeRecoveryFence(f.ctx, db.TakeRecoveryFenceParams{UserID: a.user.ID, Handle: digest[:], Basis: basis[:], Consume: true}); err != nil || wrong.Valid {
		t.Fatal("wrong purpose spent restricted authority", err)
	}
	check(true)
	expired, _ := start()
	handle := sha256.Sum256([]byte(expired))
	if result, err := f.pool.Exec(f.ctx, "UPDATE contact_recovery_fences SET deadline=clock_timestamp() WHERE digest=$1", handle[:]); err != nil || result.RowsAffected() != 1 {
		t.Fatal("expire fixture", err)
	}
	reject(expired)
	stale, _ := start()
	f.maintenanceHistory(t, a, "email", time.Hour)
	reject(stale)
	check(false)
	cooling, _ := start()
	f.maintenanceHistory(t, a, "email", 25*time.Hour)
	reject(cooling)
	status, err := codes.Status(f.ctx, a.user.ID)
	if err != nil || status.Remaining != batch.Count-1 {
		t.Fatal("rejected enrollment consumed a saved code", err)
	}
	ambiguous, key := start()
	saved, err = f.sessionClient.Get(f.ctx, key).Result()
	if err != nil {
		t.Fatal(err)
	}
	uncertainCodes, err := recovery.New(recovery.Config{}, q, recovery.WithTransacter(recoveryCommitWithoutAck{f.pool}))
	if err != nil {
		t.Fatal(err)
	}
	redisStore, err := recovery.NewRedisTransactionStore(f.sessionClient)
	if err != nil {
		t.Fatal(err)
	}
	uncertain, err := recovery.NewFlowService(uncertainCodes, q, redisStore, 0, contactproof.BindRecoveryEmail(f.cipher))
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := uncertain.VerifyEnrollment(f.ctx, ambiguous, batch.Codes[1], "127.0.0.1")
	if !errors.Is(err, recovery.ErrOutcomeUnknown) || unknown != (recovery.Enrollment{}) {
		t.Fatal("lost acknowledgement exposed authority", err)
	}
	status, err = codes.Status(f.ctx, a.user.ID)
	if err != nil || status.Remaining != batch.Count-2 {
		t.Fatal("lost acknowledgement refunded a code", err)
	}
	if err := f.sessionClient.Set(f.ctx, key, saved, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	reject(ambiguous)
	blocked, _ := start()
	grant := f.grant(t, a.realLoginAccount)
	tx, err := f.repair.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err := f.stageRepair(f.ctx, tx, grant); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	denied, err := flow.VerifyEnrollment(f.ctx, blocked, batch.Codes[2], "127.0.0.1")
	if !errors.Is(err, recovery.ErrInvalidCode) || denied != (recovery.Enrollment{}) {
		t.Fatal("repair barrier retained authority", err)
	}
}
