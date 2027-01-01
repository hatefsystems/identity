//go:build integration

package registration

import (
	"bytes"
	"reflect"
	"testing"
	"time"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

func TestRegistrationRestrictedBirthRollbackAndRetryIntegration(t *testing.T) {
	ctx, root := registrationDatabase(t)
	api, role := registrationRole(ctx, t, root, "api")
	// Only the fixture owner installs the policy and grants. Every operation
	// from pending attempt through receipt uses the actual restricted login.
	policy := registrationUsernameNamespace(ctx, t, root)
	for _, grant := range []string{
		"GRANT SELECT ON public.username_policy_artifacts,public.username_lookup_keys,public.username_active_policy TO ",
		"GRANT UPDATE(guard) ON public.username_active_policy TO ",
		"GRANT SELECT,INSERT,UPDATE ON public.users TO ",
		"GRANT USAGE ON SEQUENCE public.account_auth_epoch_seq TO ",
		"GRANT SELECT,INSERT ON public.webauthn_credentials,public.event_outbox TO ",
		"GRANT SELECT,INSERT,UPDATE,DELETE ON public.contact_verification_evidence TO ",
		"GRANT EXECUTE ON FUNCTION public.enqueue_security_change(uuid,text,text,timestamptz) TO ",
		"GRANT EXECUTE ON FUNCTION public.record_registration_contacts_v1(uuid) TO ",
	} {
		registrationExec(ctx, t, root, grant+role)
	}
	registrationExec(ctx, t, root, `INSERT INTO public.security_intent_access(role_name,subject,capability)
		VALUES ($1,'identity.audit.logs','enqueue')`, api.Config().ConnConfig.User)
	namespace, err := username.NewStore(api, testCipher(t), policy.Normalizer())
	if err != nil {
		t.Fatal(err)
	}
	s, authority, passkey := registrationReadyBirth(ctx, t, api, namespace, fixtureUsername, "+989123456789")
	if err := s.deps.Store.CheckReady(ctx); err != nil {
		t.Fatal("authorized API was not ready", err)
	}
	before, err := s.deps.Store.Get(ctx, authority.AttemptID, authority.Capability, authority.JKT)
	if err != nil {
		t.Fatal(err)
	}
	// Revoke after readiness, during the actual deciding transaction. The
	// recorder runs after the receipt, credential, proofs and outbox writes.
	passkey.onVerify = func() {
		registrationExec(ctx, t, root, "REVOKE EXECUTE ON FUNCTION public.record_registration_contacts_v1(uuid) FROM "+role)
	}
	body := []byte(`{"id":"fixture-credential"}`)
	if result, err := s.Complete(ctx, authority, body); err != ErrUnavailable || result.State != "" {
		t.Fatal("birth without permission did not fail closed", err)
	}
	if err := s.deps.Store.CheckReady(ctx); err != ErrUnavailable {
		t.Fatal("revoked permission not reflected in readiness", err)
	}
	after, err := s.deps.Store.Get(ctx, authority.AttemptID, authority.Capability, authority.JKT)
	if err != nil || !reflect.DeepEqual(before.Record, after.Record) {
		t.Fatal("failed birth changed the pending attempt or created a receipt", err)
	}
	var empty bool
	if err := root.QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM public.users)
		AND NOT EXISTS (SELECT FROM public.webauthn_credentials)
		AND NOT EXISTS (SELECT FROM public.contact_verification_evidence)
		AND NOT EXISTS (SELECT FROM public.contact_associations)
		AND NOT EXISTS (SELECT FROM public.event_outbox)`).Scan(&empty); err != nil || !empty {
		t.Fatal("denied birth persisted partial account, proof, association or intent", err)
	}
	passkey.onVerify = nil
	registrationExec(ctx, t, root, "GRANT EXECUTE ON FUNCTION public.record_registration_contacts_v1(uuid) TO "+role)
	if err := s.deps.Store.CheckReady(ctx); err != nil {
		t.Fatal("restored API grant not reflected in readiness", err)
	}
	if result, err := s.Complete(ctx, authority, body); err != nil || result.State != "completed" {
		t.Fatal("restricted account birth failed after restoring only EXECUTE", err)
	}
	var complete bool
	if err := root.QueryRow(ctx, `SELECT count(*) = 2 AND count(DISTINCT a.channel) = 2
		AND (SELECT count(*) = 6 AND count(*) FILTER (WHERE security_change) = 5 FROM public.event_outbox)
		FROM public.registration_attempts r JOIN public.users u ON u.id = r.result_user_id
		JOIN public.webauthn_credentials c ON c.user_id = u.id
		JOIN public.contact_associations a ON a.user_id = u.id
		JOIN public.contact_verification_evidence e ON e.user_id = u.id AND e.channel = a.channel
		WHERE r.id = $1 AND r.state = 'completed' AND u.username_key IS NOT NULL AND c.id = $2
		AND a.initial_registration AND a.ended_at IS NULL AND a.auth_version = 0
		AND a.verification_sha256 = sha256(e.evidence_encrypted) AND a.recovery_eligible_at = a.verified_at
		AND a.verified_at = CASE a.channel WHEN 'email' THEN r.email_verified_at ELSE r.phone_verified_at END`,
		authority.AttemptID, passkey.credential.ID).Scan(&complete); err != nil || !complete {
		t.Fatal("restricted birth did not commit both exact exemptions with the account and intents", err)
	}
}

func TestRegistrationCreationProofAtomicAndReplayTimeIntegration(t *testing.T) {
	ctx, pool := registrationDatabase(t)
	namespace := registrationUsernameNamespace(ctx, t, pool)
	s, authority, _ := registrationReadyBirth(ctx, t, pool, namespace, fixtureUsername, "+989123456789")
	before, err := s.deps.Store.Get(ctx, authority.AttemptID, authority.Capability, authority.JKT)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"id":"fixture-credential"}`)
	if result, err := s.Complete(ctx, authority, body); err != nil || result.State != "completed" {
		t.Fatal("birth failed", err)
	}
	receipt, err := s.deps.Store.Get(ctx, authority.AttemptID, authority.Capability, authority.JKT)
	if err != nil {
		t.Fatal(err)
	}
	q := db.New(pool)
	id := receipt.Record.ResultUserID.UUID
	rows := map[string][]byte{}
	for _, channel := range []string{contactproof.Email, contactproof.Phone} {
		e, err := contactproof.Read(ctx, q, s.deps.Encryptor, id, channel)
		at, destination, method := before.Record.EmailVerifiedAt.Time, before.Details.Email, contactproof.EmailLink
		if channel == contactproof.Phone {
			at, destination, method = before.Record.PhoneVerifiedAt.Time, before.Details.Phone, contactproof.SMSOTP
		}
		if err != nil || e == nil || e.Destination != destination || e.Method != method || e.Origin != contactproof.OriginRegistration || !e.VerifiedAt.Equal(at) {
			t.Fatal("account creation lost exact proof/time", err)
		}
		row, err := q.GetCurrentContactEvidence(ctx, db.GetCurrentContactEvidenceParams{UserID: id, Channel: channel})
		if err != nil || bytes.Contains(row.EvidenceEncrypted, []byte(destination)) {
			t.Fatal("proof unprotected", err)
		}
		birth, err := q.CurrentRecoveryContact(ctx, db.CurrentRecoveryContactParams{UserID: id, Channel: channel})
		if err != nil || !birth.InitialRegistration || !birth.VerifiedAt.Time.Equal(at) || !birth.RecoveryEligibleAt.Time.Equal(at) || birth.AuthVersion != 0 {
			t.Fatal("missing birth exemption", err)
		}
		rows[channel] = bytes.Clone(row.EvidenceEncrypted)
	}
	s.now = func() time.Time { return time.Now().Add(time.Minute) }
	if result, err := s.Complete(ctx, authority, body); err != nil || result.State != "completed" {
		t.Fatal("receipt replay failed", err)
	}
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM contact_associations WHERE user_id=$1", id).Scan(&count); err != nil || count != 2 {
		t.Fatal("receipt replay changed history", err)
	}
	for channel, original := range rows {
		row, err := q.GetCurrentContactEvidence(ctx, db.GetCurrentContactEvidenceParams{UserID: id, Channel: channel})
		if err != nil || !bytes.Equal(row.EvidenceEncrypted, original) {
			t.Fatal("replay rewrote evidence or verification time", err)
		}
	}
}

func TestRegistrationCreationFailureRollsBackEvidenceIntegration(t *testing.T) {
	for _, failure := range []string{"evidence", "receipt", "association"} {
		t.Run(failure, func(t *testing.T) {
			ctx, pool := registrationDatabase(t)
			namespace := registrationUsernameNamespace(ctx, t, pool)
			s, authority, _ := registrationReadyBirth(ctx, t, pool, namespace, fixtureUsername, "+989123456789")
			// Fixed fixture trigger name in this newly owned disposable database.
			registrationExec(ctx, t, pool, `CREATE FUNCTION reject_birth_evidence() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'birth fixture failure'; END $$`)
			switch failure {
			case "evidence":
				registrationExec(ctx, t, pool, `CREATE TRIGGER reject_birth BEFORE INSERT ON contact_verification_evidence FOR EACH ROW EXECUTE FUNCTION reject_birth_evidence()`)
			case "association":
				registrationExec(ctx, t, pool, `CREATE TRIGGER reject_birth BEFORE INSERT ON contact_associations FOR EACH ROW EXECUTE FUNCTION reject_birth_evidence()`)
			case "receipt":
				registrationExec(ctx, t, pool, `CREATE TRIGGER reject_birth BEFORE UPDATE ON registration_attempts FOR EACH ROW WHEN (NEW.state='completed') EXECUTE FUNCTION reject_birth_evidence()`)
			}
			if _, err := s.Complete(ctx, authority, []byte(`{"id":"fixture-credential"}`)); err == nil {
				t.Fatal("failure committed account")
			}
			var users, proofs, outbox, credentials int
			if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM users)+(SELECT count(*) FROM contact_associations),(SELECT count(*) FROM contact_verification_evidence),(SELECT count(*) FROM event_outbox),(SELECT count(*) FROM webauthn_credentials)`).Scan(&users, &proofs, &outbox, &credentials); err != nil || users != 0 || proofs != 0 || outbox != 0 || credentials != 0 {
				t.Fatal("failed birth left partial account/evidence", err)
			}
		})
	}
}
