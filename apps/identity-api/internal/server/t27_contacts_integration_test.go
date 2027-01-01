//go:build integration

package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactmanager"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/lifecycle"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification/securitynotice"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func TestT27ContactTransitionsIntegration(t *testing.T) {
	f := newT22AFixture(t, time.Minute)
	q := db.New(f.pool)
	f.passwordNotices.EmailKey, f.passwordNotices.SMSKey = f.cipher, f.cipher
	f.passwordNotices.MailSenders = map[string]string{"fixture_mail": "sender@fixture.invalid"}
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO security_notice_routes
		(id,policy_revision,channel,locale,profile,worker_role,admit_new) VALUES
		($1,1,'email','fa-IR','fixture_mail',$3,true), ($2,1,'sms','fa-IR','fixture_sms',$3,true)`, uuid.New(), uuid.New(), f.role); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ target, operation, destination, suppression string }{
		{"email", "added", "added@fixture.invalid", ""},
		{"phone", "added", "+989129990001", ""},
		{"email", "replaced", "replaced@fixture.invalid", ""},
		{"email", "replaced", "noalternate@fixture.invalid", "no_unchanged_contact"},
		{"phone", "replaced", "+989129990002", ""},
		{"email", "verified", "", ""},
		{"phone", "verified", "", "no_admitted_route"},
		{"email", "reverified", "", ""},
		{"phone", "reverified", "", ""},
		{"phone", "removed", "", ""},
	} {
		t.Run(tc.target+"/"+tc.operation, func(t *testing.T) {
			credential := "dual"
			if tc.operation == "replaced" {
				credential = "password_only"
			}
			a := f.withoutMFA(t, credential)
			root := "/api/v1/users/me/" + tc.target
			var err error
			switch {
			case tc.operation == "added" && tc.target == "email":
				_, err = f.pool.Exec(f.ctx, "UPDATE users SET email=NULL WHERE id=$1", a.user.ID)
			case tc.operation == "added":
				_, err = f.pool.Exec(f.ctx, "UPDATE users SET phone_encrypted=NULL,phone_blind_index=NULL WHERE id=$1", a.user.ID)
			case tc.operation == "verified" && tc.target == "phone":
				// An index change invalidates evidence, but does not replace the number.
				_, err = f.pool.Exec(f.ctx, "UPDATE users SET phone_blind_index='fixture_old_index' WHERE id=$1", a.user.ID)
			case tc.operation == "verified":
				_, err = f.pool.Exec(f.ctx, "DELETE FROM contact_verification_evidence WHERE user_id=$1 AND channel='email'", a.user.ID)
			}
			if err == nil && tc.suppression == "no_unchanged_contact" {
				// A pre-history account has no eligible destination to lose.
				f.contact(t, a.user.ID, contactproof.Email, *a.user.Email)
				// A populated but unverified alternate must not receive the notice.
				_, err = f.pool.Exec(f.ctx, "DELETE FROM contact_verification_evidence WHERE user_id=$1 AND channel='phone'", a.user.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			a.user = f.stateVersion(t, a, false)
			before, err := q.GetCurrentPrimaryContacts(f.ctx, a.user.ID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.operation == "added" {
				f.earnUV(t, &a, 1)
				r := t22aServe(f.two, f.maintenanceRequest(t, f.two, a, "DELETE", root, "", ""))
				if r.Code != 204 || r.Body.Len() != 0 || r.Header().Get(session.HeaderAuthInvalidated) != "" {
					t.Fatal("absent contact removal", r.Code)
				}
				maintenanceDenied(t, t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "DELETE", root, "", "")))
				f.checkT27Decision(t, a, before, tc.target, "", "")
				if f.t27Contact(t, a, tc.target) != nil {
					t.Fatal("absent contact was not null")
				}
			}
			var proof string
			if credential == "password_only" {
				channel := "email"
				if tc.target == "phone" {
					channel = "sms"
				}
				proof = f.earnChannelProof(t, a, contactChangeProofPath, tc.target, channel)
			} else {
				f.earnUV(t, &a, 2)
			}
			if tc.operation == "removed" {
				// The present-email gate leaves the genuine grant available for mobile removal.
				r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "DELETE", "/api/v1/users/me/email", "", ""))
				if r.Code != 409 || errorBody(t, r) != "email_removal_unavailable" || r.Header().Get(session.HeaderAuthInvalidated) != "" {
					t.Fatal("present email removal gate", r.Code)
				}
				f.checkT27Decision(t, a, before, "email", "", "")
				req := f.maintenanceRequest(t, f.two, a, "DELETE", root, "", "")
				req.Header.Set("X-Hatef-Notification-Locale", "fa-IR")
				r = t22aServe(f.two, req)
				if r.Code != 204 || r.Body.Len() != 0 || r.Header().Get(session.HeaderAuthInvalidated) != "true" {
					t.Fatal("mobile removal", r.Code)
				}
				f.checkT27Decision(t, a, before, tc.target, tc.operation, tc.suppression)
				return
			}

			destination := tc.destination
			if destination == "" {
				destination = a.phone
				if tc.target == "email" {
					destination = *before.Email
				}
				if tc.operation == "verified" {
					if got := f.t27Contact(t, a, tc.target); got == nil || got.Value != destination || got.Verified || got.VerifiedAt != nil {
						t.Fatal("populated contact without evidence was not unverified")
					}
				}
			}
			input := " " + strings.ToUpper(destination) + " "
			if tc.target == "phone" {
				input = "+98 " + destination[3:]
			}
			body := loginHTTPBody(t, map[string]string{tc.target: input})
			r := t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", root+"/send-code", body, proof))
			var pending phoneSendCodeResponse
			if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &pending) != nil || pending.Status != "sent" || pending.VerificationID == "" || r.Header().Get(session.HeaderAuthInvalidated) != "" {
				t.Fatal("ownership start", r.Code)
			}
			f.checkT27Decision(t, a, before, tc.target, "", "")
			a.grant = ""
			body = loginHTTPBody(t, map[string]string{"verification_id": pending.VerificationID, "code": f.delivery.last()})
			req := f.maintenanceRequest(t, f.two, a, "POST", root+"/verify", body, "")
			if tc.suppression != "no_admitted_route" {
				req.Header.Set("X-Hatef-Notification-Locale", "fa-IR")
			}
			earliest := time.Now().UTC().Truncate(time.Microsecond)
			r = t22aServe(f.two, req)
			var result struct{ Status string }
			if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &result) != nil || result.Status != "verified" || r.Header().Get(session.HeaderAuthInvalidated) != "true" {
				t.Fatal("ownership finish", r.Code)
			}
			requireLoginHTTPDenial(t, t22aServe(f.one, f.maintenanceRequest(t, f.one, a, "POST", root+"/verify", body, "")), 401)
			digest := sha256.Sum256([]byte("contact\x00" + pending.VerificationID))
			var spent bool
			if err := f.pool.QueryRow(f.ctx, `SELECT state='spent' AND NOT EXISTS(SELECT FROM contact_change_attempts WHERE user_id=$1)
				FROM session_auth.contact_code WHERE domain='contact' AND digest=$2`, a.user.ID, digest[:]).Scan(&spent); err != nil || !spent {
				t.Fatal("ownership spend or attempt retirement", err)
			}
			u := f.checkT27Decision(t, a, before, tc.target, tc.operation, tc.suppression)
			evidence, err := contactproof.Read(f.ctx, q, f.cipher, a.user.ID, tc.target)
			if err != nil || evidence == nil || evidence.Destination != destination {
				t.Fatal("canonical contact and evidence mismatch", err)
			}
			method, origin := contactproof.EmailOTP, contactproof.OriginMaintenance
			if tc.operation == "reverified" {
				method, origin = contactproof.EmailLink, contactproof.OriginRegistration
			} else if evidence.VerifiedAt.Before(earliest) || !evidence.VerifiedAt.Before(pending.ExpiresAt) {
				t.Fatal("ownership time outside the deciding verification")
			}
			if tc.target == "phone" {
				method = contactproof.SMSOTP
				if u.PhoneBlindIndex == nil || *u.PhoneBlindIndex != (phoneFakeIndexer{}).Compute(destination) {
					t.Fatal("mobile index does not match the canonical destination")
				}
			}
			if evidence.Method != method || evidence.Origin != origin {
				t.Fatal("incorrect contact provenance")
			}

			login := loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": a.name, "password": a.secret})
			r = sqlRequest(t, f.one, f.browser, "POST", "/api/v1/auth/login", []byte(login), nil, "", false)
			if r.Code != 204 || len(r.Result().Cookies()) != 1 {
				t.Fatal("fresh login", r.Code)
			}
			a.cookie, a.sid = r.Result().Cookies()[0], r.Header().Get(portalSessionHeader)
			if got := f.t27Contact(t, a, tc.target); got == nil || !got.Verified || got.Value != destination || got.VerifiedAt == nil || !got.VerifiedAt.Equal(evidence.VerifiedAt) || got.RecoveryEligibleAt == nil ||
				(tc.operation == "reverified" && (got.RecoveryStatus != "eligible" || !got.RecoveryEligibleAt.Equal(evidence.VerifiedAt))) ||
				(tc.operation != "reverified" && (got.RecoveryStatus != "cooling" || !got.RecoveryEligibleAt.Equal(evidence.VerifiedAt.Add(24*time.Hour)))) {
				t.Fatal("contact read lost committed evidence")
			}
		})
	}
}

func (f *t22aFixture) t27Contact(t *testing.T, a t22aActor, target string) *contactmanager.Contact {
	t.Helper()
	r := sqlRequest(t, f.two, f.browser, "GET", "/api/v1/users/me/contacts", nil, a.cookie, a.sid, false)
	var contacts map[string]*contactmanager.Contact
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &contacts) != nil {
		t.Fatal("current contacts", r.Code)
	}
	got, ok := contacts[target]
	if !ok {
		t.Fatal("current contact omitted")
	}
	return got
}

func (f *t22aFixture) checkT27Decision(t *testing.T, a t22aActor, before db.GetCurrentPrimaryContactsRow, target, operation, suppression string) db.User {
	t.Helper()
	u := f.stateVersion(t, a, operation != "")
	after, err := db.New(f.pool).GetCurrentPrimaryContacts(f.ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if operation == "" && !reflect.DeepEqual(a.user, u) {
		t.Fatal("non-mutating decision changed user metadata")
	}
	if operation == "removed" || operation == "replaced" || operation == "added" || operation == "verified" {
		prior, next := before.EmailEvidence, after.EmailEvidence
		if target == "phone" {
			prior, next = before.PhoneEvidence, after.PhoneEvidence
		}
		// The no-alternate replacement fixture has ownership but no live history.
		wantRetired := operation == "removed" || operation == "replaced" && suppression != "no_unchanged_contact"
		var current, matched, retired int
		err := f.pool.QueryRow(f.ctx, `SELECT count(*) FILTER(WHERE ended_at IS NULL),
			count(*) FILTER(WHERE ended_at IS NULL AND NOT initial_registration AND auth_version=$3
			AND recovery_eligible_at=verified_at+interval '24 hours' AND verification_sha256=sha256($5::bytea)),
			count(*) FILTER(WHERE ended_at IS NOT NULL AND end_reason=$4 AND verification_sha256=sha256($6::bytea))
			FROM contact_associations WHERE user_id=$1 AND channel=$2`, u.ID, target, u.AuthVersion, operation, next, prior).Scan(&current, &matched, &retired)
		if err != nil || current != boolCount(operation != "removed") || matched != current || retired != boolCount(wantRetired) {
			t.Fatal("wrong persisted recovery transition", operation, current, matched, retired, err)
		}
	}
	if operation != "" && u.AuthEpoch <= a.user.AuthEpoch {
		t.Fatal("contact change did not advance the authentication epoch")
	}
	if operation == "reverified" {
		before.AuthVersion++
		operation = "" // The version fence is not a new association or verification fact.
	}
	if operation == "" && !reflect.DeepEqual(before, after) {
		t.Fatal("unchanged contact or original evidence rewritten")
	}
	channel := target
	if target == "phone" {
		channel = "mobile"
		if !reflect.DeepEqual(before.Email, after.Email) || !bytes.Equal(before.EmailEvidence, after.EmailEvidence) {
			t.Fatal("alternate email changed")
		}
		if operation == "removed" && (after.PhoneEncrypted != nil || after.PhoneBlindIndex != nil || after.PhoneEvidence != nil) {
			t.Fatal("removed mobile association survived")
		}
	} else if !bytes.Equal(before.PhoneEncrypted, after.PhoneEncrypted) || !reflect.DeepEqual(before.PhoneBlindIndex, after.PhoneBlindIndex) || !bytes.Equal(before.PhoneEvidence, after.PhoneEvidence) {
		t.Fatal("alternate mobile changed")
	}
	update := target == "email" && (operation == "added" || operation == "replaced")
	if u.LifecycleRevision != a.user.LifecycleRevision+int64(boolCount(update)) {
		t.Fatal("unexpected lifecycle revision")
	}
	f.checkT27Intents(t, u, channel, operation, suppression)
	if operation == "" || suppression != "" {
		return u
	}
	route, recipient, alternate := securitynotice.SMS, a.phone, before.PhoneEvidence
	if target == "phone" {
		if before.Email == nil {
			t.Fatal("queued email requires an unchanged alternate")
		}
		route, recipient, alternate = securitynotice.Email, *before.Email, before.EmailEvidence
	}
	var b securitynotice.Binding
	var sealed []byte
	err = f.pool.QueryRow(f.ctx, `SELECT n.id,n.source_event_id,n.account_id,n.route_id,n.channel::text,r.profile,n.kind,n.locale,
		n.policy_revision,n.template_revision,n.created_at,n.send_until,n.evidence_sha256,n.payload_encrypted
		FROM security_notices n JOIN security_notice_routes r ON r.id=n.route_id WHERE n.account_id=$1`, u.ID).
		Scan(&b.ID, &b.EventID, &b.AccountID, &b.RouteID, &b.Channel, &b.Profile, &b.Kind, &b.Locale,
			&b.PolicyRevision, &b.TemplateRevision, &b.CreatedAt, &b.SendUntil, &b.EvidenceSHA256, &sealed)
	digest := sha256.Sum256(alternate)
	if err != nil || b.Channel != route || b.Locale != "fa-IR" || !bytes.Equal(b.EvidenceSHA256, digest[:]) {
		t.Fatal("notice not bound to the unchanged verified alternate", err)
	}
	delivery, err := securitynotice.Open(f.ctx, f.cipher, b, sealed, f.passwordNotices.MailSenders[b.Profile])
	if err != nil || delivery.Recipient != recipient {
		t.Fatal("incorrect notice recipient", err)
	}
	return u
}

// Association changes own the sole notice. Their companion verification is audit-only.
func (f *t22aFixture) checkT27Intents(t *testing.T, u db.User, channel, operation, suppression string) {
	t.Helper()
	var events, paired, companions, cooldowns, notices, updates int
	err := f.pool.QueryRow(f.ctx, `WITH changes AS (
		SELECT id, payload::jsonb->>'actor_id' AS actor, (payload::jsonb->>'payload')::jsonb AS fact
		FROM event_outbox WHERE security_change AND payload::jsonb->>'subject_id'=$1::uuid::text
		AND payload::jsonb->>'event_type'='security.change.contact')
		SELECT count(*), count(*) FILTER (WHERE actor=$1::uuid::text AND n.account_id=$1 AND n.policy_revision=1 AND n.kind=$2::text||'_'||$3::text
		 AND fact=jsonb_build_object('channel',$2::text,'operation',$3::text,'revision',$4::bigint::text)
		 AND (($5::text='' AND n.state='queued') OR (n.state='suppressed' AND n.reason=$5 AND n.channel IS NULL AND n.payload_encrypted IS NULL))),
		 count(*) FILTER (WHERE actor=$1::uuid::text AND n.id IS NULL AND fact=jsonb_build_object('channel',$2::text,'operation','verified','revision',$4::bigint::text)),
		 count(*) FILTER (WHERE actor=$1::uuid::text AND n.id IS NULL AND fact=jsonb_build_object('channel',$2::text,'operation','cooldown_started','revision',$4::bigint::text)),
         (SELECT count(*) FROM security_notices WHERE account_id=$1),
		 (SELECT count(*) FROM event_outbox WHERE lifecycle_user_id=$1)
		FROM changes c LEFT JOIN security_notices n ON n.source_event_id=c.id`, u.ID, channel, operation, u.AuthVersion, suppression).
		Scan(&events, &paired, &companions, &cooldowns, &notices, &updates)
	want := boolCount(operation != "")
	companion := boolCount(operation == "added" || operation == "replaced")
	update := boolCount(channel == "email" && companion == 1)
	cooldown := boolCount(operation != "" && operation != "removed")
	if err != nil || cooldowns != cooldown || events != want+companion+cooldown || paired != want || companions != companion || notices != want || updates != update {
		t.Fatal("contact events, paired, companions, notices, lifecycle", events, paired, companions, cooldowns, notices, updates, err)
	}
	if update != 0 {
		var payload string
		if err := f.pool.QueryRow(f.ctx, `SELECT payload FROM event_outbox WHERE lifecycle_user_id=$1 AND lifecycle_revision=$2
			AND payload::jsonb->>'revision'=$2::bigint::text AND subject=$3`, u.ID, u.LifecycleRevision, lifecycle.SubjectUpdated).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		event, err := lifecycle.UnmarshalEvent([]byte(payload))
		if err != nil || event.EventType != lifecycle.SubjectUpdated || event.UserId != u.ID.String() || event.SchemaVersion != 1 ||
			len(event.ChangedFields) != 1 || event.ChangedFields[0] != "email" {
			t.Fatal("expected metadata-only email lifecycle update", err)
		}
	}
}
