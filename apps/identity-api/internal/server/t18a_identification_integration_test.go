//go:build integration

package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func TestT18AExplicitIdentificationAndAnonymousOptionsIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	passkeys := &realPasswordFixture{realLoginFixture: f}
	dsn, _, identity := sessionRoleFixture(t, f)
	open := func() *Server {
		pool, err := session.OpenSessionPrimary(f.ctx, dsn, identity)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		api := sqlReplica(t, f, pool, nil)
		api.deps.SQLSessions.Login.MFA = &login.SQLMFA{Keys: []session.CodeKey{{Version: 1, Key: bytes.Repeat([]byte{6}, 32)}}, Decrypt: f.cipher.Decrypt}
		return New(api.cfg, api.logger, api.deps)
	}
	one, two := open(), open()
	seq := 0
	request := func(api *Server, path string, fields map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		seq++
		return sqlRequestFrom(t, api, f.browser, fmt.Sprintf("[2001:db8:%x::1]:12345", seq), "POST", path, []byte(loginHTTPBody(t, fields)), nil, "", false)
	}
	passwordLogin := func(kind, value, password string) *httptest.ResponseRecorder {
		return request(two, "/api/v1/auth/login", map[string]string{"identifier_type": kind, "identifier": value, "password": password})
	}
	begin := func(kind, value string) (*protocol.CredentialAssertion, *httptest.ResponseRecorder) {
		t.Helper()
		fields := map[string]string{}
		if kind != "" {
			fields = map[string]string{"identifier_type": kind, "identifier": value}
		}
		r := request(one, "/api/v1/auth/webauthn/login/generate-options", fields)
		result := new(protocol.CredentialAssertion)
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), result) != nil || len(result.Response.AllowedCredentials) != 0 || result.Response.UserVerification != protocol.VerificationRequired {
			t.Fatalf("nonuniform options: status %d", r.Code)
		}
		if r.Header().Get("Set-Cookie") != "" || r.Header().Get("X-Portal-Subject") != "" || r.Header().Get(portalSessionHeader) != "" {
			t.Fatal("anonymous options issued authority")
		}
		return result, r
	}
	finish := func(auth *signupAuthenticator, options *protocol.CredentialAssertion) *httptest.ResponseRecorder {
		t.Helper()
		seq++
		return sqlRequestFrom(t, two, f.browser, fmt.Sprintf("[2001:db8:%x::1]:12345", seq), "POST", "/api/v1/auth/webauthn/login/verify", passkeys.assertion(t, auth, options, true), nil, "", false)
	}
	direct := func(r *httptest.ResponseRecorder, a realLoginAccount) {
		t.Helper()
		if r.Code != 204 || r.Header().Get("X-Portal-Subject") != a.user.ID.String() || len(r.Result().Cookies()) != 1 {
			t.Fatalf("primary failed: %d", r.Code)
		}
	}
	mutate := func(statement string, args ...any) {
		t.Helper()
		if _, err := f.pool.Exec(f.ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	unassigned := f.account(t, "password_unclaimed", false)
	unassignedAuth := passkeys.authenticator(t, unassigned)
	zero := f.account(t, "password_only", false)
	oneKey := f.account(t, "passkey_only", false)
	oneAuth := passkeys.authenticator(t, oneKey)
	multi := f.account(t, "dual", false)
	multiAuth := passkeys.authenticator(t, multi)
	for i, size := range []int{16, 96, 128} {
		_, err := db.New(f.pool).CreateWebauthnCredential(f.ctx, db.CreateWebauthnCredentialParams{ID: bytes.Repeat([]byte{byte(i + 10)}, size), UserID: multi.user.ID, PublicKey: multiAuth.cose, AttestationType: "none", UserPresent: true, UserVerified: true})
		if err != nil {
			t.Fatal(err)
		}
	}
	mfaAccount := func() realLoginAccount {
		a := f.account(t, "dual", true)
		mutate("INSERT INTO session_auth.factor_generation VALUES($1,1,true)", a.user.ID)
		return a
	}
	mfa := mfaAccount()
	mfaAuth := passkeys.authenticator(t, mfa)
	unverified := f.account(t, "dual", false)
	unverifiedAuth := passkeys.authenticator(t, unverified)
	mutate("DELETE FROM contact_verification_evidence WHERE user_id=$1 AND channel='email'", unverified.user.ID)
	noContact := f.account(t, "dual", false)
	passkeys.authenticator(t, noContact)
	mutate("DELETE FROM contact_verification_evidence WHERE user_id=$1", noContact.user.ID)
	removed := f.account(t, "dual", false)
	removedAuth := passkeys.authenticator(t, removed)
	mutate("UPDATE users SET email=NULL WHERE id=$1", removed.user.ID)
	replaced := f.account(t, "dual", false)
	replacedAuth := passkeys.authenticator(t, replaced)
	newEmail := uuid.NewString() + "@login.invalid"
	mutate("UPDATE users SET email=$2 WHERE id=$1", replaced.user.ID, newEmail)
	f.contact(t, replaced.user.ID, contactproof.Email, newEmail)
	suspended := f.account(t, "dual", false)
	passkeys.authenticator(t, suspended)
	mutate("UPDATE users SET status='suspended' WHERE id=$1", suspended.user.ID)
	pending := f.account(t, "dual", false)
	passkeys.authenticator(t, pending)
	mutate("UPDATE users SET status='pending_deletion',deleted_at=clock_timestamp() WHERE id=$1", pending.user.ID)
	role := f.account(t, "dual", false)
	passkeys.authenticator(t, role)
	mutate("INSERT INTO roles(id,description) VALUES('t18a_matrix_role','fixture')")
	mutate("INSERT INTO user_roles(user_id,role_id) VALUES($1,'t18a_matrix_role')", role.user.ID)
	former := f.account(t, "dual", false)
	passkeys.authenticator(t, former)
	mutate("SELECT privileged_auth.enter_governance(id,auth_version) FROM users WHERE id=$1", former.user.ID)
	// Governance is already closed while enrollment awaits completion.
	enrollment := f.account(t, "dual", false)
	passkeys.authenticator(t, enrollment)
	mutate("SELECT privileged_auth.enter_governance(id,auth_version) FROM users WHERE id=$1", enrollment.user.ID)
	enrollmentDigest := sha256.Sum256([]byte("t18a-fixture-enrollment"))
	mutate(`INSERT INTO privileged_auth.enrollment(operation,account,role_id,version,policy_revision,contact_channel,contact_digest,operator_login,operator,audit_subject,workload,authorization_hash,opened,deadline)
      SELECT $1,id,'support',auth_version,1,'email',$2,'fixture_operator',$3,'identity.privileged.enrollment','fixture',$2,clock_timestamp(),clock_timestamp()+interval '10 minutes'
      FROM users WHERE id=$4`, uuid.New(), enrollmentDigest[:], uuid.New(), enrollment.user.ID)
	shared := f.account(t, "dual", false)
	shared2 := f.account(t, "dual", false)
	// The database is owned by this test. Prove fail-closed behavior even if
	// the uniqueness constraint is absent, then restore it before teardown.
	mutate("DROP INDEX idx_users_email")
	mutate("UPDATE users SET email=$2 WHERE id=$1", shared2.user.ID, *shared.user.Email)
	f.contact(t, shared2.user.ID, contactproof.Email, *shared.user.Email)

	populations := []struct{ label, kind, value string }{
		{"absent", "email", "missing@fixture.invalid"},
		{"zero keys", "email", *zero.user.Email},
		{"unassigned username", "email", *unassigned.user.Email},
		{"one key", "email", *oneKey.user.Email},
		{"multiple key lengths", "email", *multi.user.Email},
		{"mfa", "email", *mfa.user.Email},
		{"unverified", "email", *unverified.user.Email},
		{"no verified contact", "username", noContact.name},
		{"removed", "email", *removed.user.Email},
		{"replaced", "email", *replaced.user.Email},
		{"ambiguous", "email", *shared.user.Email},
		{"suspended", "email", *suspended.user.Email},
		{"pending deletion", "email", *pending.user.Email},
		{"privileged role", "email", *role.user.Email},
		{"former governed", "email", *former.user.Email},
		{"pending governance", "email", *enrollment.user.Email},
		{"username absent", "username", "هاتفناشناخته"},
		{"username zero keys", "username", zero.name},
		{"username multiple keys", "username", multi.name},
		{"discoverable", "", ""},
	}
	var reference []byte
	var responseLength int
	var referenceHeaders http.Header
	var denialBody string
	seen := map[string]bool{}
	for _, population := range populations {
		t.Logf("population: %s", population.label)
		for range 3 {
			start := time.Now()
			options, r := begin(population.kind, population.value)
			t.Logf("options elapsed=%s bytes=%d", time.Since(start), r.Body.Len())
			challenge := base64.RawURLEncoding.EncodeToString(options.Response.Challenge)
			if len(options.Response.Challenge) != 32 || seen[challenge] {
				t.Fatal("noncanonical or repeated challenge")
			}
			seen[challenge] = true
			wire := r.Body.Bytes()
			normalized := bytes.Replace(wire, []byte(challenge), bytes.Repeat([]byte("A"), len(challenge)), 1)
			if bytes.Contains(wire, []byte("allowCredentials")) {
				t.Fatal("descriptor field present")
			}
			if reference == nil {
				reference = bytes.Clone(normalized)
				responseLength = len(wire)
				referenceHeaders = r.Header().Clone()
				referenceHeaders.Del("Date")
				referenceHeaders.Del("DPoP-Nonce")
			}
			headers := r.Header().Clone()
			headers.Del("Date")
			headers.Del("DPoP-Nonce")
			if !reflect.DeepEqual(referenceHeaders, headers) {
				t.Fatal("anonymous response headers differ")
			}
			if !bytes.Equal(reference, normalized) || len(wire) != responseLength {
				t.Fatal("options disclose population")
			}
			// Valid signed assertion from a different account must not
			// authenticate any of these named selections.
			if population.kind != "" {
				denial := finish(removedAuth, options)
				requireLoginHTTPDenial(t, denial, 401)
				if denialBody == "" {
					denialBody = denial.Body.String()
				}
				if denial.Body.String() != denialBody || !strings.Contains(denial.Body.String(), `"invalid_credentials"`) {
					t.Fatal("nonuniform denial category")
				}
			}
		}
	}
	direct(passwordLogin("username", zero.name, zero.secret), zero)
	direct(passwordLogin("email", strings.ToUpper(*zero.user.Email), zero.secret), zero)
	direct(passwordLogin("username", removed.name, removed.secret), removed)
	for _, a := range []realLoginAccount{unassigned, unverified, removed, replaced, shared, suspended, pending, role, former, enrollment} {
		requireLoginHTTPDenial(t, passwordLogin("email", *a.user.Email, a.secret), 401)
	}
	requireLoginHTTPDenial(t, passwordLogin("username", noContact.name, noContact.secret), 401)
	var attributed int
	if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.attempt WHERE account=$1", noContact.user.ID).Scan(&attributed); err != nil || attributed != 0 {
		t.Fatal("ineligible account obtained attributed source", err)
	}
	requireLoginHTTPDenial(t, passwordLogin("username", *zero.user.Email, zero.secret), 401)
	requireLoginHTTPDenial(t, passwordLogin("email", zero.name, zero.secret), 401)
	direct(passwordLogin("email", newEmail, replaced.secret), replaced)
	direct(passwordLogin("username", unverified.name, unverified.secret), unverified)
	opts, _ := begin("email", *oneKey.user.Email)
	direct(finish(oneAuth, opts), oneKey)
	opts, _ = begin("username", multi.name)
	direct(finish(multiAuth, opts), multi)
	opts, _ = begin("", "")
	direct(finish(removedAuth, opts), removed)
	opts, _ = begin("", "")
	requireLoginHTTPDenial(t, finish(unassignedAuth, opts), 401)
	opts, _ = begin("email", *unassigned.user.Email)
	requireLoginHTTPDenial(t, finish(unassignedAuth, opts), 401)
	opts, _ = begin("email", *unverified.user.Email)
	requireLoginHTTPDenial(t, finish(unverifiedAuth, opts), 401)
	opts, _ = begin("email", newEmail)
	// Even re-verification of the same address changes the exact provenance.
	f.contact(t, replaced.user.ID, contactproof.Email, newEmail)
	requireLoginHTTPDenial(t, finish(replacedAuth, opts), 401)
	// Separate accounts keep each real TOTP step single-use. Complete on the
	// other replica with the original browser and unchanged email provenance.
	for _, method := range []string{session.MethodPassword, session.MethodPasskey} {
		a := mfaAccount()
		var primary *httptest.ResponseRecorder
		if method == session.MethodPassword {
			primary = passwordLogin("email", *a.user.Email, a.secret)
		} else {
			auth := passkeys.authenticator(t, a)
			options, _ := begin("email", *a.user.Email)
			primary = finish(auth, options)
		}
		var pending struct {
			Handle string `json:"preauthentication"`
		}
		if primary.Code != 200 || primary.Header().Get("Set-Cookie") != "" || primary.Header().Get(portalSessionHeader) != "" ||
			primary.Header().Get("X-Portal-Subject") != "" || json.Unmarshal(primary.Body.Bytes(), &pending) != nil || pending.Handle == "" {
			t.Fatalf("%s did not issue bounded preauthentication", method)
		}
		fields := map[string]string{"preauthentication": pending.Handle, "code": realLoginCode(t, a)}
		direct(request(one, loginMFAPath, fields), a)
		var preserved bool
		err := f.pool.QueryRow(f.ctx, `SELECT p.method=$2 AND p.uv=$3 AND c.mechanism='totp'
			AND p.verified<=c.factor_at AND c.factor_at<=c.completed
			FROM session_auth.completion c JOIN session_auth.primary_evidence p USING(attempt_id,account)
			WHERE c.account=$1`, a.user.ID, method, method == session.MethodPasskey).Scan(&preserved)
		if err != nil || !preserved {
			t.Fatalf("%s MFA lost original primary evidence: %v", method, err)
		}
	}
	pw := passwordLogin("email", *mfa.user.Email, mfa.secret)
	if pw.Code != 200 || pw.Header().Get("Set-Cookie") != "" {
		t.Fatal("email primary bypassed independent MFA")
	}
	opts, _ = begin("email", *mfa.user.Email)
	pendingResponse := finish(mfaAuth, opts)
	if pendingResponse.Code != 200 || pendingResponse.Header().Get("Set-Cookie") != "" {
		t.Fatal("named passkey bypassed independent MFA")
	}
	var handle struct {
		Preauth string `json:"preauthentication"`
	}
	if err := json.Unmarshal(pendingResponse.Body.Bytes(), &handle); err != nil {
		t.Fatal(err)
	}
	f.contact(t, mfa.user.ID, contactproof.Email, *mfa.user.Email)
	requireLoginHTTPDenial(t, request(two, "/api/v1/auth/login/mfa", map[string]string{"preauthentication": handle.Preauth, "code": realLoginCode(t, mfa)}), 401)
	// The immutable username key alone cannot authorize a stale policy epoch.
	opts, _ = begin("username", multi.name)
	usernameMFA := passwordLogin("username", mfa.name, mfa.secret)
	if usernameMFA.Code != 200 || json.Unmarshal(usernameMFA.Body.Bytes(), &handle) != nil || handle.Preauth == "" {
		t.Fatal("username MFA source missing")
	}
	mutate("UPDATE username_active_policy SET epoch=epoch+1 WHERE singleton")
	requireLoginHTTPDenial(t, finish(multiAuth, opts), 401)
	requireLoginHTTPDenial(t, request(two, "/api/v1/auth/login/mfa", map[string]string{"preauthentication": handle.Preauth, "code": realLoginCode(t, mfa)}), 401)
	mutate("UPDATE username_active_policy SET epoch=epoch-1 WHERE singleton")
	// Restore uniqueness before teardown.
	mutate("UPDATE users SET email=$2 WHERE id=$1", shared2.user.ID, *shared2.user.Email)
	mutate("CREATE UNIQUE INDEX idx_users_email ON users(email) WHERE deleted_at IS NULL OR status='pending_deletion'")
}
