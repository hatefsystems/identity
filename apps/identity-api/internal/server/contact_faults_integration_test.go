//go:build integration && t19a_faults

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/hatefsystems/identity/apps/identity-api/internal/contactadmission"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/registration"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/smsotp"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
)

// Only the test-only coordinator can fault its own containers. Both API
// listeners retain independent database and Redis connections during the run.
func TestT19AFaultsAcrossHTTPReplicas(t *testing.T) {
	control, err := url.Parse(os.Getenv("T19A_FAULT_CONTROL"))
	token := os.Getenv("T19A_FAULT_TOKEN")
	if err != nil || control.Scheme != "http" || control.Hostname() != "127.0.0.1" || control.Port() == "" || control.User != nil || len(token) != 43 {
		t.Fatal("run-owned fault controller required")
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 40 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	t.Cleanup(client.CloseIdleConnections)
	dialer := &net.Dialer{Timeout: time.Second}
	controlClient := &http.Client{Timeout: 40 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", control.Port()))
	}}}
	t.Cleanup(controlClient.CloseIdleConnections)
	apply := func(action string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1/"+action, nil)
		if err != nil {
			t.Fatal("build isolated control request")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := controlClient.Do(req)
		if err != nil {
			t.Fatalf("isolated fault control unavailable: %s", action)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNoContent {
			t.Fatalf("isolated fault did not complete: %s", action)
		}
	}
	f := newSignupIntegration(t)
	pool, err := pgxpool.NewWithConfig(f.ctx, f.database.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	// The signup admission pool still commits the irreversible claim normally.
	// Only the first replica's deciding transaction loses its COMMIT result.
	writerConfig := f.database.Config()
	commitMessage, err := (&pgproto3.Query{String: "commit"}).Encode(nil)
	if err != nil {
		t.Fatal(err)
	}
	var fault atomic.Int32
	dial := writerConfig.ConnConfig.DialFunc
	writerConfig.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &signupCommitConnection{Conn: conn, commitMessage: commitMessage, fault: &fault}, nil
	}
	writer, err := pgxpool.NewWithConfig(f.ctx, writerConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	f.database.Pool = writer

	openCache := func(name string) *redis.Client {
		t.Helper()
		opts, err := redis.ParseURL(os.Getenv(name))
		if err != nil {
			t.Fatal("owned cache connection required")
		}
		host, _, err := net.SplitHostPort(opts.Addr)
		if err != nil || host != "127.0.0.1" {
			t.Fatal("nonlocal cache fixture refused")
		}
		opts.MaxRetries, opts.ReadTimeout, opts.DialTimeout = -1, time.Second, time.Second
		cache := redis.NewClient(opts)
		t.Cleanup(func() { _ = cache.Close() })
		return cache
	}
	primary, promoted := openCache("REDIS_URL"), openCache("T19A_REDIS_PROMOTED_URL")
	limiter, err := ratelimit.NewRedisLimiter(promoted)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := contactadmission.New(session.PrimaryDB{Pool: pool}, bytes.Repeat([]byte{19}, 32))
	if err != nil {
		t.Fatal(err)
	}
	users, err := smsotp.NewUserStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	otps, err := smsotp.NewRedisOTPStore(promoted)
	if err != nil {
		t.Fatal(err)
	}
	phoneService, err := smsotp.New(smsotp.Config{HashPepper: bytes.Repeat([]byte{9}, 32), SignupEnabled: true, SignupStore: admission, GlobalPerDay: 100000, MaxPendingSignup: 100}, users, f.cipher, f.index, limiter, otps, f.sender)
	if err != nil {
		t.Fatal(err)
	}
	names, err := username.NewStore(pool, f.cipher, f.usernames.Normalizer())
	if err != nil {
		t.Fatal(err)
	}
	store, err := registration.NewStore(pool, f.cipher, 100, names)
	if err != nil {
		t.Fatal(err)
	}
	email, err := registration.NewEmail(registration.EmailConfig{From: "identity@example.com", PublicOrigin: testPortalOrigin}, f.mail)
	if err != nil {
		t.Fatal(err)
	}
	second, err := registration.NewService(registration.Deps{Store: store, Database: pool, Email: email, Phone: phoneService, WebAuthn: f.wa, Encryptor: f.cipher, Indexer: f.index, Limiter: limiter, Admission: admission, Usernames: names, GlobalDailyLimit: 100000, EmailHourlyLimit: 10})
	if err != nil {
		t.Fatal(err)
	}
	firstDeps := f.server.deps
	firstDeps.WebAuthnLimiter = f.limiter
	f.server = New(f.server.cfg, f.server.logger, faultReplicaLogin(t, f, firstDeps, f.usernames, writer, primary))
	secondDeps := firstDeps
	secondDeps.Registration, secondDeps.WebAuthnLimiter = second, limiter
	firstHTTP := httptest.NewServer(f.server.Handler())
	secondHTTP := httptest.NewServer(New(f.server.cfg, f.server.logger, faultReplicaLogin(t, f, secondDeps, names, pool, promoted)).Handler())
	t.Cleanup(firstHTTP.Close)
	t.Cleanup(secondHTTP.Close)
	replicas := []*httptest.Server{firstHTTP, secondHTTP}
	exchange := func(req *http.Request) (int, []byte) {
		t.Helper()
		f.client.sign(t, req)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal("replica request unavailable", err)
		}
		defer func() { _ = res.Body.Close() }()
		for _, name := range []string{"Set-Cookie", portalSessionHeader, "X-Portal-Subject", "Authorization", "Location"} {
			if len(res.Header.Values(name)) != 0 {
				t.Fatalf("%s returned unexpected authority header %s", req.URL.Path, name)
			}
		}
		output, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal("could not read replica response", err)
		}
		return res.StatusCode, output
	}
	post := func(target *httptest.Server, path string, body any) (int, []byte) {
		t.Helper()
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target.URL+path, bytes.NewReader(encoded))
		if err != nil {
			t.Fatal(err)
		}
		return exchange(req)
	}
	call := func(target *httptest.Server, operation string, body any) (int, []byte) {
		t.Helper()
		path := registrationPath
		if operation != "" {
			path += "/" + operation
		}
		return post(target, path, body)
	}
	request := func(target *httptest.Server, operation string, body any, want int) []byte {
		t.Helper()
		status, output := call(target, operation, body)
		if status != want {
			t.Fatalf("%s status %d, want %d", operation, status, want)
		}
		return output
	}
	race := func(operation string, body any, want []int) []byte {
		t.Helper()
		type result struct {
			status int
			output []byte
		}
		start := make(chan struct{})
		results := make(chan result, 2)
		for _, target := range replicas {
			go func() {
				answer := result{}
				defer func() { results <- answer }()
				<-start
				answer.status, answer.output = call(target, operation, body)
			}()
		}
		close(start)
		first, second := <-results, <-results
		got := []int{first.status, second.status}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("concurrent %s returned %v, want %v", operation, got, want)
		}
		if first.status == http.StatusOK {
			return first.output
		}
		return second.output
	}
	assertError := func(response []byte, want string) {
		t.Helper()
		var output map[string]string
		if json.Unmarshal(response, &output) != nil || len(output) != 1 || output["error"] != want {
			t.Fatalf("expected only %s in the error response", want)
		}
	}
	codeHandle := func(response []byte) string {
		t.Helper()
		var output map[string]string
		if json.Unmarshal(response, &output) != nil || output["verification_id"] == "" {
			t.Fatal("missing expected code handle")
		}
		return output["verification_id"]
	}
	denyRetired := func(target *httptest.Server, name, channel, challenge, code string) {
		t.Helper()
		for _, probe := range []struct {
			operation string
			body      map[string]string
		}{
			{"request", map[string]string{"username": name, "channel": channel}},
			{"verify", map[string]string{"challenge": challenge, "code": code}},
		} {
			status, response := post(target, "/api/v1/auth/login/code/"+probe.operation, probe.body)
			if status != http.StatusNotFound || string(response) != "404 page not found\n" {
				t.Fatalf("retired %s code/%s returned %d or a non-generic body", channel, probe.operation, status)
			}
		}
	}
	type signup struct {
		attempt            registration.Authority
		name, token, phone string
		sms                map[string]any
	}
	denyOwnershipLogin := func(target *httptest.Server, proof signup) {
		t.Helper()
		denyRetired(target, proof.name, "email", proof.attempt.AttemptID.String(), proof.token)
		if proof.sms != nil {
			denyRetired(target, proof.name, "sms", proof.sms["verification_id"].(string), proof.sms["code"].(string))
		}
	}
	prepare := func(emailTarget, smsTarget *httptest.Server) signup {
		t.Helper()
		phone := signupRandomPhone(t)
		a := f.start(t, uuid.NewString()+"@example.com", phone)
		pending, err := store.Get(f.ctx, a.AttemptID, a.Capability, a.JKT)
		if err != nil || pending.Details.UsernameDisplay == "" {
			t.Fatal("missing pending signup username", err)
		}
		proof := signup{attempt: a, name: pending.Details.UsernameDisplay, token: f.mail.token, phone: phone}
		for _, target := range replicas {
			denyOwnershipLogin(target, proof)
		}
		request(emailTarget, "email/verify", map[string]string{"attempt_id": a.AttemptID.String(), "token": proof.token}, 204)
		id := codeHandle(request(smsTarget, "phone/send", signupAuthorityBody(a), 200))
		body := signupAuthorityBody(a)
		code := f.sender.code(phone)
		body["verification_id"], body["code"] = id, code
		if len(code) != 6 {
			t.Fatal("unknown delivery or inactive verification")
		}
		proof.sms = body
		for _, target := range replicas {
			denyOwnershipLogin(target, proof)
		}
		return proof
	}
	assertState := func(body map[string]any, want string, attempts int) time.Time {
		t.Helper()
		handle, _ := body["verification_id"].(string)
		digest := sha256.Sum256([]byte("signup-sms\x00" + handle))
		var state string
		var count int
		var deadline time.Time
		if err := pool.QueryRow(f.ctx, `SELECT state,attempts,deadline FROM session_auth.contact_code WHERE domain='signup-sms' AND digest=$1`, digest[:]).Scan(&state, &count, &deadline); err != nil || state != want || count != attempts {
			t.Fatalf("durable proof state %q/%d, want %s/%d (%v)", state, count, want, attempts, err)
		}
		return deadline
	}
	noSession := func(target *httptest.Server, value string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target.URL+"/api/v1/users/me/sessions", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: session.DefaultCookieName, Value: value})
		status, response := exchange(req)
		if status != http.StatusUnauthorized {
			t.Fatalf("signup proof used as a session cookie returned %d", status)
		}
		assertError(response, "session_required")
	}
	noCacheAuthority := func(cache *redis.Client) {
		t.Helper()
		for _, pattern := range []string{"identity:session:v1:*", "login:preauth:*", "contact:login:challenge:*"} {
			keys := cache.Scan(f.ctx, 0, pattern, 100).Iterator()
			if keys.Next(f.ctx) || keys.Err() != nil {
				t.Fatalf("unexpected or unreadable Redis authority inventory %s: %v", pattern, keys.Err())
			}
		}
	}
	noSQLAuthority := func() {
		t.Helper()
		var exists bool
		err := pool.QueryRow(f.ctx, `SELECT EXISTS (
			SELECT 1 FROM session_auth.attempt UNION ALL
			SELECT 1 FROM session_auth.primary_evidence UNION ALL
			SELECT 1 FROM session_auth.preauth UNION ALL
			SELECT 1 FROM session_auth.completion UNION ALL
			SELECT 1 FROM session_auth.browser_session)`).Scan(&exists)
		if err != nil || exists {
			t.Fatal("unexpected or unreadable SQL authentication authority", err)
		}
	}
	locked := prepare(firstHTTP, firstHTTP)
	rejected := locked.sms
	wrong := signupAuthorityBody(locked.attempt)
	wrong["verification_id"], wrong["code"] = rejected["verification_id"], "123456"
	if wrong["code"] == rejected["code"] {
		wrong["code"] = "123457"
	}
	request(firstHTTP, "phone/verify", wrong, 409)
	request(secondHTTP, "phone/verify", wrong, 409)
	request(firstHTTP, "phone/verify", wrong, 429)
	blockedAt := assertState(rejected, "exhausted", 3)
	proved := prepare(secondHTTP, secondHTTP)
	spent := proved.sms
	foreign := signupAuthorityBody(proved.attempt)
	foreign["verification_id"], foreign["code"] = rejected["verification_id"], rejected["code"]
	request(firstHTTP, "phone/verify", foreign, 401)
	assertState(spent, "active", 0)
	race("phone/verify", spent, []int{204, 409})
	spentAt := assertState(spent, "spent", 0)
	for _, target := range replicas {
		denyOwnershipLogin(target, proved)
	}

	for _, scenario := range []struct {
		fault     int32
		state     string
		committed bool
	}{
		{fault: disconnectBeforeCommit, state: "claimed"},
		{fault: disconnectAfterCommit, state: "spent", committed: true},
	} {
		proof := prepare(firstHTTP, secondHTTP)
		a := proof.attempt
		before, err := store.Get(f.ctx, a.AttemptID, a.Capability, a.JKT)
		if err != nil {
			t.Fatal(err)
		}
		deadline := assertState(proof.sms, "active", 0)
		fault.Store(scenario.fault)
		assertError(request(firstHTTP, "phone/verify", proof.sms, 503), "result_required")
		if fault.Load() != 0 {
			t.Fatal("phone verification did not reach the COMMIT fault")
		}
		for _, target := range replicas {
			denyOwnershipLogin(target, proof)
			request(target, "phone/verify", proof.sms, 409)
			body := request(target, "result", signupAuthorityBody(a), 200)
			var result registration.Outcome
			_, exact := exactObject(body, []string{"state", "expires_at", "email_verified", "phone_verified"}, nil)
			if !exact || json.Unmarshal(body, &result) != nil || result.State != "pending" ||
				!result.EmailVerified || result.PhoneVerified != scenario.committed || result.ExpiresAt == nil ||
				!result.ExpiresAt.Equal(before.Record.ExpiresAt.Time) {
				t.Fatal("uncertain phone verification returned an incorrect durable result")
			}
			noSession(target, proof.sms["verification_id"].(string))
		}
		after, err := store.Get(f.ctx, a.AttemptID, a.Capability, a.JKT)
		if err != nil || after.Record.State != "pending" || after.Record.ResultUserID.Valid ||
			after.Record.PhoneVerifiedAt.Valid != scenario.committed ||
			after.Record.SmsVerificationRef != before.Record.SmsVerificationRef ||
			!after.Record.ExpiresAt.Time.Equal(before.Record.ExpiresAt.Time) ||
			!assertState(proof.sms, scenario.state, 0).Equal(deadline) {
			t.Fatal("unknown phone outcome changed the durable claim, generation, or account binding", err)
		}
	}
	active := prepare(firstHTTP, secondHTTP)
	activeDeadline := assertState(active.sms, "active", 0)
	f.assertInventory(t, 0, 0, 0)
	noSQLAuthority()
	noCacheAuthority(primary)
	noCacheAuthority(promoted)

	handle, _ := rejected["verification_id"].(string)
	exhaustedDigest := sha256.Sum256([]byte("signup-sms\x00" + handle))
	lockoutExpiry := func() time.Time {
		t.Helper()
		var expiry time.Time
		err := pool.QueryRow(f.ctx, `SELECT charge.expires FROM session_auth.admission_charge AS charge
			JOIN session_auth.contact_code AS code ON charge.scope_hash = code.lock_tag
			WHERE code.domain = 'signup-sms' AND code.digest = $1 AND charge.budget = 'contact-lockout'`, exhaustedDigest[:]).Scan(&expiry)
		if err != nil {
			t.Fatal("missing committed destination lockout", err)
		}
		return expiry
	}
	lockedUntil := lockoutExpiry()
	proveUnchanged := func(target *httptest.Server) {
		t.Helper()
		denyOwnershipLogin(target, locked)
		denyOwnershipLogin(target, proved)
		denyOwnershipLogin(target, active)
		request(target, "phone/verify", rejected, 409)
		request(target, "phone/send", signupAuthorityBody(locked.attempt), 429)
		request(target, "phone/verify", spent, 409)
		if !assertState(rejected, "exhausted", 3).Equal(blockedAt) ||
			!assertState(spent, "spent", 0).Equal(spentAt) || !lockoutExpiry().Equal(lockedUntil) ||
			!assertState(active.sms, "active", 0).Equal(activeDeadline) {
			t.Fatal("fault changed a proof or lockout deadline")
		}
	}
	for _, action := range []string{"flush", "corrupt", "evict", "restart", "partition", "failover"} {
		apply(action)
		if action == "partition" && primary.Ping(f.ctx).Err() == nil {
			t.Fatal("the original cache remained reachable during partition")
		}
		if action == "failover" && promoted.Ping(f.ctx).Err() != nil {
			t.Fatal("promoted Redis was not reachable")
		}
		proveUnchanged(firstHTTP)
		proveUnchanged(secondHTTP)
		noSQLAuthority()
		noCacheAuthority(promoted)
		if action != "partition" && action != "failover" {
			noCacheAuthority(primary)
		}
		t.Logf("observed %s with preserved SQL proof and budget state", action)
	}
	apply("database-down")
	request(firstHTTP, "phone/verify", spent, 503)
	request(secondHTTP, "phone/send", signupAuthorityBody(locked.attempt), 503)
	for _, target := range replicas {
		denyOwnershipLogin(target, proved)
		denyOwnershipLogin(target, active)
	}
	noCacheAuthority(promoted)
	apply("database-up")
	proveUnchanged(firstHTTP)
	proveUnchanged(secondHTTP)
	noSQLAuthority()
	spentHandle, _ := spent["verification_id"].(string)
	if _, err := admission.Get(f.ctx, "signup-sms", spentHandle); !errors.Is(err, contactadmission.ErrInactive) {
		t.Fatal("post-recovery store made a spent proof active", err)
	}
	request(secondHTTP, "phone/verify", active.sms, 204)
	if !assertState(active.sms, "spent", 0).Equal(activeDeadline) {
		t.Fatal("the active code did not keep its original deadline after successful ownership verification")
	}

	// Keep the real destination minute budget. Both replicas race after it
	// clears, while the old proof still has time left on its original deadline.
	reg := prepare(secondHTTP, firstHTTP)
	resending, oldProof := reg.attempt, reg.sms
	originalDeadline := assertState(oldProof, "active", 0)
	original, err := store.Get(f.ctx, resending.AttemptID, resending.Capability, resending.JKT)
	if err != nil || !original.Record.SmsVerificationRef.Valid {
		t.Fatal("missing original committed generation", err)
	}
	calls := f.sender.calls
	time.Sleep(time.Minute)
	newProof := signupAuthorityBody(resending)
	newProof["verification_id"] = codeHandle(race("phone/send", signupAuthorityBody(resending), []int{200, 429}))
	newProof["code"] = f.sender.code(reg.phone)
	current, err := store.Get(f.ctx, resending.AttemptID, resending.Capability, resending.JKT)
	if err != nil || !current.Record.SmsVerificationRef.Valid ||
		current.Record.SmsVerificationRef == original.Record.SmsVerificationRef ||
		current.Record.ChallengeRevision != original.Record.ChallengeRevision+1 ||
		!current.Record.ExpiresAt.Time.Equal(original.Record.ExpiresAt.Time) ||
		current.Record.PhoneVerifiedAt.Valid || f.sender.calls != calls+1 {
		t.Fatal("concurrent resend did not commit exactly one generation and delivery", err)
	}
	if !time.Now().Before(originalDeadline) {
		t.Fatal("superseded proof expired before its generation fence was tested")
	}
	request(firstHTTP, "phone/verify", oldProof, 401)
	request(secondHTTP, "phone/verify", oldProof, 401)
	if !assertState(oldProof, "active", 0).Equal(originalDeadline) {
		t.Fatal("superseded proof attempt changed the original deadline")
	}
	reg.sms = newProof
	for _, target := range replicas {
		denyOwnershipLogin(target, reg)
	}
	assertState(newProof, "active", 0)
	race("phone/verify", newProof, []int{204, 409})
	newDeadline := assertState(newProof, "spent", 0)
	t.Log("observed one committed resend and one spend across both HTTP replicas")

	// Account birth may commit even though the HTTP caller has no result.
	// The other adapter observes the UID; receipt/replay must not issue a session.
	var options protocol.CredentialCreation
	if err := json.Unmarshal(request(secondHTTP, "passkey/options", signupAuthorityBody(resending), 200), &options); err != nil {
		t.Fatal("missing signup credential options", err)
	}
	credential := signupAuthorityBody(resending)
	credential["credential"] = newSignupAuthenticator(t, &options).credential(t, &options, true)
	fault.Store(disconnectAfterCommit)
	assertError(request(firstHTTP, "", credential, 503), "result_required")
	if fault.Load() != 0 {
		t.Fatal("signup completion did not reach the COMMIT fault")
	}
	completed, err := store.Get(f.ctx, resending.AttemptID, resending.Capability, resending.JKT)
	if err != nil || completed.Record.State != "completed" || !completed.Record.ResultUserID.Valid ||
		completed.Record.ResultUserID.UUID == uuid.Nil || !completed.Record.ReceiptExpiresAt.Valid {
		t.Fatal("independent replica did not witness a committed account and receipt", err)
	}
	for _, target := range replicas {
		denyOwnershipLogin(target, reg)
		for _, response := range [][]byte{
			request(target, "result", signupAuthorityBody(resending), 200),
			request(target, "", credential, 200),
		} {
			var receipt registration.Outcome
			_, exact := exactObject(response, []string{"state", "next", "receipt_expires_at", "email_verified", "phone_verified"}, nil)
			if !exact || json.Unmarshal(response, &receipt) != nil || receipt.State != "completed" ||
				receipt.Next != "login" || !receipt.EmailVerified || !receipt.PhoneVerified || receipt.ReceiptExpiresAt == nil ||
				!receipt.ReceiptExpiresAt.Equal(completed.Record.ReceiptExpiresAt.Time) {
				t.Fatal("reconciliation returned more than the original signup receipt")
			}
		}
	}
	for _, value := range []string{signupAuthorityBody(resending)["capability"].(string), reg.token, newProof["verification_id"].(string)} {
		noSession(secondHTTP, value)
	}
	after, err := store.Get(f.ctx, resending.AttemptID, resending.Capability, resending.JKT)
	uid, lookupErr := names.Lookup(f.ctx, reg.name)
	if err != nil || lookupErr != nil || uid != completed.Record.ResultUserID.UUID ||
		after.Record.ResultUserID != completed.Record.ResultUserID || after.Record.RowRevision != completed.Record.RowRevision ||
		!after.Record.ReceiptExpiresAt.Time.Equal(completed.Record.ReceiptExpiresAt.Time) ||
		!assertState(newProof, "spent", 0).Equal(newDeadline) {
		t.Fatal("reconciliation changed the completed UID, receipt, or spent proof", err, lookupErr)
	}
	f.assertInventory(t, 1, 1, 1)
	noSQLAuthority()
	noCacheAuthority(promoted)
}

func faultReplicaLogin(t *testing.T, f *signupIntegration, deps Deps, names *username.Store, pool *pgxpool.Pool, cache *redis.Client) Deps {
	t.Helper()
	queries := db.New(pool)
	accounts := session.NewDBAccountState(pool)
	pending, err := login.NewRedisPending(cache)
	if err != nil {
		t.Fatal(err)
	}
	factor, err := mfa.New(mfa.Config{}, queries, f.cipher, mfa.WithTransacter(pool))
	if err != nil {
		t.Fatal(err)
	}
	replay, err := stepup.NewRedisReplayGuard(cache, bytes.Repeat([]byte{0x32}, 32))
	if err != nil {
		t.Fatal(err)
	}
	deps.Login, err = login.New(login.Deps{Usernames: names, Users: queries, Pending: pending, TOTP: factor, Replay: replay, Accounts: accounts, Limiter: deps.WebAuthnLimiter})
	if err != nil {
		t.Fatal(err)
	}
	store, err := session.NewRedisStore(cache)
	if err != nil {
		t.Fatal(err)
	}
	codec, err := session.NewCookieCodec(session.CookieConfig{Name: session.DefaultCookieName, Secure: true, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	deps.SessionManager, err = session.NewManager(store, codec, session.ManagerConfig{AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, AccountState: accounts})
	if err != nil {
		t.Fatal(err)
	}
	// This flag mounted the legacy code routes before T20.
	deps.PasswordLoginEnabled = true
	deps.Usernames = names
	return deps
}
