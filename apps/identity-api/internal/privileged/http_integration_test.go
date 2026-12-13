//go:build integration

package privileged_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/adminaction"
	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/dbprivilege"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/privileged"
	"github.com/hatefsystems/identity/apps/identity-api/internal/server"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func TestWitnessedEnrollmentAndInitialRoleAdmission(t *testing.T) {
	privileged.ExerciseDisposableLifecycle(t, enrollmentHTTP, checkPrivilegedHTTP)
}

func enrollmentHTTP(t *testing.T, ceremonies privileged.EnrollmentCeremonies, primary session.PrimaryDB, cipher contactproof.Cipher) (func(string, any, any, int), string) {
	t.Helper()
	admission, err := session.NewSQLAdmission(primary, "browser:"+ceremonies.Origin, bytes.Repeat([]byte{27}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookieCodec(session.CookieConfig{Name: session.DefaultCookieName, Secure: true, TTL: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	validator, err := dpop.NewAtomicValidator(admission)
	if err != nil {
		t.Fatal(err)
	}
	svc := server.New(config.Config{Environment: "test", PortalOrigin: ceremonies.Origin}, nil, server.Deps{
		DPoPValidator: validator, SQLSessions: &server.SQLSessions{
			Login: &login.SQLLogin{Admission: admission}, PrivilegedEnrollment: &ceremonies,
			Cookie: cookie, Ready: primary.Pool.Ping, Cipher: cipher,
		},
	})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "/api/v1/auth/privileged"
	parsed, err := dpop.ParseProof(browserProof(t, key, ceremonies.Origin+prefix+"/enrollment/options", ""))
	if err != nil {
		t.Fatal(err)
	}
	subnets := map[uuid.UUID]string{}
	return func(path string, input, output any, want int) {
		t.Helper()
		payload, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		var scope struct{ Operation uuid.UUID }
		if err := json.Unmarshal(payload, &scope); err != nil || scope.Operation == uuid.Nil {
			t.Fatal("missing synthetic HTTP operation scope")
		}
		peer := subnets[scope.Operation]
		if peer == "" {
			// Give each independent case a synthetic network while preserving
			// the real budget throughout its ceremony.
			peer = "10.99." + strconv.Itoa(len(subnets)+1) + ".1:4321"
			subnets[scope.Operation] = peer
		}
		url := ceremonies.Origin + prefix + path
		send := func(nonce string) *httptest.ResponseRecorder {
			request := httptest.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
			request.RemoteAddr = peer
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", ceremonies.Origin)
			request.Header.Set(dpop.HeaderProof, browserProof(t, key, url, nonce))
			response := httptest.NewRecorder()
			svc.Handler().ServeHTTP(response, request)
			return response
		}
		first := send("")
		nonce := first.Header().Get(dpop.HeaderNonce)
		requireAdminNonce(t, first, nonce)
		result := send(nonce)
		if result.Code != want || len(result.Result().Cookies()) != 0 || result.Header().Get("X-Portal-Session") != "" {
			t.Fatalf("%s returned %d, expected %d without session authority", path, result.Code, want)
		}
		if output != nil && json.Unmarshal(result.Body.Bytes(), output) != nil {
			t.Fatalf("%s returned invalid ceremony options", path)
		}
	}, parsed.JKT
}

func checkPrivilegedHTTP(t *testing.T, hardware privileged.HardwareLogin, cipher contactproof.Cipher, owner, admin *pgxpool.Pool, account, device, target uuid.UUID, targetVersion int64, auditLane string, signHardware func([]byte) []byte) privileged.FixtureProtectedUse {
	t.Helper()
	cookieCodec, err := session.NewCookieCodec(session.CookieConfig{Name: session.DefaultCookieName, Secure: true, TTL: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	admission, err := session.NewSQLAdmission(hardware.Primary, "browser:"+hardware.Origin, bytes.Repeat([]byte{31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	validator, err := dpop.NewAtomicValidator(observedProofStore{SQLAdmission: admission})
	if err != nil {
		t.Fatal(err)
	}
	actions, err := adminaction.New(admin, cipher, auditLane, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Environment: "test", PortalOrigin: hardware.Origin, Admin: config.AdminConfig{
		Enabled: true, AllowedOrigins: []string{hardware.Origin}, RequestTimeout: 3 * time.Second,
		PerActorPerMinute: 60, PerSubnetPerMinute: 60,
	}}
	deps := server.Deps{
		AdminActions: actions, AdminLimiter: fixtureAdminLimiter{},
		DPoPValidator: validator, SecurityIntentSubject: auditLane,
		SQLSessions: &server.SQLSessions{
			Login:  &login.SQLLogin{Admission: admission, Authority: hardware.Authority},
			Cookie: cookieCodec, Cipher: cipher, Ready: hardware.Primary.Pool.Ping, PrivilegedLogin: &hardware,
		},
	}
	svc := server.New(cfg, nil, deps)
	replicaPrimary, err := pgxpool.NewWithConfig(t.Context(), hardware.Primary.Pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(replicaPrimary.Close)
	if err := dbprivilege.Check(t.Context(), replicaPrimary, session.PrivilegedSessionRoleContract()); err != nil {
		t.Fatalf("effective replica session grants: %v", err)
	}
	replicaAdmin, err := pgxpool.NewWithConfig(t.Context(), admin.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(replicaAdmin.Close)
	if err := dbprivilege.Check(t.Context(), replicaAdmin, session.PrivilegedAdminRoleContract()); err != nil {
		t.Fatalf("effective replica admin grants: %v", err)
	}
	replicaHardware := hardware
	replicaHardware.Primary = session.PrimaryDB{Pool: replicaPrimary}
	replicaAdmission, err := session.NewSQLAdmission(replicaHardware.Primary, "browser:"+hardware.Origin, bytes.Repeat([]byte{31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	replicaDeps := deps
	replicaDeps.DPoPValidator, err = dpop.NewAtomicValidator(observedProofStore{SQLAdmission: replicaAdmission})
	if err != nil {
		t.Fatal(err)
	}
	replicaDeps.AdminActions, err = adminaction.New(replicaAdmin, cipher, auditLane, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	replicaSessions := *deps.SQLSessions
	replicaSessions.Login = &login.SQLLogin{Admission: replicaAdmission, Authority: hardware.Authority}
	replicaSessions.PrivilegedLogin = &replicaHardware
	replicaSessions.Ready = replicaPrimary.Ping
	replicaDeps.SQLSessions = &replicaSessions
	replica := server.New(cfg, nil, replicaDeps)
	cfg.Admin.Enabled = false
	withoutAdmin := server.New(cfg, nil, deps)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/auth/privileged"
	peer := "192.0.2.1:4321"
	send := func(route string, input any, cookie *http.Cookie, sid string, nonce string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, hardware.Origin+path+route, bytes.NewReader(body))
		req.RemoteAddr = peer
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", hardware.Origin)
		req.Header.Set(dpop.HeaderProof, browserProof(t, key, hardware.Origin+path+route, nonce))
		if sid != "" {
			req.Header.Set("X-Portal-Session", sid)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		response := httptest.NewRecorder()
		svc.Handler().ServeHTTP(response, req)
		return response
	}
	call := func(route string, input any, cookie *http.Cookie, sid string) *httptest.ResponseRecorder {
		t.Helper()
		response := send(route, input, cookie, sid, "")
		nonce := response.Header().Get(dpop.HeaderNonce)
		if response.Code != http.StatusUnauthorized || nonce == "" {
			t.Fatalf("route %s did not issue its nonce: %d", route, response.Code)
		}
		return send(route, input, cookie, sid, nonce)
	}
	optionsResponse := call("/login/options", map[string]uuid.UUID{"account": account, "device": device}, nil, "")
	var options privileged.LoginOptions
	if optionsResponse.Code != http.StatusOK || json.Unmarshal(optionsResponse.Body.Bytes(), &options) != nil ||
		len(options.Assertion.Challenge) != 32 {
		t.Fatalf("HTTP hardware login did not return options: %d", optionsResponse.Code)
	}
	issued := call("/login/verify", struct {
		Account   uuid.UUID       `json:"account"`
		Operation uuid.UUID       `json:"operation"`
		Response  json.RawMessage `json:"response"`
	}{account, options.Attempt, signHardware(options.Assertion.Challenge)}, nil, "")
	sid := issued.Header().Get("X-Portal-Session")
	cookies := issued.Result().Cookies()
	if issued.Code != http.StatusNoContent || sid == "" || len(cookies) != 1 ||
		cookies[0].Name != session.DefaultCookieName || !cookies[0].Secure || !cookies[0].HttpOnly ||
		cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("HTTP hardware login failed to issue its strict cookie: %d", issued.Code)
	}
	private := call("/session", map[string]uuid.UUID{"account": account}, cookies[0], sid)
	if private.Code != http.StatusOK || private.Header().Get("Cache-Control") != "private, no-store" ||
		!bytes.Contains(private.Body.Bytes(), []byte(sid)) || bytes.Contains(private.Body.Bytes(), []byte(cookies[0].Value)) {
		t.Fatalf("privileged HTTP bootstrap failed its binding or response policy: %d", private.Code)
	}
	refreshOptions := call("/reauthentication/options", map[string]uuid.UUID{"account": account}, cookies[0], sid)
	var refresh privileged.LoginOptions
	if refreshOptions.Code != http.StatusOK || json.Unmarshal(refreshOptions.Body.Bytes(), &refresh) != nil ||
		len(refresh.Assertion.Challenge) != 32 {
		t.Fatalf("reauthentication did not return its own challenge: %d", refreshOptions.Code)
	}
	proof := struct {
		Account   uuid.UUID       `json:"account"`
		Operation uuid.UUID       `json:"operation"`
		Response  json.RawMessage `json:"response"`
	}{account, refresh.Attempt, signHardware(refresh.Assertion.Challenge)}
	reauthenticated := call("/reauthentication/verify", proof, cookies[0], sid)
	if reauthenticated.Code != http.StatusNoContent || len(reauthenticated.Result().Cookies()) != 0 {
		t.Fatalf("reauthentication changed the browser capability or failed: %d", reauthenticated.Code)
	}
	if again := call("/reauthentication/verify", proof, cookies[0], sid); again.Code != http.StatusForbidden {
		t.Fatalf("reauthentication replay returned %d", again.Code)
	}
	if after := call("/session", map[string]uuid.UUID{"account": account}, cookies[0], sid); after.Code != http.StatusOK ||
		!bytes.Equal(after.Body.Bytes(), private.Body.Bytes()) {
		t.Fatalf("reauthentication changed original authority times: %d", after.Code)
	}
	if socket := os.Getenv("T17A_ACCEPTANCE_FAULT_SOCKET"); socket != "" {
		t.Run("PrivilegedDatabaseAndCacheFaults", func(t *testing.T) {
			checkPrivilegedDependencyFaults(t, socket, map[string]string{"cookie": cookies[0].Value, "account": target.String(), "session": uuid.NewString()},
				hardware.Primary.Pool, private.Body.Bytes(), func() *httptest.ResponseRecorder {
					return call("/session", map[string]uuid.UUID{"account": account}, cookies[0], sid)
				}, func() *httptest.ResponseRecorder {
					return send("/session", map[string]uuid.UUID{"account": account}, cookies[0], sid, "")
				})
		})
		// The remaining cases keep their own production-equivalent subnet budget.
		peer = "203.0.113.1:4321"
	}

	purpose := privileged.ActionUserStatusWrite
	actionOptions := call("/action-proof/options", map[string]any{"account": account, "purpose": purpose, "target": target}, cookies[0], sid)
	var action privileged.LoginOptions
	if actionOptions.Code != http.StatusOK || json.Unmarshal(actionOptions.Body.Bytes(), &action) != nil || len(action.Assertion.Challenge) != 32 {
		t.Fatalf("scoped assertion options returned %d", actionOptions.Code)
	}
	payload := signHardware(action.Assertion.Challenge)
	proof.Operation, proof.Response = action.Attempt, payload
	// A regular same-session refresh cannot reserve the scoped challenge.
	if crossed := call("/reauthentication/verify", proof, cookies[0], sid); crossed.Code != http.StatusForbidden {
		t.Fatalf("scoped assertion entered session reauthentication: %d", crossed.Code)
	}
	actionInput := func(target uuid.UUID, purpose string) map[string]any {
		return map[string]any{"account": account, "operation": action.Attempt, "response": json.RawMessage(payload), "purpose": purpose, "target": target}
	}
	if wrong := call("/action-proof/verify", actionInput(uuid.New(), purpose), cookies[0], sid); wrong.Code != http.StatusForbidden {
		t.Fatalf("different target finished scoped assertion: %d", wrong.Code)
	}
	if wrong := call("/action-proof/verify", actionInput(target, privileged.ActionUserReadPII), cookies[0], sid); wrong.Code != http.StatusForbidden {
		t.Fatalf("different purpose finished scoped assertion: %d", wrong.Code)
	}
	if signed := call("/action-proof/verify", actionInput(target, purpose), cookies[0], sid); signed.Code != http.StatusNoContent {
		t.Fatalf("scoped assertion verification returned %d", signed.Code)
	}
	browserKey, err := dpop.ParseProof(browserProof(t, key, hardware.Origin+path+"/session", ""))
	if err != nil {
		t.Fatal(err)
	}
	ctx := dpop.WithProof(t.Context(), browserKey)
	sessionID, err := uuid.Parse(sid)
	if err != nil {
		t.Fatal(err)
	}
	consume := func(scope privileged.ActionScope, after error) error {
		return (session.PrimaryDB{Pool: admin}).Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
			if err := hardware.ConsumeActionProofTx(ctx, tx, account, sessionID, action.Attempt, cookies[0].Value, scope); err != nil {
				return err
			}
			return after
		})
	}
	exact := privileged.ActionScope{Purpose: purpose, Target: target}
	if err := consume(privileged.ActionScope{Purpose: purpose, Target: uuid.New()}, nil); !errors.Is(err, privileged.ErrDenied) {
		t.Fatalf("consumed proof for a different target: %v", err)
	}
	rollback := errors.New("synthetic protected-operation rollback")
	if err := consume(exact, rollback); !errors.Is(err, rollback) {
		t.Fatalf("proof did not reach the protected operation transaction: %v", err)
	}
	adminPath := "/api/v1/admin/users/" + target.String()
	disabledReq := httptest.NewRequest(http.MethodGet, hardware.Origin+adminPath, nil)
	disabledReq.AddCookie(cookies[0])
	disabledReq.Header.Set("X-Portal-Session", sid)
	disabled := httptest.NewRecorder()
	withoutAdmin.Handler().ServeHTTP(disabled, disabledReq)
	if disabled.Code != http.StatusNotFound {
		t.Fatalf("disabled admin mounted a private route: %d", disabled.Code)
	}
	disabledProof := httptest.NewRequest(http.MethodPost, hardware.Origin+path+"/action-proof/options", bytes.NewBufferString("{}"))
	disabledProof.AddCookie(cookies[0])
	disabledProof.Header.Set("Origin", hardware.Origin)
	disabledProof.Header.Set("Content-Type", "application/json")
	disabledProof.Header.Set("X-Portal-Session", sid)
	disabled = httptest.NewRecorder()
	withoutAdmin.Handler().ServeHTTP(disabled, disabledProof)
	if disabled.Code != http.StatusNotFound {
		t.Fatalf("disabled admin exposed action proof issuance: %d", disabled.Code)
	}
	invoke := func(method, path string, args any, proofID string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		request := func(nonce string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(method, hardware.Origin+path, bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", hardware.Origin)
			req.Header.Set("X-Portal-Session", sid)
			req.Header.Set(dpop.HeaderProof, signBrowserProof(t, key, method, hardware.Origin+path, nonce))
			if proofID != "" {
				req.Header.Set("X-Privileged-Action-Proof", proofID)
			}
			req.AddCookie(cookies[0])
			r := httptest.NewRecorder()
			replica.Handler().ServeHTTP(r, req)
			return r
		}
		r := request("")
		nonce := r.Header().Get(dpop.HeaderNonce)
		requireAdminNonce(t, r, nonce)
		return request(nonce)
	}
	change := map[string]string{"status": "suspended", "reason": "disposable moderation fixture", "expected_revision": strconv.FormatInt(targetVersion, 10)}
	if r := invoke(http.MethodPatch, adminPath+"/status", change, ""); r.Code != http.StatusForbidden {
		t.Fatalf("status write without exact proof returned %d", r.Code)
	}
	if r := invoke(http.MethodPatch, adminPath+"/status", change, action.Attempt.String()); r.Code != http.StatusNoContent {
		t.Fatalf("status write with rolled-back proof returned %d", r.Code)
	}
	if r := invoke(http.MethodGet, adminPath, nil, ""); r.Code != http.StatusForbidden {
		t.Fatalf("private user detail without exact proof returned %d", r.Code)
	}
	readOptions := call("/action-proof/options", map[string]any{"account": account, "purpose": privileged.ActionUserReadPII, "target": target}, cookies[0], sid)
	var read privileged.LoginOptions
	if readOptions.Code != http.StatusOK || json.Unmarshal(readOptions.Body.Bytes(), &read) != nil || len(read.Assertion.Challenge) != 32 {
		t.Fatalf("sensitive disclosure assertion options returned %d", readOptions.Code)
	}
	verifiedRead := call("/action-proof/verify", map[string]any{"account": account, "operation": read.Attempt, "response": json.RawMessage(signHardware(read.Assertion.Challenge)), "purpose": privileged.ActionUserReadPII, "target": target}, cookies[0], sid)
	if verifiedRead.Code != http.StatusNoContent {
		t.Fatalf("sensitive disclosure assertion verification returned %d", verifiedRead.Code)
	}
	if r := invoke(http.MethodGet, adminPath, nil, read.Attempt.String()); r.Code != http.StatusOK ||
		!bytes.Contains(r.Body.Bytes(), []byte("mod-target@fixture.invalid")) {
		t.Fatalf("authorized targeted disclosure returned %d", r.Code)
	}
	if r := invoke(http.MethodGet, adminPath, nil, read.Attempt.String()); r.Code != http.StatusForbidden {
		t.Fatalf("replayed targeted disclosure returned %d", r.Code)
	}
	if err := consume(exact, nil); !errors.Is(err, privileged.ErrDenied) {
		t.Fatalf("committed proof was accepted a second time: %v", err)
	}

	// This independent policy case uses a second fixture subnet rather than
	// weakening the first client's production-equivalent admission budget.
	peer = "198.51.100.1:4321"
	withdrawOptions := call("/action-proof/options", map[string]any{"account": account, "purpose": privileged.ActionUserReadPII, "target": target}, cookies[0], sid)
	var withdrawal privileged.LoginOptions
	if withdrawOptions.Code != http.StatusOK || json.Unmarshal(withdrawOptions.Body.Bytes(), &withdrawal) != nil ||
		len(withdrawal.Assertion.Challenge) != 32 {
		t.Fatalf("policy withdrawal assertion options returned %d", withdrawOptions.Code)
	}
	if verified := call("/action-proof/verify", map[string]any{
		"account": account, "operation": withdrawal.Attempt,
		"response": json.RawMessage(signHardware(withdrawal.Assertion.Challenge)),
		"purpose":  privileged.ActionUserReadPII, "target": target,
	}, cookies[0], sid); verified.Code != http.StatusNoContent {
		t.Fatalf("policy withdrawal assertion verification returned %d", verified.Code)
	}
	request := func(ctx context.Context, nonce string) *http.Request {
		url := hardware.Origin + adminPath
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		req.Header.Set("X-Portal-Session", sid)
		req.Header.Set(dpop.HeaderProof, signBrowserProof(t, key, http.MethodGet, url, nonce))
		req.Header.Set("X-Privileged-Action-Proof", withdrawal.Attempt.String())
		req.AddCookie(cookies[0])
		return req
	}
	challenge := httptest.NewRecorder()
	replica.Handler().ServeHTTP(challenge, request(t.Context(), ""))
	nonce := challenge.Header().Get(dpop.HeaderNonce)
	requireAdminNonce(t, challenge, nonce)
	checkBlockedPolicyWithdrawal(t, owner, replicaAdmin, replica.Handler(), request(t.Context(), nonce), withdrawal.Attempt)
	if _, err := owner.Exec(t.Context(), "INSERT INTO public.role_permissions VALUES('moderator','admin.users.read.pii')"); err != nil {
		t.Fatal(err)
	}
	if restored := invoke(http.MethodGet, adminPath, nil, withdrawal.Attempt.String()); restored.Code != http.StatusForbidden {
		t.Fatalf("restored permission revived proof from its previous revision: %d", restored.Code)
	}
	var invalidated bool
	if err := owner.QueryRow(t.Context(), `SELECT r.consumed IS NULL AND r.permission_revision<p.revision
		FROM privileged_auth.reauthentication r CROSS JOIN privileged_auth.action_policy p
		WHERE r.attempt=$1 AND p.singleton`, withdrawal.Attempt).Scan(&invalidated); err != nil || !invalidated {
		t.Fatalf("policy restoration changed the original proof state: %v", err)
	}

	nextOptions := call("/action-proof/options", map[string]any{"account": account, "purpose": purpose, "target": target}, cookies[0], sid)
	var nextAction privileged.LoginOptions
	if nextOptions.Code != http.StatusOK || json.Unmarshal(nextOptions.Body.Bytes(), &nextAction) != nil ||
		len(nextAction.Assertion.Challenge) != 32 {
		t.Fatalf("replacement contention assertion options returned %d", nextOptions.Code)
	}
	if verified := call("/action-proof/verify", map[string]any{
		"account": account, "operation": nextAction.Attempt,
		"response": json.RawMessage(signHardware(nextAction.Assertion.Challenge)), "purpose": purpose, "target": target,
	}, cookies[0], sid); verified.Code != http.StatusNoContent {
		t.Fatalf("replacement contention assertion verification returned %d", verified.Code)
	}
	restore, err := json.Marshal(map[string]string{"status": "active", "reason": "disposable fixture", "expected_revision": strconv.FormatInt(targetVersion+1, 10)})
	if err != nil {
		t.Fatal(err)
	}
	makeRestore := func(nonce string) *http.Request {
		url := hardware.Origin + adminPath + "/status"
		req := httptest.NewRequest(http.MethodPatch, url, bytes.NewReader(restore))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", hardware.Origin)
		req.Header.Set("X-Portal-Session", sid)
		req.Header.Set(dpop.HeaderProof, signBrowserProof(t, key, http.MethodPatch, url, nonce))
		req.Header.Set("X-Privileged-Action-Proof", nextAction.Attempt.String())
		req.AddCookie(cookies[0])
		return req
	}
	challenge = httptest.NewRecorder()
	replica.Handler().ServeHTTP(challenge, makeRestore(""))
	nonce = challenge.Header().Get(dpop.HeaderNonce)
	requireAdminNonce(t, challenge, nonce)
	waiting := makeRestore(nonce)
	return privileged.FixtureProtectedUse{
		Send: func(ctx context.Context) int {
			result := httptest.NewRecorder()
			replica.Handler().ServeHTTP(result, waiting.WithContext(ctx))
			return result.Code
		},
		Inspect: func() {
			var valid bool
			if err := owner.QueryRow(t.Context(), `SELECT u.status='suspended' AND u.lifecycle_revision=$2+1
				AND EXISTS (SELECT FROM privileged_auth.reauthentication WHERE attempt=$3 AND consumed IS NULL)
				AND NOT EXISTS (SELECT FROM public.event_outbox WHERE lifecycle_user_id=$1 AND lifecycle_revision>$2+1)
				FROM public.users u WHERE u.id=$1`, target, targetVersion, nextAction.Attempt).Scan(&valid); err != nil || !valid {
				t.Fatalf("replacement denial committed protected state or consumed the proof: %v", err)
			}
		},
	}
}

func requireAdminNonce(t *testing.T, r *httptest.ResponseRecorder, nonce string) {
	t.Helper()
	if r.Code != http.StatusUnauthorized || nonce == "" {
		t.Fatalf("protected use did not issue its DPoP nonce: %d", r.Code)
	}
}

func checkBlockedPolicyWithdrawal(t *testing.T, owner, admin *pgxpool.Pool, handler http.Handler, request *http.Request, proofID uuid.UUID) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	proofCommitted := make(chan struct{})
	resume := make(chan struct{})
	request = request.WithContext(context.WithValue(ctx, afterProofCommit{}, func(ctx context.Context) error {
		close(proofCommitted)
		select {
		case <-resume:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}))
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		done <- response
	}()
	select {
	case <-proofCommitted:
	case response := <-done:
		t.Fatalf("protected request failed before its DPoP commit: %d", response.Code)
	case <-ctx.Done():
		t.Fatal("protected request did not commit its DPoP proof")
	}
	policy, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = policy.Rollback(t.Context()) }()
	var blocker int32
	if err := policy.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&blocker); err != nil {
		t.Fatal(err)
	}
	var existing int
	countDisclosures := `SELECT count(*) FROM public.event_outbox
		WHERE admin_action AND payload::json->>'event_type'='admin.users.viewed'`
	if err := policy.QueryRow(ctx, countDisclosures).Scan(&existing); err != nil || existing != 1 {
		t.Fatalf("inspect committed disclosure audit: count %d, error %v", existing, err)
	}
	removed, err := policy.Exec(ctx, "DELETE FROM public.role_permissions WHERE role_id='moderator' AND permission_id='admin.users.read.pii'")
	if err != nil || removed.RowsAffected() != 1 {
		t.Fatalf("withdraw fixture permission: %v", err)
	}
	close(resume)
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err := owner.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity
			WHERE datname=current_database() AND usename=$1 AND $2=ANY(pg_blocking_pids(pid)))`,
			admin.Config().ConnConfig.User, blocker).Scan(&blocked); err != nil {
			t.Fatalf("observe protected request blocked on policy: %v", err)
		}
		if blocked {
			break
		}
		select {
		case response := <-done:
			t.Fatalf("protected request escaped policy lock: %d", response.Code)
		case <-ctx.Done():
			t.Fatal("protected request did not wait on the policy writer")
		case <-ticker.C:
		}
	}
	if err := policy.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case response := <-done:
		if response.Code != http.StatusForbidden || bytes.Contains(response.Body.Bytes(), []byte("mod-target@fixture.invalid")) {
			t.Fatalf("withdrawn policy allowed a protected disclosure: %d", response.Code)
		}
	case <-ctx.Done():
		t.Fatal("protected request did not complete after policy withdrawal")
	}
	var consumed bool
	if err := owner.QueryRow(ctx, "SELECT consumed IS NOT NULL FROM privileged_auth.reauthentication WHERE attempt=$1", proofID).Scan(&consumed); err != nil || consumed {
		t.Fatalf("policy denial consumed the proof: %v", err)
	}
	var disclosures int
	if err := owner.QueryRow(ctx, countDisclosures).Scan(&disclosures); err != nil || disclosures != existing {
		t.Fatalf("policy denial committed a disclosure audit: %v", err)
	}
}

type afterProofCommit struct{}

type observedProofStore struct{ *session.SQLAdmission }

func (s observedProofStore) Consume(ctx context.Context, realm string, proof *dpop.Proof, age, skew time.Duration) error {
	if err := s.SQLAdmission.Consume(ctx, realm, proof, age, skew); err != nil {
		return err
	}
	if observe, ok := ctx.Value(afterProofCommit{}).(func(context.Context) error); ok {
		return observe(ctx)
	}
	return nil
}

func checkPrivilegedDependencyFaults(t *testing.T, socket string, fixture map[string]string, primary *pgxpool.Pool,
	parent []byte, bootstrap, unavailable func() *httptest.ResponseRecorder) {
	t.Helper()
	control := func(stage string) {
		t.Helper()
		pipe, err := net.DialTimeout("unix", socket, time.Second) // #nosec G704 -- owned test controller Unix socket, a TCP address is not accepted
		if err != nil {
			t.Fatal("could not reach the isolated service controller")
		}
		defer func() { _ = pipe.Close() }()
		if err := pipe.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
			t.Fatal(err)
		}
		data := map[string]string{"stage": stage}
		if stage == "cache-foreign" {
			for key, value := range fixture {
				data[key] = value
			}
		}
		if err := json.NewEncoder(pipe).Encode(data); err != nil {
			t.Fatal("could not stage the owned service fault")
		}
		answer, err := bufio.NewReader(pipe).ReadString('\n')
		if err != nil || answer != "ok\n" {
			t.Fatalf("owned service fault %s did not complete", stage)
		}
	}
	assertLive := func(stage string) {
		t.Helper()
		result := bootstrap()
		if result.Code != http.StatusOK || !bytes.Equal(result.Body.Bytes(), parent) ||
			len(result.Result().Cookies()) != 0 {
			t.Fatalf("%s changed the original privileged parent: %d", stage, result.Code)
		}
	}
	control("cache-foreign")
	assertLive("foreign cache record")
	control("cache-down")
	assertLive("cache outage")
	control("cache-up")
	control("cache-foreign")
	control("database-down")
	response := unavailable()
	var refusal map[string]string
	if response.Code != http.StatusServiceUnavailable || len(response.Result().Cookies()) != 0 ||
		response.Header().Get("X-Portal-Session") != "" || json.Unmarshal(response.Body.Bytes(), &refusal) != nil ||
		len(refusal) != 1 || refusal["error"] != "temporarily_unavailable" {
		t.Fatalf("database outage authorized a private response: %d", response.Code)
	}
	control("database-up")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for primary.Ping(ctx) != nil {
		select {
		case <-ctx.Done():
			t.Fatal("owned PostgreSQL did not return")
		case <-ticker.C:
		}
	}
	assertLive("database restart")
}

func browserProof(t *testing.T, key *ecdsa.PrivateKey, url, nonce string) string {
	t.Helper()
	return signBrowserProof(t, key, http.MethodPost, url, nonce)
}

type fixtureAdminLimiter struct{}

func (fixtureAdminLimiter) Allow(context.Context, string, int, time.Duration) (bool, error) {
	return true, nil
}

func signBrowserProof(t *testing.T, key *ecdsa.PrivateKey, method, url, nonce string) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"htm": method, "htu": url, "iat": time.Now().Unix(), "jti": uuid.NewString(), "nonce": nonce,
	})
	if nonce == "" {
		delete(token.Claims.(jwt.MapClaims), "nonce")
	}
	token.Header["typ"] = "dpop+jwt"
	token.Header["jwk"] = map[string]string{
		"kty": "EC", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 32))),
		"y": base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, 32))),
	}
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}
