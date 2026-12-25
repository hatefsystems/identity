//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/crypto/password"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/dbprivilege"
	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/oidc/dpop"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/username"
	"github.com/hatefsystems/identity/apps/identity-api/internal/webauthn"
)

// Each pair of logins and the database are unique to this test. The actual
// provisioning file, catalog probes and separately authenticated pools are used.
func sessionRoleFixture(t *testing.T, f *realLoginFixture) (apiDSN, cleanupDSN string, identity session.PrimaryIdentity) {
	t.Helper()
	database := f.pool.Config().ConnConfig.Database
	makeRole := func() (string, string) {
		role := "session_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		quoted := pgx.Identifier{role}.Sanitize()
		secret := uuid.NewString()
		if _, err := f.pool.Exec(f.ctx, "CREATE ROLE "+quoted+" LOGIN NOINHERIT PASSWORD '"+secret+"'"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := f.pool.Exec(f.ctx, "DELETE FROM security_intent_access WHERE role_name=$1", role); err != nil {
				t.Error("could not retire owned session capability")
			}
			if _, err := f.pool.Exec(f.ctx, "DROP OWNED BY "+quoted+"; DROP ROLE "+quoted); err != nil {
				t.Error("could not retire owned session test login", err)
			}
		})
		u, err := url.Parse(os.Getenv("DATABASE_URL"))
		if err != nil {
			t.Fatal("invalid fixture URL")
		}
		u.Path = "/" + database
		u.User = url.UserPassword(role, secret)
		return role, u.String()
	}
	api, apiDSN := makeRole()
	cleanup, cleanupDSN := makeRole()
	grants, err := os.ReadFile("../../db/roles/session.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := strings.NewReplacer(`:"api_role"`, pgx.Identifier{api}.Sanitize(), `:"cleanup_role"`, pgx.Identifier{cleanup}.Sanitize()).Replace(string(grants))
	if _, err = f.pool.Exec(f.ctx, sql); err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(f.ctx, "INSERT INTO public.security_intent_access(role_name,subject,capability) VALUES($1,'identity.audit.logs','enqueue')", api); err != nil {
		t.Fatal(err)
	}
	digest := session.InstallationDigest(f.browser.origin, "identity.example", "required", "150ms", "true", bytes.Repeat([]byte{9}, 32), bytes.Repeat([]byte{7}, 32))
	if _, err = f.pool.Exec(f.ctx, "ALTER DATABASE "+pgx.Identifier{database}.Sanitize()+" SET identity.session_configuration_v1='"+hex.EncodeToString(digest[:])+"'"); err != nil {
		t.Fatal(err)
	}
	id := session.PrimaryIdentity{Installation: digest, Cluster: "identity-acceptance", Database: database, Role: api, Fence: func(context.Context) error { return nil }}
	return apiDSN, cleanupDSN, id
}

func sqlReplica(t *testing.T, f *realLoginFixture, pool *pgxpool.Pool, hook func(context.Context, pgx.Tx, session.FreshLogin) error) *Server {
	t.Helper()
	return sqlReplicaWithChallengeTTL(t, f, pool, hook, 5*time.Minute)
}

func sqlReplicaWithChallengeTTL(t *testing.T, f *realLoginFixture, pool *pgxpool.Pool, hook func(context.Context, pgx.Tx, session.FreshLogin) error, ttl time.Duration) *Server {
	t.Helper()
	admission, err := session.NewSQLAdmission(session.PrimaryDB{Pool: pool}, "browser:"+f.browser.origin, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	validator, err := dpop.NewAtomicValidator(admission)
	if err != nil {
		t.Fatal(err)
	}
	names, err := username.NewStore(pool, f.cipher, f.names.Normalizer())
	if err != nil {
		t.Fatal(err)
	}
	codec, err := session.NewCookieCodec(session.CookieConfig{Name: session.DefaultCookieName, Secure: true, TTL: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	auth := &session.SQLAuthority{Usernames: names, BindEmail: contactproof.BindPrimaryEmail(f.cipher), FreshLoginHookTx: hook, VerifyContact: func(ctx context.Context, q *db.Queries, subject uuid.UUID) error {
		for _, channel := range []string{contactproof.Email, contactproof.Phone} {
			ev, err := contactproof.Read(ctx, q, f.cipher, subject, channel)
			if err != nil {
				return err
			}
			if ev != nil {
				return nil
			}
		}
		return session.ErrAccountIneligible
	}}
	q := db.New(pool)
	wa, err := webauthn.New(webauthn.Config{RPID: "identity.example", RPDisplayName: "Identity", RPOrigins: []string{f.browser.origin}, ChallengeTTL: ttl, UserVerification: "required", MockChallengeKey: bytes.Repeat([]byte{9}, 32), AccountState: session.NewSQLAccountState(pool)}, q, q, &webauthn.SQLChallenges{Admission: admission, RPID: "identity.example", Authority: auth}, webauthn.WithTransacter(pool), webauthn.WithPrimaryEmailBinding(contactproof.BindPrimaryEmail(f.cipher)))
	if err != nil {
		t.Fatal(err)
	}
	return New(config.Config{Environment: "production", PortalOrigin: f.browser.origin}, slog.New(slog.NewTextHandler(io.Discard, nil)), Deps{WebAuthn: wa, SQLSessions: &SQLSessions{Login: &login.SQLLogin{Admission: admission, Authority: auth, Usernames: names}, Cookie: codec, Cipher: f.cipher, Ready: pool.Ping}, DPoPValidator: validator, PasswordLoginEnabled: true})
}

func sqlRequest(t *testing.T, s *Server, browser *portalTestClient, method, path string, body []byte, cookie *http.Cookie, sid string, bootstrap bool) *httptest.ResponseRecorder {
	t.Helper()
	return sqlRequestFrom(t, s, browser, "", method, path, body, cookie, sid, bootstrap)
}

func sqlRequestFrom(t *testing.T, s *Server, browser *portalTestClient, remote, method, path string, body []byte, cookie *http.Cookie, sid string, bootstrap bool) *httptest.ResponseRecorder {
	t.Helper()
	send := func(nonce string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		if remote != "" {
			req.RemoteAddr = remote
		}
		browser.prepare(req)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if sid != "" {
			req.Header.Set(portalSessionHeader, sid)
		}
		if bootstrap {
			req.Header.Set("X-Portal-Bootstrap", "1")
		}
		req.Header.Set(dpop.HeaderProof, browser.proof(t, req, nonce))
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		return w
	}
	w := send("")
	if w.Code == 401 && w.Header().Get("WWW-Authenticate") == `DPoP error="use_dpop_nonce"` {
		nonce := w.Header().Get("DPoP-Nonce")
		if nonce == "" {
			t.Fatal("missing challenge")
		}
		return send(nonce)
	}
	return w
}

func TestSQLSessionRetiredContactNoAuthorityIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	a := f.account(t, "dual", true)
	dsn, _, identity := sessionRoleFixture(t, f)
	contact, _ := f.historicalContactCode(t, a, "email", *a.user.Email, "login")
	pending := f.historicalContactPending(t, a, contactproof.Email, *a.user.Email, true)
	var replicas []*Server
	for range 2 {
		p, err := session.OpenSessionPrimary(f.ctx, dsn, identity)
		if err != nil {
			t.Fatal("SQL API role readiness", err)
		}
		t.Cleanup(p.Close)
		srv := sqlReplica(t, f, p, nil)
		deps := srv.deps
		// Even an explicitly supplied Redis login service cannot open a
		// second authentication or bootstrap lane in SQL authority mode.
		deps.Login, deps.SessionManager = f.service, f.manager
		replicas = append(replicas, New(srv.cfg, srv.logger, deps))
	}
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	for _, call := range []struct {
		path string
		body map[string]string
	}{
		{retiredCodeRequest, map[string]string{"username": a.name, "channel": "email"}},
		{retiredCodeVerify, map[string]string{"challenge": contact, "code": fixtureContactOTP}},
		// SQL mode does not yet mount MFA completion (T21A). The Redis-mode
		// HTTP suite exercises the shared route's bound historical 401.
		{loginMFAPath, map[string]string{"preauthentication": pending, "code": realLoginCode(t, a)}},
	} {
		ready, start := make(chan struct{}, 2), make(chan struct{})
		result := make(chan *httptest.ResponseRecorder, 2)
		for _, srv := range replicas {
			req := httptest.NewRequest(http.MethodPost, call.path, strings.NewReader(loginHTTPBody(t, call.body))).WithContext(ctx)
			f.browser.prepare(req)
			req.Header.Set(dpop.HeaderProof, f.browser.proof(t, req, ""))
			go func() {
				ready <- struct{}{}
				<-start
				r := httptest.NewRecorder()
				srv.Handler().ServeHTTP(r, req)
				result <- r
			}()
		}
		for range replicas {
			<-ready
		}
		close(start)
		for range replicas {
			select {
			case r := <-result:
				requireLoginHTTPDenial(t, r, http.StatusNotFound)
			case <-ctx.Done():
				t.Fatal("SQL replica did not reject a retired contact path")
			}
		}
	}
	for i, handle := range []string{contact, pending} {
		cookie := &http.Cookie{Name: session.DefaultCookieName, Value: handle, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
		for _, method := range []string{http.MethodHead, http.MethodGet} {
			intent := ""
			if method == http.MethodGet {
				// Supply a well-formed intent so cookie authority, not syntax,
				// decides the bootstrap request.
				intent = uuid.NewString()
			}
			r := sqlRequest(t, replicas[i], f.browser, method, "/api/v1/users/me", nil, cookie, intent, method == http.MethodGet)
			requireLoginHTTPDenial(t, r, http.StatusUnauthorized)
		}
	}
	// Read committed inventories from an independent owner connection, never
	// via the two request-serving transactions or their restricted roles.
	var issued bool
	if err := f.pool.QueryRow(f.ctx, `SELECT
		EXISTS(SELECT FROM session_auth.attempt) OR EXISTS(SELECT FROM session_auth.primary_evidence) OR
		EXISTS(SELECT FROM session_auth.preauth) OR EXISTS(SELECT FROM session_auth.accepted_step) OR
		EXISTS(SELECT FROM session_auth.code_burn) OR EXISTS(SELECT FROM session_auth.completion) OR
		EXISTS(SELECT FROM session_auth.browser_session) OR EXISTS(SELECT FROM session_auth.contact_code) OR
		EXISTS(SELECT FROM session_auth.admission_charge WHERE budget LIKE 'contact-%')`).Scan(&issued); err != nil || issued {
		t.Fatal("contact rejection committed SQL authority or code admission", err)
	}
	f.requireNoRedisLoginAuthority(t, []realLoginAccount{a}, "contact:login:challenge:"+contact, loginPendingRedisKey(t, pending))
}

func TestSQLSessionAuthorityReplicasIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	user := f.account(t, "password", false)
	mfa := f.account(t, "password", true)
	api, cleanup, id := sessionRoleFixture(t, f)
	open := func() *pgxpool.Pool {
		p, err := session.OpenSessionPrimary(f.ctx, api, id)
		if err != nil {
			t.Fatal("SQL API role readiness", err)
		}
		t.Cleanup(p.Close)
		return p
	}
	p1, p2 := open(), open()
	worker, err := pgxpool.New(f.ctx, cleanup)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(worker.Close)
	if err = dbprivilege.Check(f.ctx, worker, dbprivilege.Contract{Functions: []string{"session_auth.purge_expired(integer)"}}); err != nil {
		t.Fatal("cleanup privilege contract", err)
	}
	for _, q := range []string{"DELETE FROM session_auth.attempt WHERE false", "UPDATE session_auth.primary_evidence SET verified=verified WHERE false", "INSERT INTO session_auth.factor_generation DEFAULT VALUES", "SELECT session_auth.purge_expired(1)", "SELECT nextval('public.account_auth_epoch_seq')"} {
		_, e := p1.Exec(f.ctx, q)
		var pgerr *pgconn.PgError
		if !errors.As(e, &pgerr) || pgerr.Code != "42501" {
			t.Fatalf("expected insufficient privilege, got %v", e)
		}
	}
	if _, err = worker.Exec(f.ctx, "SELECT FROM session_auth.browser_session"); err == nil {
		t.Fatal("cleanup login read private sessions")
	}
	var purged int
	if err = worker.QueryRow(f.ctx, "SELECT session_auth.purge_expired(200)").Scan(&purged); err != nil || purged != 0 {
		t.Fatal("empty purge", purged, err)
	}
	var firstHooks atomic.Int32
	s1 := sqlReplica(t, f, p1, func(ctx context.Context, tx pgx.Tx, login session.FreshLogin) error {
		var state string
		if err := tx.QueryRow(ctx, "SELECT state FROM session_auth.attempt WHERE attempt_id=$1", login.Attempt).Scan(&state); err != nil {
			return err
		}
		if state != "direct" {
			return errors.New("normal disposition missing inside hook")
		}
		firstHooks.Add(1)
		return nil
	})
	s2 := sqlReplica(t, f, p2, nil)
	signIn := func(s *Server, a realLoginAccount) *httptest.ResponseRecorder {
		b, err := json.Marshal(map[string]string{"identifier_type": "username", "identifier": a.name, "password": a.secret})
		if err != nil {
			t.Fatal(err)
		}
		return sqlRequest(t, s, f.browser, "POST", "/api/v1/auth/login", b, nil, "", false)
	}
	// A fully valid session from the former manager, including the current
	// browser's proof key and the live account version, has no SQL parent.
	legacy := &realPasswordFixture{realLoginFixture: f}
	old, oldCookies := legacy.issue(t, user, session.MethodPassword)
	if r := sqlRequest(t, s2, f.browser, "HEAD", "/api/v1/users/me", nil, oldCookies[0], "", false); r.Code != 401 || r.Header().Get(portalSessionHeader) != "" {
		t.Fatalf("Redis-only session reached SQL discovery, status %d", r.Code)
	}
	if r := sqlRequest(t, s1, f.browser, "GET", "/api/v1/users/me", nil, oldCookies[0], old.ID, true); r.Code != 401 {
		t.Fatalf("Redis-only session reached private GET, status %d", r.Code)
	}
	// Holding a preauth allocation must not serialize direct logins for
	// independent accounts.
	allocation, err := p2.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = allocation.Rollback(f.ctx) }()
	if _, err = session.LockSQLAccountTx(f.ctx, allocation, mfa.user.ID, true); err != nil {
		t.Fatal(err)
	}
	normal := signIn(s1, user)
	if err = allocation.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if normal.Code != 204 || normal.Header().Get("X-Portal-Subject") != user.user.ID.String() || firstHooks.Load() != 1 {
		t.Fatalf("normal login status %d, hook %d", normal.Code, firstHooks.Load())
	}
	sid := normal.Header().Get(portalSessionHeader)
	cookies := normal.Result().Cookies()
	if _, err = uuid.Parse(sid); err != nil || len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("invalid normal delivery")
	}
	cookie := cookies[0]
	lastSeen := func() time.Time {
		var at time.Time
		if err := f.pool.QueryRow(f.ctx, "SELECT last_seen FROM session_auth.browser_session WHERE sid=$1", sid).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	initial := lastSeen()
	for _, method := range []string{"HEAD", "GET"} {
		intent := ""
		if method == "GET" {
			intent = sid
		}
		r := sqlRequest(t, s2, f.browser, method, "/api/v1/users/me", nil, cookie, intent, method == "GET")
		if r.Code != 200 {
			t.Fatalf("cross-replica %s status %d", method, r.Code)
		}
		if method == "HEAD" && (r.Body.Len() != 0 || r.Header().Get(portalSessionHeader) != sid || r.Header().Get("X-Portal-Subject") != user.user.ID.String()) {
			t.Fatal("HEAD binding or body")
		}
	}
	if !lastSeen().Equal(initial) {
		t.Fatal("bootstrap renewed idle")
	}
	if r := sqlRequest(t, s2, f.browser, "GET", "/api/v1/users/me", nil, cookie, uuid.NewString(), true); r.Code != 409 {
		t.Fatalf("wrong SID %d", r.Code)
	}
	second := signIn(s2, user)
	if second.Code != 204 || second.Header().Get(portalSessionHeader) == sid {
		t.Fatalf("independent login %d", second.Code)
	}
	// Failure of the mandatory reserved intent must restore explicit revocation.
	if _, err := f.pool.Exec(f.ctx, `CREATE FUNCTION session_intent_fixture_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic mandatory intent failure'; END $$;
CREATE TRIGGER session_intent_fixture_failure BEFORE INSERT ON event_outbox FOR EACH ROW WHEN (NEW.security_change) EXECUTE FUNCTION session_intent_fixture_failure()`); err != nil {
		t.Fatal(err)
	}
	if r := sqlRequest(t, s1, f.browser, "DELETE", "/api/v1/users/me/sessions/"+second.Header().Get(portalSessionHeader), nil, cookie, sid, false); r.Code != 503 || len(r.Result().Cookies()) != 0 {
		t.Fatal("failed revocation intent released success or session invalidation")
	}
	var revoked bool
	if err := f.pool.QueryRow(f.ctx, "SELECT revoked IS NOT NULL FROM session_auth.browser_session WHERE sid=$1",
		second.Header().Get(portalSessionHeader)).Scan(&revoked); err != nil || revoked {
		t.Fatalf("failed intent did not preserve committed session state: revoked=%t, %v", revoked, err)
	}
	if r := sqlRequest(t, s2, f.browser, "HEAD", "/api/v1/users/me", nil, second.Result().Cookies()[0], "", false); r.Code != 200 {
		t.Fatalf("session preserved by rollback failed cross-replica HEAD: %d", r.Code)
	}
	if r := signIn(s2, user); r.Code != 503 || r.Header().Get("Set-Cookie") != "" || r.Header().Get(portalSessionHeader) != "" {
		t.Fatal("failed issuance intent released authority")
	}
	var normalCount int
	if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.browser_session WHERE account=$1", user.user.ID).Scan(&normalCount); err != nil || normalCount != 2 {
		t.Fatal("failed issuance retained normal authority", err)
	}
	if _, err := f.pool.Exec(f.ctx, "DROP TRIGGER session_intent_fixture_failure ON event_outbox; DROP FUNCTION session_intent_fixture_failure()"); err != nil {
		t.Fatal(err)
	}
	if r := sqlRequest(t, s1, f.browser, "DELETE", "/api/v1/users/me/sessions/"+second.Header().Get(portalSessionHeader), nil, cookie, sid, false); r.Code != 204 {
		t.Fatalf("owner revocation %d", r.Code)
	}
	for _, target := range []string{second.Header().Get(portalSessionHeader), uuid.NewString()} {
		if r := sqlRequest(t, s1, f.browser, "DELETE", "/api/v1/users/me/sessions/"+target, nil, cookie, sid, false); r.Code != http.StatusNotFound || len(r.Result().Cookies()) != 0 {
			t.Fatalf("inactive target invalidated the actor, status %d", r.Code)
		}
	}
	if r := sqlRequest(t, s2, f.browser, "HEAD", "/api/v1/users/me", nil, second.Result().Cookies()[0], "", false); r.Code != 401 {
		t.Fatalf("revoked session %d", r.Code)
	}
	if r := sqlRequest(t, s2, f.browser, "POST", "/api/v1/auth/logout", nil, cookie, "", false); r.Code != http.StatusConflict || len(r.Result().Cookies()) != 0 {
		t.Fatalf("live logout ignored session intent, status %d", r.Code)
	}
	if r := sqlRequest(t, s2, f.browser, "POST", "/api/v1/auth/logout", nil, second.Result().Cookies()[0], "", false); r.Code != http.StatusNoContent || len(r.Result().Cookies()) != 1 || r.Result().Cookies()[0].MaxAge != -1 {
		t.Fatalf("inactive cookie logout was not idempotent, status %d", r.Code)
	}
	pending := signIn(s1, mfa)
	if pending.Code != 200 || len(pending.Result().Cookies()) != 0 || pending.Header().Get(portalSessionHeader) != "" || firstHooks.Load() != 1 {
		t.Fatalf("preauth disposition %d", pending.Code)
	}
	var pendingWire struct {
		Handle string `json:"preauthentication"`
	}
	if json.Unmarshal(pending.Body.Bytes(), &pendingWire) != nil || pendingWire.Handle == "" {
		t.Fatal("missing preauthentication")
	}
	pendingCookie := http.Cookie{Name: session.DefaultCookieName, Value: pendingWire.Handle, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if r := sqlRequest(t, s2, f.browser, "HEAD", "/api/v1/users/me", nil, &pendingCookie, "", false); r.Code != http.StatusUnauthorized || r.Header().Get(portalSessionHeader) != "" {
		t.Fatal("preauthentication reached normal discovery")
	}
	for _, path := range []string{loginMFAPath, "/api/v1/auth/webauthn/register/verify"} {
		r := sqlRequest(t, s1, f.browser, "POST", path, []byte("{}"), cookie, sid, false)
		if r.Code != 404 && r.Code != 405 {
			t.Fatalf("unintegrated route %s status %d", path, r.Code)
		}
	}
	failing := sqlReplica(t, f, p1, func(context.Context, pgx.Tx, session.FreshLogin) error { return errors.New("abort staged login") })
	r := signIn(failing, user)
	if r.Code < 400 || r.Header().Get("Set-Cookie") != "" || r.Header().Get(portalSessionHeader) != "" {
		t.Fatal("rollback released authority")
	}
	var n int
	if err = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.browser_session WHERE account=$1", user.user.ID).Scan(&n); err != nil || n != 2 {
		t.Fatal("rollback graph", n, err)
	}
	if _, err = f.pool.Exec(f.ctx, "INSERT INTO roles(id,description) VALUES('session_test_operator','fixture')"); err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(f.ctx, "INSERT INTO user_roles(user_id,role_id) VALUES($1,'session_test_operator')", user.user.ID); err != nil {
		t.Fatal(err)
	}
	if r := sqlRequest(t, s2, f.browser, "HEAD", "/api/v1/users/me", nil, cookie, "", false); r.Code != 401 {
		t.Fatal("promoted subject retained a normal parent")
	}
	if r := signIn(s2, user); r.Code != 401 || r.Header().Get("Set-Cookie") != "" {
		t.Fatal("privileged login used the ordinary branch")
	}

}

func TestSQLPasskeyAndPreauthConcurrencyIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	subject := f.account(t, "dual", true)
	passkeys := &realPasswordFixture{realLoginFixture: f}
	authenticator := passkeys.authenticator(t, subject)
	api, _, id := sessionRoleFixture(t, f)
	open := func() *Server {
		p, err := session.OpenSessionPrimary(f.ctx, api, id)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		return sqlReplica(t, f, p, nil)
	}
	one, two := open(), open()
	begin := func(account realLoginAccount, named bool) *protocol.CredentialAssertion {
		body := []byte("{}")
		if named {
			body, _ = json.Marshal(map[string]string{"identifier_type": "email", "identifier": *account.user.Email})
		}
		r := sqlRequest(t, one, f.browser, "POST", "/api/v1/auth/webauthn/login/generate-options", body, nil, "", false)
		if r.Code != 200 {
			t.Fatalf("begin SQL passkey %d", r.Code)
		}
		options := new(protocol.CredentialAssertion)
		if err := json.Unmarshal(r.Body.Bytes(), options); err != nil {
			t.Fatal(err)
		}
		return options
	}
	finish := func(s *Server, body []byte) *httptest.ResponseRecorder {
		return sqlRequest(t, s, f.browser, "POST", "/api/v1/auth/webauthn/login/verify", body, nil, "", false)
	}
	ordinary := f.account(t, "dual", false)
	ordinaryKey := passkeys.authenticator(t, ordinary)
	for _, named := range []bool{true, false} {
		r := finish(two, passkeys.assertion(t, ordinaryKey, begin(ordinary, named), true))
		if r.Code != http.StatusNoContent || len(r.Result().Cookies()) != 1 || r.Header().Get("X-Portal-Subject") != ordinary.user.ID.String() {
			t.Fatalf("ordinary UV assertion (named=%t) status %d", named, r.Code)
		}
	}
	requireLoginHTTPDenial(t, finish(two, passkeys.assertion(t, authenticator, begin(subject, true), false)), http.StatusUnauthorized)
	alternateBrowser := newPortalTestClient(t, f.browser.origin)
	body := passkeys.assertion(t, authenticator, begin(subject, false), true)
	requireLoginHTTPDenial(t, sqlRequest(t, two, alternateBrowser, "POST", "/api/v1/auth/webauthn/login/verify", body, nil, "", false), http.StatusUnauthorized)
	result := make(chan *httptest.ResponseRecorder, 2)
	for _, api := range []*Server{one, two} {
		go func() { result <- finish(api, body) }()
	}
	winners := 0
	var pending struct {
		Handle string `json:"preauthentication"`
	}
	for range 2 {
		r := <-result
		if r.Code == 200 {
			winners++
			if err := json.Unmarshal(r.Body.Bytes(), &pending); err != nil {
				t.Fatal(err)
			}
		} else {
			requireLoginHTTPDenial(t, r, http.StatusUnauthorized)
		}
		if r.Header().Get("Set-Cookie") != "" {
			t.Fatal("MFA-required passkey released cookie")
		}
	}
	if winners != 1 || pending.Handle == "" {
		t.Fatalf("expected one successful primary, got %d", winners)
	}
	var count int64
	if err := f.pool.QueryRow(f.ctx, "SELECT sign_count FROM webauthn_credentials WHERE id=$1", authenticator.id).Scan(&count); err != nil || count != int64(passkeys.count) {
		t.Fatal("counter and disposition", count, err)
	}
	key, err := session.DecodeThumbprint(f.browser.jkt)
	if err != nil {
		t.Fatal(err)
	}
	keys := []session.CodeKey{{Version: 2, Key: bytes.Repeat([]byte{2}, 32)}, {Version: 1, Key: bytes.Repeat([]byte{1}, 32)}}
	a := one.deps.SQLSessions.Login.Authority
	primary := one.deps.SQLSessions.Login.Admission.Primary
	alternate := two.deps.SQLSessions.Login.Admission.Primary
	if _, err = a.ReservePreauth(f.ctx, primary, pending.Handle, bytes.Repeat([]byte{3}, 32), "012345", keys); err == nil {
		t.Fatal("wrong JKT claimed source")
	}
	claim, err := a.ReservePreauth(f.ctx, primary, pending.Handle, key, "012345", keys)
	if err != nil {
		t.Fatal("reserve", err)
	}
	if err = session.RejectPreauth(f.ctx, alternate, claim); err != nil {
		t.Fatal("definitive rejection", err)
	}
	if _, err = a.ReservePreauth(f.ctx, alternate, pending.Handle, key, "012345", keys[:1]); !errors.Is(err, session.ErrAccountIneligible) {
		t.Fatal("rotated replay", err)
	}
	claim, err = a.ReservePreauth(f.ctx, alternate, pending.Handle, key, "000001", keys)
	if err != nil {
		t.Fatal(err)
	}
	var attempts int
	if err = f.pool.QueryRow(f.ctx, "SELECT attempts FROM session_auth.preauth WHERE attempt_id=$1", claim.Source).Scan(&attempts); err != nil || attempts != 3 {
		t.Fatal("durable charges", attempts, err)
	}

	// T21A owns the real factor verifier. Its transaction seam is exercised
	// using an explicit enabled-generation and matcher-result fixture here.
	if _, err = f.pool.Exec(f.ctx, "INSERT INTO session_auth.factor_generation VALUES($1,1,true)", subject.user.ID); err != nil {
		t.Fatal(err)
	}
	var delivered session.SQLDelivery
	err = primary.Transaction(f.ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, e := session.LockSQLAccountTx(ctx, tx, claim.Subject, false); e != nil {
			return e
		}
		q := db.New(tx)
		if _, e := q.LockSessionAttempt(ctx, claim.Source); e != nil {
			return e
		}
		if _, e := q.LockSessionPreauth(ctx, claim.Source); e != nil {
			return e
		}
		at, e := q.SessionDecisionTime(ctx)
		if e != nil {
			return e
		}
		step := at.Time.Unix() / 30
		if e = q.RecordAcceptedStep(ctx, db.RecordAcceptedStepParams{Account: claim.Subject, Generation: 1, Step: step, Accepted: at, ValidThrough: pgtype.Timestamptz{Time: time.Unix((step+2)*30, 0), Valid: true}, Purpose: "login", SourceID: claim.Source}); e != nil {
			return e
		}
		delivered, e = a.CompleteNormalTx(ctx, tx, claim.Subject, claim.Source, claim.Owner, key, session.Metadata{})
		if e != nil {
			return e
		}
		return session.CheckDecisionDeadlineTx(ctx, tx, delivered.DecisionUntil)
	})
	if err != nil || delivered.Cookie == "" {
		t.Fatal("fixture finalizer", err)
	}
	if _, err = a.ReservePreauth(f.ctx, primary, pending.Handle, key, "000002", keys); err == nil {
		t.Fatal("spent preauth reusable")
	}
	r := sqlRequest(t, two, f.browser, "HEAD", "/api/v1/users/me", nil, &http.Cookie{Name: session.DefaultCookieName, Value: delivered.Cookie, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}, "", false)
	if r.Code != 200 {
		t.Fatalf("completed fixture parent %d", r.Code)
	}
	if _, err = f.pool.Exec(f.ctx, "UPDATE session_auth.factor_generation SET generation=generation+1 WHERE account=$1", claim.Subject); err != nil {
		t.Fatal(err)
	}
	r = sqlRequest(t, two, f.browser, "HEAD", "/api/v1/users/me", nil, &http.Cookie{Name: session.DefaultCookieName, Value: delivered.Cookie, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}, "", false)
	if r.Code != 401 {
		t.Fatalf("replaced generation %d", r.Code)
	}
}

func TestSQLPasswordPrimaryMatrixIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	active := f.account(t, "password_only", false)
	missing := f.account(t, "passkey_only", false)
	unsupported := f.account(t, "password_only", false)
	former := f.account(t, "password_only", false)
	inactive := f.account(t, "password_only", false)
	policyAccount := f.account(t, "password_only", false)
	exactPhrase := strings.Join([]string{"  e\u0301", "فارسی", "fixture", "phrase  "}, " ")
	hash, err := password.HashContext(f.ctx, exactPhrase)
	if err != nil {
		t.Fatal(err)
	}
	for _, update := range []struct {
		sql  string
		args []any
	}{
		{"UPDATE users SET password_hash=$2 WHERE id=$1", []any{active.user.ID, hash}},
		{"UPDATE users SET password_hash=$2 WHERE id=$1", []any{unsupported.user.ID, "$argon2id$v=16$m=65536,t=3,p=4$unused$unused"}},
		{"UPDATE users SET status='suspended' WHERE id=$1", []any{inactive.user.ID}},
	} {
		if _, err := f.pool.Exec(f.ctx, update.sql, update.args...); err != nil {
			t.Fatal(err)
		}
	}
	var governedWithoutRole bool
	if err := f.pool.QueryRow(f.ctx, `SELECT privileged_auth.enter_governance(id,auth_version)>auth_version
		AND NOT EXISTS(SELECT FROM user_roles WHERE user_id=users.id) FROM users WHERE id=$1`,
		former.user.ID).Scan(&governedWithoutRole); err != nil || !governedWithoutRole {
		t.Fatalf("former-governed fixture failed to enter governance without membership: %v", err)
	}
	const unassigned = "ناشناخته"
	if _, err := f.names.Lookup(f.ctx, unassigned); !errors.Is(err, username.ErrNotFound) {
		t.Fatalf("expected a valid unassigned username: %v", err)
	}
	dsn, _, id := sessionRoleFixture(t, f)
	pool, err := session.OpenSessionPrimary(f.ctx, dsn, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	api := sqlReplica(t, f, pool, nil)
	attempt := func(replica *Server, name, supplied string) *httptest.ResponseRecorder {
		return sqlRequest(t, replica, f.browser, "POST", "/api/v1/auth/login",
			[]byte(loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": name, "password": supplied})), nil, "", false)
	}
	for _, vector := range []struct{ description, name, supplied string }{
		{"invalid spelling", "unknown", exactPhrase},
		{"unassigned username", unassigned, exactPhrase},
		{"empty password", active.name, ""},
		{"trimmed password", active.name, strings.TrimSpace(exactPhrase)},
		{"normalized password", active.name, strings.Replace(exactPhrase, "e\u0301", "é", 1)},
		{"case folded password", active.name, strings.ToUpper(exactPhrase)},
		{"email in username field", *active.user.Email, exactPhrase},
		{"missing password credential", missing.name, missing.secret},
		{"unsupported password credential", unsupported.name, unsupported.secret},
		{"governed without membership", former.name, former.secret},
		{"inactive account", inactive.name, inactive.secret},
	} {
		t.Run(vector.description, func(t *testing.T) {
			r := attempt(api, vector.name, vector.supplied)
			requireLoginHTTPDenial(t, r, http.StatusUnauthorized)
			if strings.TrimSpace(r.Body.String()) != `{"error":"invalid_credentials"}` {
				t.Fatal("denial disclosed account or credential configuration")
			}
		})
	}
	// T04A lookup accepts the canonical equivalent Arabic Yeh without touching
	// the decomposed, mixed-script, space-delimited password.
	alias := strings.ReplaceAll(active.name, "ی", "ي")
	r := attempt(api, alias, exactPhrase)
	if r.Code != http.StatusNoContent || r.Header().Get("X-Portal-Subject") != active.user.ID.String() || len(r.Result().Cookies()) != 1 {
		t.Fatalf("exact-byte password failed canonical username lookup: %d", r.Code)
	}
	var issued int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM session_auth.primary_evidence p JOIN session_auth.browser_session s USING(attempt_id,account)
		WHERE p.account=$1 AND p.method='password' AND NOT p.uv AND p.version=p.credential_generation`, active.user.ID).Scan(&issued); err != nil || issued != 1 {
		t.Fatalf("wrong committed password evidence: %d, %v", issued, err)
	}
	replicaPool, err := session.OpenSessionPrimary(f.ctx, dsn, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(replicaPool.Close)
	replica := sqlReplica(t, f, replicaPool, nil)
	for range 5 {
		requireLoginHTTPDenial(t, attempt(api, active.name, "wrong fixture password"), http.StatusUnauthorized)
	}
	requireLoginHTTPDenial(t, attempt(replica, alias, exactPhrase), http.StatusTooManyRequests)
	unknownPolicyDigest := sha256.Sum256([]byte("disposable unrecognized session policy"))
	if _, err := f.pool.Exec(f.ctx, "UPDATE session_auth.policy SET revision=revision+1,rules_hash=$1", unknownPolicyDigest[:]); err != nil {
		t.Fatal(err)
	}
	requireLoginHTTPDenial(t, attempt(replica, policyAccount.name, policyAccount.secret), http.StatusServiceUnavailable)
	if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.browser_session WHERE account IN ($1,$2)", active.user.ID, policyAccount.user.ID).Scan(&issued); err != nil || issued != 1 {
		t.Fatalf("unrecognized policy issued authority: %d, %v", issued, err)
	}
}

// Pause before the deciding account lock, after the source reservation and
// verifier have run. The tracer never changes any PostgreSQL result.
type primaryDecisionBarrier struct {
	skip    int32
	locks   atomic.Int32
	entered chan struct{}
	release chan struct{}
}

func (b *primaryDecisionBarrier) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if q.SQL == "SELECT pg_advisory_xact_lock($1::bigint)" && b.locks.Add(1) == b.skip+1 {
		close(b.entered)
		select {
		case <-b.release:
		case <-ctx.Done():
		}
	}
	return ctx
}

func (*primaryDecisionBarrier) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestSQLPrimaryDecisionAfterSecurityMutationIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	dsn, _, id := sessionRoleFixture(t, f)
	base, err := session.OpenSessionPrimary(f.ctx, dsn, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(base.Close)
	other := sqlReplica(t, f, base, nil)
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO roles(id,description) VALUES('t18_fixture_operator','fixture')"); err != nil {
		t.Fatal(err)
	}
	replacedHash, err := password.HashContext(f.ctx, strings.Join([]string{"replacement", "fixture", "phrase", "for", "rotation"}, "-"))
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []struct {
		name, mutation string
		arg            any
		passkey        bool
		initialMFA     bool
	}{
		{"email_password_replaced", "UPDATE users SET email=$2 WHERE id=$1", "new-mail@fixture.invalid", false, false},
		{"email_password_unverified", "DELETE FROM contact_verification_evidence WHERE user_id=$1 AND channel='email'", nil, false, false},
		{"email_named_removed", "UPDATE users SET email=NULL WHERE id=$1", nil, true, false},
		{"password_removed", "UPDATE users SET password_hash=NULL, auth_version=auth_version+1 WHERE id=$1", nil, false, false},
		{"password_changed", "UPDATE users SET password_hash=$2, auth_version=auth_version+1 WHERE id=$1", replacedHash, false, false},
		{"required_mfa", "UPDATE users SET is_mfa_enabled=true, auth_version=auth_version+1 WHERE id=$1", nil, false, false},
		{"mfa_disabled", "UPDATE users SET is_mfa_enabled=false, auth_version=auth_version+1 WHERE id=$1", nil, false, true},
		{"role_promotion_password", "INSERT INTO user_roles(user_id,role_id) VALUES($1,'t18_fixture_operator')", nil, false, false},
		{"role_promotion_passkey", "INSERT INTO user_roles(user_id,role_id) VALUES($1,'t18_fixture_operator')", nil, true, false},
		{"governed_entered", "SELECT privileged_auth.enter_governance(id, auth_version) FROM users WHERE id=$1", nil, false, false},
		{"suspension", "UPDATE users SET status='suspended', auth_version=auth_version+1 WHERE id=$1", nil, true, false},
		{"credential_removed", "DELETE FROM webauthn_credentials WHERE id=$1", nil, true, false},
		{"security_revision", "UPDATE users SET auth_version=auth_version+1 WHERE id=$1", nil, true, false},
		{"source_expiry", "", nil, true, false},
	} {
		t.Run(spec.name, func(t *testing.T) {
			account := f.account(t, "dual", spec.initialMFA)
			barrier := &primaryDecisionBarrier{skip: 1, entered: make(chan struct{}), release: make(chan struct{})}
			path := "/api/v1/auth/login"
			body := []byte(loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": account.name, "password": account.secret}))
			if strings.HasPrefix(spec.name, "email_password") {
				body = []byte(loginHTTPBody(t, map[string]string{"identifier_type": "email", "identifier": *account.user.Email, "password": account.secret}))
			}
			var target any = account.user.ID
			var credID []byte
			var sourceDeadline time.Time
			if spec.passkey {
				barrier.skip = 0 // Discoverable reservations have no selected account.
				passkeys := &realPasswordFixture{realLoginFixture: f}
				authenticator := passkeys.authenticator(t, account)
				credID = authenticator.id
				startAPI := other
				if spec.mutation == "" {
					startAPI = sqlReplicaWithChallengeTTL(t, f, base, nil, 650*time.Millisecond)
				}
				optionBody := []byte("{}")
				if spec.name == "email_named_removed" {
					barrier.skip = 1
					optionBody = []byte(loginHTTPBody(t, map[string]string{"identifier_type": "email", "identifier": *account.user.Email}))
				}
				start := sqlRequest(t, startAPI, f.browser, "POST", "/api/v1/auth/webauthn/login/generate-options", optionBody, nil, "", false)
				var options protocol.CredentialAssertion
				if start.Code != http.StatusOK || json.Unmarshal(start.Body.Bytes(), &options) != nil {
					t.Fatalf("cannot start SQL passkey ceremony: %d", start.Code)
				}
				path = "/api/v1/auth/webauthn/login/verify"
				body = passkeys.assertion(t, authenticator, &options, true)
				if spec.mutation == "" {
					digest := sha256.Sum256(options.Response.Challenge)
					if err := f.pool.QueryRow(f.ctx, "SELECT deadline FROM session_auth.attempt WHERE challenge_hash=$1", digest[:]).Scan(&sourceDeadline); err != nil {
						t.Fatal(err)
					}
				}
				if spec.name == "credential_removed" {
					target = authenticator.id
				}
			}
			cfg := base.Config()
			cfg.ConnConfig.Tracer = barrier
			pool, err := pgxpool.NewWithConfig(f.ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(pool.Close)
			api := sqlReplica(t, f, pool, nil)
			ctx, cancel := context.WithTimeout(f.ctx, 3*time.Second)
			defer cancel()
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- sqlRequest(t, api, f.browser, "POST", path, body, nil, "", false) }()
			select {
			case <-barrier.entered:
			case r := <-done:
				t.Fatalf("authentication returned %d before the deciding lock", r.Code)
			case <-ctx.Done():
				t.Fatal("authentication did not reach its deciding lock")
			}
			hold, err := f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = hold.Rollback(ctx) }()
			if _, err := session.LockSQLAccountTx(ctx, hold, account.user.ID, false); err != nil {
				t.Fatal(err)
			}
			if spec.mutation != "" {
				var args []any
				if spec.arg != nil {
					args = []any{target, spec.arg}
				} else {
					args = []any{target}
				}
				if tag, err := hold.Exec(ctx, spec.mutation, args...); err != nil || tag.RowsAffected() != 1 {
					t.Fatalf("fixture mutation failed: %v, %v", tag, err)
				}
			} else if _, err := hold.Exec(ctx, "SELECT pg_sleep(GREATEST(0,extract(epoch FROM ($1::timestamptz-clock_timestamp()))))", sourceDeadline.Add(-70*time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			close(barrier.release)
			for {
				var blocked bool
				if err := f.pool.QueryRow(ctx, "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1::integer=ANY(pg_blocking_pids(pid)))", hold.Conn().PgConn().PID()).Scan(&blocked); err != nil {
					t.Fatal(err)
				}
				if blocked {
					break
				}
				select {
				case r := <-done:
					t.Fatalf("authentication returned %d without a witnessed wait", r.Code)
				case <-ctx.Done():
					t.Fatal("no PostgreSQL lock wait observed")
				case <-time.After(2 * time.Millisecond):
				}
			}
			if spec.mutation == "" {
				var beforeDeadline bool
				if err := hold.QueryRow(ctx, "SELECT clock_timestamp() < $1::timestamptz", sourceDeadline).Scan(&beforeDeadline); err != nil || !beforeDeadline {
					t.Fatalf("lock wait was not witnessed before expiry: %v", err)
				}
				if _, err := hold.Exec(ctx, "SELECT pg_sleep(GREATEST(0,extract(epoch FROM ($1::timestamptz-clock_timestamp()))))", sourceDeadline.Add(5*time.Millisecond)); err != nil {
					t.Fatal(err)
				}
			}
			if err := hold.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case r := <-done:
				requireLoginHTTPDenial(t, r, http.StatusUnauthorized)
			case <-ctx.Done():
				t.Fatal("authentication did not finish")
			}
			var noAuthority bool
			if err := f.pool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM session_auth.primary_evidence WHERE account=$1)
				AND NOT EXISTS(SELECT FROM session_auth.preauth WHERE account=$1)
				AND NOT EXISTS(SELECT FROM session_auth.browser_session WHERE account=$1)`, account.user.ID).Scan(&noAuthority); err != nil || !noAuthority {
				t.Fatalf("stale login committed authority: %v", err)
			}
			if spec.passkey && spec.name != "credential_removed" {
				var signCount int64
				if err := f.pool.QueryRow(ctx, "SELECT sign_count FROM webauthn_credentials WHERE id=$1", credID).Scan(&signCount); err != nil || signCount != 0 {
					t.Fatalf("denied passkey login advanced sign_count: %d, %v", signCount, err)
				}
			}
		})
	}
}

// lostCommitConn injects a transport failure on the single COMMIT following a
// successful normal-login hook. The database independently witnesses whether
// that commit arrived; neither outcome can release a cookie to the HTTP caller.
type lostCommitConn struct {
	net.Conn
	arm          *atomic.Bool
	committed    bool
	discardReply atomic.Bool
}

func (c *lostCommitConn) Write(data []byte) (int, error) {
	if len(data) > 5 && data[0] == 'Q' && bytes.EqualFold(data[5:], []byte("commit\x00")) && c.arm.CompareAndSwap(true, false) {
		if !c.committed {
			// Model a transport that accepted the write, then disconnected before
			// PostgreSQL received it. A failed zero-byte write is a known rollback.
			_ = c.Close()
			return len(data), nil
		}
		c.discardReply.Store(true)
	}
	return c.Conn.Write(data)
}
func (c *lostCommitConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.discardReply.Load() && n > 0 {
		_ = c.Close()
		return 0, io.ErrUnexpectedEOF
	}
	return n, err
}

func TestSQLSessionUnknownCommitIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	user := f.account(t, "password", false)
	dsn, _, id := sessionRoleFixture(t, f)
	seed, err := session.OpenSessionPrimary(f.ctx, dsn, id)
	if err != nil {
		t.Fatal(err)
	}
	base := seed.Config()
	seed.Close()
	for _, committed := range []bool{false, true} {
		cfg := base.Copy()
		var armed atomic.Bool
		dial := cfg.ConnConfig.DialFunc
		cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &lostCommitConn{Conn: conn, arm: &armed, committed: committed}, nil
		}
		p, err := pgxpool.NewWithConfig(f.ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Ping(f.ctx); err != nil {
			t.Fatal("warm restricted fault-injection connection", err)
		}
		api := sqlReplica(t, f, p, func(context.Context, pgx.Tx, session.FreshLogin) error { armed.Store(true); return nil })
		body, err := json.Marshal(map[string]string{"identifier_type": "username", "identifier": user.name, "password": user.secret})
		if err != nil {
			t.Fatal(err)
		}
		r := sqlRequest(t, api, f.browser, "POST", "/api/v1/auth/login", body, nil, "", false)
		p.Close()
		if armed.Load() || r.Code != 503 || !strings.Contains(r.Body.String(), "unknown") || len(r.Result().Cookies()) != 0 || r.Header().Get(portalSessionHeader) != "" || r.Header().Get("X-Portal-Subject") != "" {
			t.Fatalf("uncertain commit before/after=%v, still armed=%v, status=%d, unknown=%v, cookie=%v", committed, armed.Load(), r.Code, strings.Contains(r.Body.String(), "unknown"), len(r.Result().Cookies()) > 0)
		}
		var n int
		if err = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.browser_session WHERE account=$1", user.user.ID).Scan(&n); err != nil || n != 0 && !committed || n != 1 && committed {
			t.Fatal("commit witness", n, err)
		}
	}
}

func TestSQLSessionRetentionAndPrimaryFencesIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	api, cleanup, id := sessionRoleFixture(t, f)
	wrong := id
	wrong.Installation[0] ^= 1
	if p, err := session.OpenSessionPrimary(f.ctx, api, wrong); err == nil {
		p.Close()
		t.Fatal("different installation admitted")
	}
	// A read-only authenticated connection is ineligible even if the external
	// controller still reports an exclusive writer and the identity matches.
	readOnly, err := url.Parse(api)
	if err != nil {
		t.Fatal("invalid fixture URL")
	}
	options := readOnly.Query()
	options.Set("default_transaction_read_only", "on")
	readOnly.RawQuery = options.Encode()
	if p, err := session.OpenSessionPrimary(f.ctx, readOnly.String(), id); err == nil {
		p.Close()
		t.Fatal("read-only endpoint admitted")
	}
	writable := atomic.Bool{}
	writable.Store(true)
	id.Fence = func(context.Context) error {
		if !writable.Load() {
			return session.ErrStoreUnavailable
		}
		return nil
	}
	p, err := session.OpenSessionPrimary(f.ctx, api, id)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	writable.Store(false)
	if err = p.Ping(f.ctx); err == nil {
		t.Fatal("withdrawn external fence allowed checkout")
	}
	writable.Store(true)
	u, err := url.Parse(cleanup)
	if err != nil {
		t.Fatal("invalid fixture URL")
	}
	id.Role = u.User.Username()
	worker, err := session.OpenCleanupPrimary(f.ctx, cleanup, id)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	// Historical records imported as an already-expired fixture, with the
	// normal primary's triggers enabled for all cleanup and contention checks.
	subject := f.account(t, "password", false)
	tx, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if _, err = tx.Exec(f.ctx, "SET LOCAL session_replication_role=replica"); err != nil {
		t.Fatal(err)
	}
	attempt := uuid.New()
	_, err = tx.Exec(f.ctx, `INSERT INTO session_auth.attempt(attempt_id,request_hash,flow,account,version,policy_revision,key,binding,opened,deadline,reserved,state)
    VALUES($1,sha256(uuid_send($1)),'password',$2,0,1,sha256(uuid_send($1)),uuid_send($1),now()-interval '2 days',now()-interval '2 days'+interval '5 min',$3,'rejected')`, attempt, subject.user.ID, uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	purge := func() int {
		var n int
		if err := worker.QueryRow(f.ctx, "SELECT session_auth.purge_expired(200)").Scan(&n); err != nil {
			t.Fatal("bounded cleanup", err)
		}
		return n
	}
	locked, err := p.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = locked.Rollback(f.ctx) }()
	if _, err = session.LockSQLAccountTx(f.ctx, locked, subject.user.ID, false); err != nil {
		t.Fatal(err)
	}
	if got := purge(); got != 0 {
		t.Fatal("busy graph purged", got)
	}
	if err = locked.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := purge(); got != 1 {
		t.Fatal("released graph retained", got)
	}
	if got := purge(); got != 0 {
		t.Fatal("duplicate purge", got)
	}
	// Separate expiry classes each make progress even with a full competing
	// class. Their rows do not depend on a subject or a legal-hold decision.
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO session_auth.proof_use(realm,key,jti_hash,accepted,valid_through)
		SELECT 'browser:retention-fixture',sha256('fixture'),sha256(int4send(i)),now()-interval '12 min',now()-interval '11 min'
		FROM generate_series(1,240) i;
		INSERT INTO session_auth.admission_charge(charge_id,budget,scope_hash,charged,expires)
		SELECT gen_random_uuid(),'login-nonce',sha256(int4send(i)),now()-interval '10 min',now()-interval '9 min'
		FROM generate_series(1,240) i`); err != nil {
		t.Fatal(err)
	}
	if got := purge(); got != 200 {
		t.Fatal("retention batch did not respect and use its row budget", got)
	}
	var proofs, charges int
	if err := f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM session_auth.proof_use),
		(SELECT count(*) FROM session_auth.admission_charge)`).Scan(&proofs, &charges); err != nil || proofs != 140 || charges != 140 {
		t.Fatal("replay classes did not share a contended batch", proofs, charges, err)
	}
	if _, err := f.pool.Exec(f.ctx, "GRANT DELETE ON session_auth.nonce TO "+pgx.Identifier{p.Config().ConnConfig.User}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err := p.Ping(f.ctx); err == nil {
		t.Fatal("warm pool admitted effective grant drift")
	}
	id.Role = p.Config().ConnConfig.User
	if unsafe, err := session.OpenSessionPrimary(f.ctx, api, id); err == nil {
		unsafe.Close()
		t.Fatal("excess DELETE grant admitted")
	}
	if _, err := f.pool.Exec(f.ctx, "REVOKE DELETE ON session_auth.nonce FROM "+pgx.Identifier{id.Role}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err = p.Ping(f.ctx); err != nil {
		t.Fatal("restoring valid grants did not restore readiness", err)
	}
	for _, grantee := range []string{pgx.Identifier{id.Role}.Sanitize(), "PUBLIC"} {
		if _, err = f.pool.Exec(f.ctx, "GRANT EXECUTE ON FUNCTION pg_catalog.lo_export(oid,text) TO "+grantee); err != nil {
			t.Fatal("granting fixture native routine", err)
		}
		if err = p.Ping(f.ctx); err == nil {
			t.Fatal("warm pool admitted a native routine whose initial ACL withheld EXECUTE")
		}
		if _, err = f.pool.Exec(f.ctx, "REVOKE EXECUTE ON FUNCTION pg_catalog.lo_export(oid,text) FROM "+grantee); err != nil {
			t.Fatal("restoring fixture native routine ACL", err)
		}
	}
	if err = p.Ping(f.ctx); err != nil {
		t.Fatal("restoring the native routine ACL did not restore readiness", err)
	}
	if _, err = f.pool.Exec(f.ctx, "ALTER TABLE session_auth.attempt DISABLE TRIGGER session_graph"); err != nil {
		t.Fatal(err)
	}
	if err := p.Ping(f.ctx); err == nil {
		t.Fatal("warm API pool admitted missing lineage guard")
	}
	if err := worker.Ping(f.ctx); err == nil {
		t.Fatal("warm cleanup pool admitted missing lineage guard")
	}
}

func TestSQLSessionExpiryAfterWaitIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	dsn, _, id := sessionRoleFixture(t, f)
	pool, err := session.OpenSessionPrimary(f.ctx, dsn, id)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	primary := session.PrimaryDB{Pool: pool}
	admission, err := session.NewSQLAdmission(primary, "browser:"+f.browser.origin, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.DecodeThumbprint(f.browser.jkt)
	if err != nil {
		t.Fatal(err)
	}
	raw := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	digest, err := session.CapabilityDigest(raw)
	if err != nil {
		t.Fatal(err)
	}
	// The test owns a shorter-lived nonce. Hold its row beyond the deadline,
	// within the regular 200ms lock budget, while a second role tries to spend it.
	if _, err = f.pool.Exec(f.ctx, "INSERT INTO session_auth.nonce(nonce_hash,realm,key,expires) VALUES($1,$2,$3,clock_timestamp()+interval '120 milliseconds')", digest, admission.Realm, key); err != nil {
		t.Fatal(err)
	}
	hold, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(f.ctx) }()
	if _, err = hold.Exec(f.ctx, "SELECT FROM session_auth.nonce WHERE nonce_hash=$1 FOR UPDATE", digest); err != nil {
		t.Fatal(err)
	}
	proof := &dpop.Proof{JKT: f.browser.jkt, JTI: "waited-proof", Nonce: raw, IssuedAt: time.Now()}
	done := make(chan error, 1)
	go func() { done <- admission.Consume(f.ctx, admission.Realm, proof, time.Minute, 5*time.Second) }()
	if _, err = hold.Exec(f.ctx, "SELECT pg_sleep(0.14)"); err != nil {
		t.Fatal(err)
	}
	if err = hold.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err == nil {
		t.Fatal("post-wait expiry admitted a proof")
	}
	var used bool
	if err = f.pool.QueryRow(f.ctx, "SELECT EXISTS(SELECT FROM session_auth.proof_use) OR EXISTS(SELECT FROM session_auth.nonce WHERE spent IS NOT NULL)").Scan(&used); err != nil || used {
		t.Fatal("invalid nonce/proof commit", err)
	}
}

func TestSQLSessionConcurrentActorChangeIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	dsn, _, id := sessionRoleFixture(t, f)
	open := func() *Server {
		p, e := session.OpenSessionPrimary(f.ctx, dsn, id)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(p.Close)
		return sqlReplica(t, f, p, nil)
	}
	writer, reader := open(), open()
	for _, change := range []string{"revocation", "promotion"} {
		t.Run(change, func(t *testing.T) {
			account := f.account(t, "password", false)
			body, err := json.Marshal(map[string]string{"identifier_type": "username", "identifier": account.name, "password": account.secret})
			if err != nil {
				t.Fatal(err)
			}
			issued := sqlRequest(t, writer, f.browser, "POST", "/api/v1/auth/login", body, nil, "", false)
			if issued.Code != 204 || len(issued.Result().Cookies()) != 1 {
				t.Fatalf("login status %d", issued.Code)
			}
			sid, cookie := issued.Header().Get(portalSessionHeader), issued.Result().Cookies()[0]
			hold, err := f.pool.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = hold.Rollback(f.ctx) }()
			if _, err = session.LockSQLAccountTx(f.ctx, hold, account.user.ID, false); err != nil {
				t.Fatal(err)
			}
			if change == "promotion" {
				_, err = hold.Exec(f.ctx, "INSERT INTO roles(id,description) VALUES('concurrent_session_operator','fixture')")
				if err == nil {
					_, err = hold.Exec(f.ctx, "INSERT INTO user_roles(user_id,role_id) VALUES($1,'concurrent_session_operator')", account.user.ID)
				}
			} else {
				_, err = hold.Exec(f.ctx, "UPDATE session_auth.browser_session SET revoked=clock_timestamp() WHERE sid=$1", sid)
			}
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- sqlRequest(t, reader, f.browser, "GET", "/api/v1/users/me", nil, cookie, sid, false) }()
			// Release only when PostgreSQL witnesses the request waiting on this
			// transaction. The provisional parent was live in the other replica.
			wait, cancel := context.WithTimeout(f.ctx, time.Second)
			defer cancel()
			for {
				var blocked bool
				err = f.pool.QueryRow(wait, "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1::integer=ANY(pg_blocking_pids(pid)))", hold.Conn().PgConn().PID()).Scan(&blocked)
				if err != nil {
					t.Fatal("contended decision did not reach its lock", err)
				}
				if blocked {
					break
				}
				time.Sleep(2 * time.Millisecond)
			}
			if err = hold.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			result := <-done
			if result.Code != http.StatusUnauthorized || result.Header().Get(portalSessionHeader) != "" || len(result.Result().Cookies()) != 0 {
				t.Fatalf("stale actor admitted after %s, status %d", change, result.Code)
			}
			var untouched bool
			if err = f.pool.QueryRow(f.ctx, "SELECT last_seen=issued FROM session_auth.browser_session WHERE sid=$1", sid).Scan(&untouched); err != nil || !untouched {
				t.Fatal("denied actor renewed idle", err)
			}
		})
	}
}

type sqlAssertionSpec struct {
	rpidHash    []byte
	origin      string
	crossOrigin bool
	topOrigin   string
	ceremony    string
	challenge   string
	flags       byte
	counter     uint32
	wireID      string
	rawID       []byte
	userHandle  []byte
	signingKey  *ecdsa.PrivateKey
	forgedUVBit bool
}

func buildCustomSQLAssertion(t *testing.T, auth *signupAuthenticator, options *protocol.CredentialAssertion, mutate func(*sqlAssertionSpec)) []byte {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	rpHash := sha256.Sum256([]byte("identity.example"))
	spec := sqlAssertionSpec{
		rpidHash:   append([]byte(nil), rpHash[:]...),
		origin:     auth.origin,
		ceremony:   string(protocol.AssertCeremony),
		challenge:  enc(options.Response.Challenge),
		flags:      0x05,
		counter:    1,
		wireID:     enc(auth.id),
		rawID:      append([]byte(nil), auth.id...),
		userHandle: append([]byte(nil), auth.handle...),
		signingKey: auth.key,
	}
	if mutate != nil {
		mutate(&spec)
	}
	cd := map[string]any{
		"type":        spec.ceremony,
		"challenge":   spec.challenge,
		"origin":      spec.origin,
		"crossOrigin": spec.crossOrigin,
	}
	if spec.topOrigin != "" {
		cd["topOrigin"] = spec.topOrigin
	}
	clientData, err := json.Marshal(cd)
	if err != nil {
		t.Fatal(err)
	}
	makeAuthData := func(flags byte) []byte {
		var buf bytes.Buffer
		buf.Write(spec.rpidHash)
		buf.WriteByte(flags)
		var countBuf [4]byte
		binary.BigEndian.PutUint32(countBuf[:], spec.counter)
		buf.Write(countBuf[:])
		return buf.Bytes()
	}
	signedFlags := spec.flags
	if spec.forgedUVBit {
		signedFlags = 0x01
		spec.flags = 0x05
	}
	sentAuthData := makeAuthData(spec.flags)
	signedAuthData := makeAuthData(signedFlags)
	clientHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(bytes.Clone(signedAuthData), clientHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, spec.signingKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"id":    spec.wireID,
		"rawId": enc(spec.rawID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    enc(clientData),
			"authenticatorData": enc(sentAuthData),
			"signature":         enc(sig),
			"userHandle":        enc(spec.userHandle),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestSQLPasskeyPrimaryMatrixIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	// Confirm the empty real-hardware allowlist and empty metadata snapshot:
	// ordinary T18 authentication must not depend on privileged hardware metadata.
	var privMetaCount, privProfileCount int
	if err := f.pool.QueryRow(f.ctx, "SELECT (SELECT count(*) FROM privileged_auth.metadata), (SELECT count(*) FROM privileged_auth.profile)").Scan(&privMetaCount, &privProfileCount); err != nil || privMetaCount != 0 || privProfileCount != 0 {
		t.Fatalf("expected empty privileged hardware metadata/profile tables: meta=%d profile=%d err=%v", privMetaCount, privProfileCount, err)
	}
	dsn, _, id := sessionRoleFixture(t, f)
	openReplica := func() *Server {
		p, err := session.OpenSessionPrimary(f.ctx, dsn, id)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		s := sqlReplica(t, f, p, nil)
		s.deps.SQLSessions.Login.MFA = &login.SQLMFA{Keys: []session.CodeKey{{Version: 1, Key: bytes.Repeat([]byte{6}, 32)}}, Decrypt: f.cipher.Decrypt}
		return New(s.cfg, s.logger, s.deps)
	}
	one, two := openReplica(), openReplica()
	passkeys := &realPasswordFixture{realLoginFixture: f}

	ordinary := f.account(t, "passkey_only", false)
	ordinaryAuth := passkeys.authenticator(t, ordinary)
	otherOrdinary := f.account(t, "passkey_only", false)
	otherAuth := passkeys.authenticator(t, otherOrdinary)
	mfaAccount := f.account(t, "dual", true)
	mfaAuth := passkeys.authenticator(t, mfaAccount)

	var subnetSeq atomic.Int32
	nextRemote := func() string {
		n := subnetSeq.Add(1)
		return fmt.Sprintf("[2001:db8:%x::1]:12345", n)
	}
	startOptions := func(tb *testing.T, replica *Server, browser *portalTestClient, remote string) *protocol.CredentialAssertion {
		tb.Helper()
		r := sqlRequestFrom(tb, replica, browser, remote, "POST", "/api/v1/auth/webauthn/login/generate-options", []byte("{}"), nil, "", false)
		var options protocol.CredentialAssertion
		if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &options) != nil {
			tb.Fatalf("generate-options failed: %d %s", r.Code, r.Body.String())
		}
		if options.Response.UserVerification != protocol.VerificationRequired {
			tb.Fatalf("options UV = %q, want required", options.Response.UserVerification)
		}
		return &options
	}

	// Zero-to-zero counter succeeds across two replicas (start on replica 1, finish on replica 2).
	remote := nextRemote()
	opts := startOptions(t, one, f.browser, remote)
	r := sqlRequestFrom(t, two, f.browser, remote, "POST", "/api/v1/auth/webauthn/login/verify", buildCustomSQLAssertion(t, ordinaryAuth, opts, func(s *sqlAssertionSpec) {
		s.counter = 0
	}), nil, "", false)
	if r.Code != http.StatusNoContent || r.Header().Get("X-Portal-Subject") != ordinary.user.ID.String() || len(r.Result().Cookies()) != 1 {
		t.Fatalf("zero-counter actual-UV passkey failed: %d %s", r.Code, r.Body.String())
	}
	cookie := r.Result().Cookies()[0]
	sid := r.Header().Get(portalSessionHeader)
	if head := sqlRequestFrom(t, one, f.browser, remote, "HEAD", "/api/v1/users/me", nil, cookie, sid, false); head.Code != http.StatusOK {
		t.Fatalf("cross-replica normal session rejected: %d", head.Code)
	}
	var passkeyEvidence int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM session_auth.primary_evidence p JOIN session_auth.browser_session s USING(attempt_id,account)
		WHERE p.account=$1 AND p.category='ordinary' AND p.method='passkey' AND p.uv AND p.credential_ref IS NOT NULL`, ordinary.user.ID).Scan(&passkeyEvidence); err != nil || passkeyEvidence != 1 {
		t.Fatalf("missing committed passkey primary evidence: %d %v", passkeyEvidence, err)
	}

	// Increasing counter succeeds and updates stored sign_count; equal or regressed counter fails as cloned.
	remote = nextRemote()
	opts = startOptions(t, one, f.browser, remote)
	r = sqlRequestFrom(t, two, f.browser, remote, "POST", "/api/v1/auth/webauthn/login/verify", buildCustomSQLAssertion(t, ordinaryAuth, opts, func(s *sqlAssertionSpec) {
		s.counter = 5
	}), nil, "", false)
	if r.Code != http.StatusNoContent {
		t.Fatalf("counter=5 passkey failed: %d", r.Code)
	}
	for _, badCounter := range []uint32{5, 4, 0} {
		remote = nextRemote()
		opts = startOptions(t, one, f.browser, remote)
		r = sqlRequestFrom(t, two, f.browser, remote, "POST", "/api/v1/auth/webauthn/login/verify", buildCustomSQLAssertion(t, ordinaryAuth, opts, func(s *sqlAssertionSpec) {
			s.counter = badCounter
		}), nil, "", false)
		requireLoginHTTPDenial(t, r, http.StatusUnauthorized)
	}

	// Foreign browser JKT is denied without consuming the original browser's live challenge.
	foreignBrowser := newPortalTestClient(t, f.browser.origin)
	remote = nextRemote()
	opts = startOptions(t, one, f.browser, remote)
	validBody := buildCustomSQLAssertion(t, ordinaryAuth, opts, func(s *sqlAssertionSpec) { s.counter = 6 })
	requireLoginHTTPDenial(t, sqlRequestFrom(t, two, foreignBrowser, remote, "POST", "/api/v1/auth/webauthn/login/verify", validBody, nil, "", false), http.StatusUnauthorized)
	if r = sqlRequestFrom(t, two, f.browser, remote, "POST", "/api/v1/auth/webauthn/login/verify", validBody, nil, "", false); r.Code != http.StatusNoContent {
		t.Fatalf("foreign browser burned original challenge: %d", r.Code)
	}
	// Replay of the consumed challenge fails cleanly.
	requireLoginHTTPDenial(t, sqlRequestFrom(t, one, f.browser, remote, "POST", "/api/v1/auth/webauthn/login/verify", validBody, nil, "", false), http.StatusUnauthorized)

	// Full protocol negative matrix on a fresh account so committed rows and sign_count stay strictly zero.
	target := f.account(t, "passkey_only", false)
	targetAuth := passkeys.authenticator(t, target)
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongRP := sha256.Sum256([]byte("other.example"))
	for _, tc := range []struct {
		name   string
		mutate func(*sqlAssertionSpec)
	}{
		{"up_only", func(s *sqlAssertionSpec) { s.flags = 0x01 }},
		{"uv_without_up", func(s *sqlAssertionSpec) { s.flags = 0x04 }},
		{"backup_state_without_eligibility", func(s *sqlAssertionSpec) { s.flags = 0x15 }},
		{"forged_uv_flag", func(s *sqlAssertionSpec) { s.forgedUVBit = true }},
		{"wrong_signing_key", func(s *sqlAssertionSpec) { s.signingKey = wrongKey }},
		{"all_zero_rpid_hash", func(s *sqlAssertionSpec) { s.rpidHash = make([]byte, 32) }},
		{"wrong_rpid_hash", func(s *sqlAssertionSpec) { s.rpidHash = wrongRP[:] }},
		{"wrong_origin", func(s *sqlAssertionSpec) { s.origin = "https://phishing.example" }},
		{"noncanonical_origin_slash", func(s *sqlAssertionSpec) { s.origin = targetAuth.origin + "/" }},
		{"cross_origin_true", func(s *sqlAssertionSpec) { s.crossOrigin = true }},
		{"top_origin_set", func(s *sqlAssertionSpec) { s.topOrigin = "https://embed.example" }},
		{"wrong_ceremony_type", func(s *sqlAssertionSpec) { s.ceremony = string(protocol.CreateCeremony) }},
		{"substituted_challenge", func(s *sqlAssertionSpec) {
			s.challenge = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
		}},
		{"noncanonical_padded_challenge", func(s *sqlAssertionSpec) { s.challenge = s.challenge + "=" }},
		{"noncanonical_wire_id", func(s *sqlAssertionSpec) {
			s.wireID = base64.RawURLEncoding.EncodeToString(append(bytes.Clone(s.rawID), 0x01))
		}},
		{"wrong_account_credential", func(s *sqlAssertionSpec) {
			s.rawID = otherAuth.id
			s.wireID = base64.RawURLEncoding.EncodeToString(otherAuth.id)
			s.signingKey = otherAuth.key
		}},
		{"wrong_user_handle", func(s *sqlAssertionSpec) { s.userHandle = otherAuth.handle }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			subRemote := nextRemote()
			o := startOptions(t, one, f.browser, subRemote)
			res := sqlRequestFrom(t, two, f.browser, subRemote, "POST", "/api/v1/auth/webauthn/login/verify", buildCustomSQLAssertion(t, targetAuth, o, tc.mutate), nil, "", false)
			requireLoginHTTPDenial(t, res, http.StatusUnauthorized)
		})
	}
	var targetSessions, targetSignCount int64
	if err := f.pool.QueryRow(f.ctx, "SELECT (SELECT count(*) FROM session_auth.browser_session WHERE account=$1), (SELECT sign_count FROM webauthn_credentials WHERE id=$2)", target.user.ID, targetAuth.id).Scan(&targetSessions, &targetSignCount); err != nil || targetSessions != 0 || targetSignCount != 0 {
		t.Fatalf("protocol denials leaked session or counter: sessions=%d sign_count=%d err=%v", targetSessions, targetSignCount, err)
	}

	// Revoked/deleted credential is denied.
	if _, err := f.pool.Exec(f.ctx, "DELETE FROM webauthn_credentials WHERE id=$1", targetAuth.id); err != nil {
		t.Fatal(err)
	}
	remote = nextRemote()
	opts = startOptions(t, one, f.browser, remote)
	requireLoginHTTPDenial(t, sqlRequestFrom(t, two, f.browser, remote, "POST", "/api/v1/auth/webauthn/login/verify", buildCustomSQLAssertion(t, targetAuth, opts, nil), nil, "", false), http.StatusUnauthorized)

	// MFA-required passkey returns bounded preauth only; missing/disabled/invalid MFA yields no normal session.
	remote = nextRemote()
	opts = startOptions(t, one, f.browser, remote)
	mfaResp := sqlRequestFrom(t, two, f.browser, remote, "POST", "/api/v1/auth/webauthn/login/verify", buildCustomSQLAssertion(t, mfaAuth, opts, nil), nil, "", false)
	var preauth struct {
		Status string `json:"status"`
		Handle string `json:"preauthentication"`
	}
	if mfaResp.Code != http.StatusOK || json.Unmarshal(mfaResp.Body.Bytes(), &preauth) != nil || preauth.Status != "mfa_required" || preauth.Handle == "" || len(mfaResp.Result().Cookies()) != 0 {
		t.Fatalf("MFA passkey did not return bounded preauth only: %d %s", mfaResp.Code, mfaResp.Body.String())
	}
	// No factor_generation yet -> cannot become a normal session.
	mfaComplete := sqlRequestFrom(t, one, f.browser, remote, "POST", "/api/v1/auth/login/mfa", []byte(loginHTTPBody(t, map[string]string{"preauthentication": preauth.Handle, "code": realLoginCode(t, mfaAccount)})), nil, "", false)
	if mfaComplete.Code == http.StatusNoContent || len(mfaComplete.Result().Cookies()) != 0 {
		t.Fatalf("missing MFA factor generation produced normal session: %d", mfaComplete.Code)
	}
	// Disabled factor_generation -> still no normal session.
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO session_auth.factor_generation(account,generation,enabled) VALUES($1,1,false)", mfaAccount.user.ID); err != nil {
		t.Fatal(err)
	}
	remote = nextRemote()
	opts = startOptions(t, one, f.browser, remote)
	mfaResp = sqlRequestFrom(t, two, f.browser, remote, "POST", "/api/v1/auth/webauthn/login/verify", buildCustomSQLAssertion(t, mfaAuth, opts, func(s *sqlAssertionSpec) { s.counter = 2 }), nil, "", false)
	if mfaResp.Code != http.StatusOK || json.Unmarshal(mfaResp.Body.Bytes(), &preauth) != nil {
		t.Fatalf("second MFA passkey preauth failed: %d", mfaResp.Code)
	}
	mfaComplete = sqlRequestFrom(t, one, f.browser, remote, "POST", "/api/v1/auth/login/mfa", []byte(loginHTTPBody(t, map[string]string{"preauthentication": preauth.Handle, "code": realLoginCode(t, mfaAccount)})), nil, "", false)
	if mfaComplete.Code == http.StatusNoContent || len(mfaComplete.Result().Cookies()) != 0 {
		t.Fatalf("disabled MFA factor generation produced normal session: %d", mfaComplete.Code)
	}
	// Enabled factor_generation but wrong TOTP code -> 401 and no session.
	if _, err := f.pool.Exec(f.ctx, "UPDATE session_auth.factor_generation SET enabled=true WHERE account=$1", mfaAccount.user.ID); err != nil {
		t.Fatal(err)
	}
	remote = nextRemote()
	opts = startOptions(t, one, f.browser, remote)
	mfaResp = sqlRequestFrom(t, two, f.browser, remote, "POST", "/api/v1/auth/webauthn/login/verify", buildCustomSQLAssertion(t, mfaAuth, opts, func(s *sqlAssertionSpec) { s.counter = 3 }), nil, "", false)
	if mfaResp.Code != http.StatusOK || json.Unmarshal(mfaResp.Body.Bytes(), &preauth) != nil {
		t.Fatalf("third MFA passkey preauth failed: %d", mfaResp.Code)
	}
	requireLoginHTTPDenial(t, sqlRequestFrom(t, one, f.browser, remote, "POST", "/api/v1/auth/login/mfa", []byte(loginHTTPBody(t, map[string]string{"preauthentication": preauth.Handle, "code": "000000"})), nil, "", false), http.StatusUnauthorized)
	// Missing encrypted TOTP secret -> no normal session.
	if _, err := f.pool.Exec(f.ctx, "UPDATE users SET mfa_totp_secret_encrypted=NULL WHERE id=$1", mfaAccount.user.ID); err != nil {
		t.Fatal(err)
	}
	mfaComplete = sqlRequestFrom(t, one, f.browser, remote, "POST", "/api/v1/auth/login/mfa", []byte(loginHTTPBody(t, map[string]string{"preauthentication": preauth.Handle, "code": realLoginCode(t, mfaAccount)})), nil, "", false)
	if mfaComplete.Code == http.StatusNoContent || len(mfaComplete.Result().Cookies()) != 0 {
		t.Fatalf("missing encrypted TOTP secret produced normal session: %d", mfaComplete.Code)
	}
	var mfaSessions int
	if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.browser_session WHERE account=$1", mfaAccount.user.ID).Scan(&mfaSessions); err != nil || mfaSessions != 0 {
		t.Fatalf("incomplete MFA created normal session: %d %v", mfaSessions, err)
	}

	// Privileged role, former governed (no role), and pending governed enrollment are all excluded from ordinary T18 auth.
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO roles(id,description) VALUES('t18_matrix_admin','fixture') ON CONFLICT DO NOTHING"); err != nil {
		t.Fatal(err)
	}
	roleAcct := f.account(t, "dual", false)
	roleAuth := passkeys.authenticator(t, roleAcct)
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO user_roles(user_id,role_id) VALUES($1,'t18_matrix_admin')", roleAcct.user.ID); err != nil {
		t.Fatal(err)
	}
	formerAcct := f.account(t, "dual", false)
	formerAuth := passkeys.authenticator(t, formerAcct)
	if _, err := f.pool.Exec(f.ctx, "SELECT privileged_auth.enter_governance(id,auth_version) FROM users WHERE id=$1", formerAcct.user.ID); err != nil {
		t.Fatal(err)
	}
	enrollAcct := f.account(t, "dual", false)
	enrollAuth := passkeys.authenticator(t, enrollAcct)
	if _, err := f.pool.Exec(f.ctx, "SELECT privileged_auth.enter_governance(id,auth_version) FROM users WHERE id=$1", enrollAcct.user.ID); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("t18-pending-enrollment-fixture"))
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO privileged_auth.enrollment(
		operation,account,role_id,version,policy_revision,contact_channel,contact_digest,
		operator_login,operator,audit_subject,workload,authorization_hash,opened,deadline)
		SELECT $1,id,'support',auth_version,1,'email',$2,'fixture_operator',$3,'identity.privileged.enrollment','fixture',$4,clock_timestamp(),clock_timestamp()+interval '10 minutes'
		FROM users WHERE id=$5`, uuid.New(), digest[:], uuid.New(), digest[:], enrollAcct.user.ID); err != nil {
		t.Fatal(err)
	}
	for _, excluded := range []struct {
		label string
		acct  realLoginAccount
		auth  *signupAuthenticator
	}{
		{"privileged_role", roleAcct, roleAuth},
		{"former_governed", formerAcct, formerAuth},
		{"pending_governed_enrollment", enrollAcct, enrollAuth},
	} {
		t.Run("excluded_"+excluded.label, func(t *testing.T) {
			subRemote := nextRemote()
			pw := sqlRequestFrom(t, one, f.browser, subRemote, "POST", "/api/v1/auth/login", []byte(loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": excluded.acct.name, "password": excluded.acct.secret})), nil, "", false)
			requireLoginHTTPDenial(t, pw, http.StatusUnauthorized)
			// Named options for privileged, former-governed, and pending-enrollment
			// accounts must emit an indistinguishable 200 decoy ceremony (never 401)
			// and reject verification cleanly without committing authority.
			namedOpts := sqlRequestFrom(t, one, f.browser, subRemote, "POST", "/api/v1/auth/webauthn/login/generate-options", []byte(loginHTTPBody(t, map[string]string{"identifier_type": "email", "identifier": *excluded.acct.user.Email})), nil, "", false)
			var decoy protocol.CredentialAssertion
			if namedOpts.Code != http.StatusOK || json.Unmarshal(namedOpts.Body.Bytes(), &decoy) != nil || decoy.Response.UserVerification != protocol.VerificationRequired {
				t.Fatalf("excluded account %s named options leaked status %d (want 200 decoy)", excluded.label, namedOpts.Code)
			}
			namedVerify := sqlRequestFrom(t, two, f.browser, subRemote, "POST", "/api/v1/auth/webauthn/login/verify", buildCustomSQLAssertion(t, excluded.auth, &decoy, nil), nil, "", false)
			requireLoginHTTPDenial(t, namedVerify, http.StatusUnauthorized)
			o := startOptions(t, one, f.browser, subRemote)
			pk := sqlRequestFrom(t, two, f.browser, subRemote, "POST", "/api/v1/auth/webauthn/login/verify", buildCustomSQLAssertion(t, excluded.auth, o, nil), nil, "", false)
			requireLoginHTTPDenial(t, pk, http.StatusUnauthorized)
			var n int
			if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.browser_session WHERE account=$1", excluded.acct.user.ID).Scan(&n); err != nil || n != 0 {
				t.Fatalf("excluded account %s received ordinary session: %d %v", excluded.label, n, err)
			}
		})
	}

	// Regression check: SQLAuthority.eligible must explicitly deny a
	// privileged_governed account with its current auth_version and zero
	// user_roles rows using ErrAccountIneligible rather than falling through
	// to the database trigger.
	var formerVersion int64
	if err := f.pool.QueryRow(f.ctx, "SELECT auth_version FROM users WHERE id=$1", formerAcct.user.ID).Scan(&formerVersion); err != nil {
		t.Fatal(err)
	}
	keyBytes, err := base64.RawURLEncoding.DecodeString(f.browser.jkt)
	if err != nil {
		t.Fatal(err)
	}
	sourceID := uuid.New()
	reservationID := uuid.New()
	binding := sha256.Sum256([]byte("t18-governed-eligible-regression"))
	if _, err := f.pool.Exec(f.ctx, `WITH t(now) AS (SELECT clock_timestamp())
		INSERT INTO session_auth.attempt(
			attempt_id,request_hash,flow,policy_revision,account,version,key,binding,opened,deadline)
		SELECT $1,$2,'password',$3,$4,$5,$6,$2,t.now,t.now+interval '5 minutes' FROM t`,
		sourceID, binding[:], session.SQLPolicyRevision, formerAcct.user.ID, formerVersion, keyBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, "UPDATE session_auth.attempt SET state='verifying', reserved=$2 WHERE attempt_id=$1", sourceID, reservationID); err != nil {
		t.Fatal(err)
	}
	err = one.deps.SQLSessions.Login.Admission.Primary.Transaction(f.ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := one.deps.SQLSessions.Login.Authority.DecidePrimaryTx(ctx, tx, session.PrimaryDecision{
			Source:        sourceID,
			Reservation:   reservationID,
			SourceBinding: binding[:],
			Subject:       formerAcct.user.ID,
			Version:       formerVersion,
			Method:        session.MethodPassword,
			Key:           keyBytes,
			PasswordHash:  *formerAcct.user.PasswordHash,
			Verified:      time.Now().UTC(),
		})
		return err
	})
	if !errors.Is(err, session.ErrAccountIneligible) {
		t.Fatalf("governed account DecidePrimaryTx returned %v, want ErrAccountIneligible", err)
	}

	// Retired contact-only login endpoints stay unmounted (404) and recovery/arbitrary cookies cannot obtain normal authority.
	for _, retired := range []string{"/api/v1/auth/login/code/request", "/api/v1/auth/login/code/verify"} {
		res := sqlRequest(t, one, f.browser, "POST", retired, []byte(`{}`), nil, "", false)
		if res.Code != http.StatusNotFound || len(res.Result().Cookies()) != 0 {
			t.Fatalf("retired contact route %s returned %d", retired, res.Code)
		}
	}
	fakeRecoveryCookie := &http.Cookie{Name: session.DefaultCookieName, Value: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32)), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if res := sqlRequest(t, one, f.browser, "HEAD", "/api/v1/users/me", nil, fakeRecoveryCookie, "", false); res.Code != http.StatusUnauthorized {
		t.Fatalf("non-primary cookie accepted on /users/me: %d", res.Code)
	}
}

type preauthCommitArmTracer struct {
	armed *atomic.Bool
}

func (t *preauthCommitArmTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.Contains(q.SQL, "INSERT INTO session_auth.preauth") {
		t.armed.Store(true)
	}
	return ctx
}

func (*preauthCommitArmTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestSQLPasskeyAndPreauthUnknownCommitIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	dsn, _, id := sessionRoleFixture(t, f)
	seed, err := session.OpenSessionPrimary(f.ctx, dsn, id)
	if err != nil {
		t.Fatal(err)
	}
	base := seed.Config()
	seed.Close()
	helperPool, err := session.OpenSessionPrimary(f.ctx, dsn, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(helperPool.Close)
	starter := sqlReplica(t, f, helperPool, nil)
	passkeys := &realPasswordFixture{realLoginFixture: f}

	t.Run("passkey_normal_unknown_commit", func(t *testing.T) {
		for _, committed := range []bool{false, true} {
			acct := f.account(t, "passkey_only", false)
			auth := passkeys.authenticator(t, acct)
			cfg := base.Copy()
			var armed atomic.Bool
			dial := cfg.ConnConfig.DialFunc
			cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dial(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return &lostCommitConn{Conn: conn, arm: &armed, committed: committed}, nil
			}
			p, err := pgxpool.NewWithConfig(f.ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Ping(f.ctx); err != nil {
				t.Fatal(err)
			}
			api := sqlReplica(t, f, p, func(context.Context, pgx.Tx, session.FreshLogin) error { armed.Store(true); return nil })
			start := sqlRequest(t, starter, f.browser, "POST", "/api/v1/auth/webauthn/login/generate-options", []byte("{}"), nil, "", false)
			var options protocol.CredentialAssertion
			if start.Code != http.StatusOK || json.Unmarshal(start.Body.Bytes(), &options) != nil {
				t.Fatalf("options failed: %d", start.Code)
			}
			r := sqlRequest(t, api, f.browser, "POST", "/api/v1/auth/webauthn/login/verify", buildCustomSQLAssertion(t, auth, &options, nil), nil, "", false)
			p.Close()
			if armed.Load() || r.Code != http.StatusServiceUnavailable || !strings.Contains(r.Body.String(), "unknown") || len(r.Result().Cookies()) != 0 || r.Header().Get(portalSessionHeader) != "" || r.Header().Get("X-Portal-Subject") != "" {
				t.Fatalf("passkey unknown commit committed=%v: armed=%v status=%d body=%s", committed, armed.Load(), r.Code, r.Body.String())
			}
			var n int
			if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.browser_session WHERE account=$1", acct.user.ID).Scan(&n); err != nil || (committed && n != 1) || (!committed && n != 0) {
				t.Fatalf("passkey commit witness mismatch committed=%v count=%d err=%v", committed, n, err)
			}
		}
	})

	t.Run("preauth_unknown_commit", func(t *testing.T) {
		for _, committed := range []bool{false, true} {
			acct := f.account(t, "password", true)
			cfg := base.Copy()
			var armed atomic.Bool
			cfg.ConnConfig.Tracer = &preauthCommitArmTracer{armed: &armed}
			dial := cfg.ConnConfig.DialFunc
			cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dial(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return &lostCommitConn{Conn: conn, arm: &armed, committed: committed}, nil
			}
			p, err := pgxpool.NewWithConfig(f.ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Ping(f.ctx); err != nil {
				t.Fatal(err)
			}
			api := sqlReplica(t, f, p, nil)
			r := sqlRequest(t, api, f.browser, "POST", "/api/v1/auth/login", []byte(loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": acct.name, "password": acct.secret})), nil, "", false)
			p.Close()
			if armed.Load() || r.Code != http.StatusServiceUnavailable || !strings.Contains(r.Body.String(), "unknown") || strings.Contains(r.Body.String(), "preauthentication") || len(r.Result().Cookies()) != 0 {
				t.Fatalf("preauth unknown commit committed=%v: armed=%v status=%d body=%s", committed, armed.Load(), r.Code, r.Body.String())
			}
			var n int
			if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.preauth WHERE account=$1", acct.user.ID).Scan(&n); err != nil || (committed && n != 1) || (!committed && n != 0) {
				t.Fatalf("preauth commit witness mismatch committed=%v count=%d err=%v", committed, n, err)
			}
		}
	})
}

func TestSQLPrimaryRedisAndDatabaseOutageIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	dsn, _, id := sessionRoleFixture(t, f)
	var writable atomic.Bool
	writable.Store(true)
	id.Fence = func(context.Context) error {
		if !writable.Load() {
			return session.ErrStoreUnavailable
		}
		return nil
	}
	p1, err := session.OpenSessionPrimary(f.ctx, dsn, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p1.Close)
	p2, err := session.OpenSessionPrimary(f.ctx, dsn, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p2.Close)
	one, two := sqlReplica(t, f, p1, nil), sqlReplica(t, f, p2, nil)
	passkeys := &realPasswordFixture{realLoginFixture: f}
	acct := f.account(t, "dual", false)
	auth := passkeys.authenticator(t, acct)

	// Seed forged/corrupt Redis entries and then close the Redis client:
	// PostgreSQL remains sole authority and Redis outage/corruption cannot affect ordinary T18 auth.
	forgedCookieVal := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x77}, 32))
	forgedDigest := sha256.Sum256([]byte(forgedCookieVal))
	if err := f.client.HSet(f.ctx, "identity:session:v1:token:"+base64.RawURLEncoding.EncodeToString(forgedDigest[:]),
		"id", uuid.NewString(), "user_id", acct.user.ID.String(), "kind", "normal").Err(); err != nil {
		t.Fatal(err)
	}
	if err := f.client.Set(f.ctx, "webauthn:challenge:v1:forged", "corrupt-not-json", time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	_ = f.client.Close()

	forgedCookie := &http.Cookie{Name: session.DefaultCookieName, Value: forgedCookieVal, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if res := sqlRequest(t, one, f.browser, "HEAD", "/api/v1/users/me", nil, forgedCookie, "", false); res.Code != http.StatusUnauthorized {
		t.Fatalf("forged Redis session admitted: %d", res.Code)
	}
	if res := sqlRequest(t, one, f.browser, "POST", "/api/v1/auth/login", []byte(loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": acct.name, "password": acct.secret})), nil, "", false); res.Code != http.StatusNoContent || len(res.Result().Cookies()) != 1 {
		t.Fatalf("password login failed with Redis down: %d", res.Code)
	}
	start := sqlRequest(t, one, f.browser, "POST", "/api/v1/auth/webauthn/login/generate-options", []byte("{}"), nil, "", false)
	var options protocol.CredentialAssertion
	if start.Code != http.StatusOK || json.Unmarshal(start.Body.Bytes(), &options) != nil {
		t.Fatalf("passkey options failed with Redis down: %d", start.Code)
	}
	if res := sqlRequest(t, two, f.browser, "POST", "/api/v1/auth/webauthn/login/verify", buildCustomSQLAssertion(t, auth, &options, func(s *sqlAssertionSpec) { s.counter = 1 }), nil, "", false); res.Code != http.StatusNoContent || len(res.Result().Cookies()) != 1 {
		t.Fatalf("passkey verify failed with Redis down: %d", res.Code)
	}

	// Withdraw PostgreSQL primary fence: both password and passkey must fail closed with 503.
	writable.Store(false)
	outagePW := sqlRequest(t, one, f.browser, "POST", "/api/v1/auth/login", []byte(loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": acct.name, "password": acct.secret})), nil, "", false)
	if outagePW.Code != http.StatusServiceUnavailable || len(outagePW.Result().Cookies()) != 0 {
		t.Fatalf("password login did not fail closed on DB outage: %d", outagePW.Code)
	}
	outagePK := sqlRequest(t, two, f.browser, "POST", "/api/v1/auth/webauthn/login/generate-options", []byte("{}"), nil, "", false)
	if outagePK.Code != http.StatusServiceUnavailable || len(outagePK.Result().Cookies()) != 0 {
		t.Fatalf("passkey login did not fail closed on DB outage: %d", outagePK.Code)
	}

	for _, email := range []string{*acct.user.Email, "missing@fixture.invalid"} {
		body := map[string]string{"identifier_type": "email", "identifier": email, "password": acct.secret}
		requireLoginHTTPDenial(t, sqlRequest(t, one, f.browser, "POST", "/api/v1/auth/login", []byte(loginHTTPBody(t, body)), nil, "", false), 503)
		delete(body, "password")
		requireLoginHTTPDenial(t, sqlRequest(t, two, f.browser, "POST", "/api/v1/auth/webauthn/login/generate-options", []byte(loginHTTPBody(t, body)), nil, "", false), 503)
	}
	// Restore PostgreSQL primary fence: both password and passkey recover cleanly.
	writable.Store(true)
	if res := sqlRequest(t, one, f.browser, "POST", "/api/v1/auth/login", []byte(loginHTTPBody(t, map[string]string{"identifier_type": "username", "identifier": acct.name, "password": acct.secret})), nil, "", false); res.Code != http.StatusNoContent {
		t.Fatalf("password login failed after DB recovery: %d", res.Code)
	}
	start = sqlRequest(t, one, f.browser, "POST", "/api/v1/auth/webauthn/login/generate-options", []byte("{}"), nil, "", false)
	if start.Code != http.StatusOK || json.Unmarshal(start.Body.Bytes(), &options) != nil {
		t.Fatalf("passkey options failed after DB recovery: %d", start.Code)
	}
	if res := sqlRequest(t, two, f.browser, "POST", "/api/v1/auth/webauthn/login/verify", buildCustomSQLAssertion(t, auth, &options, func(s *sqlAssertionSpec) { s.counter = 2 }), nil, "", false); res.Code != http.StatusNoContent {
		t.Fatalf("passkey verify failed after DB recovery: %d", res.Code)
	}
}
