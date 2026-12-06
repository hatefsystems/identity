//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/google/uuid"
	"github.com/hatefsystems/identity/apps/identity-api/internal/mfa/totp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hatefsystems/identity/apps/identity-api/internal/login"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// This uses the actual enrolled software secret, SQL roles, nonce-backed HTTP
// and two independent API pools. The older finalizer fixture remains separate.
func TestSQLMFAActualCompletionIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	a := f.account(t, "dual", true)
	dsn, _, identity := sessionRoleFixture(t, f)
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO session_auth.factor_generation VALUES($1,1,true)", a.user.ID); err != nil {
		t.Fatal(err)
	}
	replica := func() *Server {
		p, err := session.OpenSessionPrimary(f.ctx, dsn, identity)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		s := sqlReplica(t, f, p, nil)
		s.deps.SQLSessions.Login.MFA = &login.SQLMFA{Keys: []session.CodeKey{{Version: 1, Key: bytes.Repeat([]byte{6}, 32)}}, Decrypt: f.cipher.Decrypt}
		return New(s.cfg, s.logger, s.deps)
	}
	one, two := replica(), replica()
	pending := func(s *Server) string {
		r := sqlRequest(t, s, f.browser, "POST", "/api/v1/auth/login", []byte(loginHTTPBody(t, map[string]string{"username": a.name, "password": a.secret})), nil, "", false)
		if r.Code != 200 || r.Header().Get("Set-Cookie") != "" {
			t.Fatalf("primary %d", r.Code)
		}
		var v struct {
			Handle string `json:"preauthentication"`
		}
		if err := json.Unmarshal(r.Body.Bytes(), &v); err != nil || v.Handle == "" {
			t.Fatal("missing preauth", err)
		}
		return v.Handle
	}
	handle, other := pending(one), pending(two)
	code := realLoginCode(t, a)
	body := []byte(loginHTTPBody(t, map[string]string{"preauthentication": handle, "code": code}))
	r := sqlRequest(t, two, f.browser, "POST", loginMFAPath, body, nil, "", false)
	if r.Code != 204 || len(r.Result().Cookies()) != 1 || r.Header().Get("X-Portal-Subject") != a.user.ID.String() {
		t.Fatalf("actual completion %d", r.Code)
	}
	cookie := r.Result().Cookies()[0]
	sid := r.Header().Get(portalSessionHeader)
	for _, h := range []string{handle, other} {
		denied := sqlRequest(t, one, f.browser, "POST", loginMFAPath, []byte(loginHTTPBody(t, map[string]string{"preauthentication": h, "code": code})), nil, "", false)
		if denied.Code < 400 || denied.Header().Get("Set-Cookie") != "" || denied.Header().Get("X-Portal-Subject") != "" {
			t.Fatal("replay delivered authority")
		}
	}
	// A new process/pool uses persisted evidence without Redis authority.
	restarted := replica()
	head := sqlRequest(t, restarted, f.browser, http.MethodHead, "/api/v1/users/me", nil, cookie, sid, false)
	if head.Code != 200 {
		t.Fatalf("durable parent %d", head.Code)
	}
	var completions, steps int
	var preserved bool
	err := f.pool.QueryRow(f.ctx, `SELECT count(*),bool_and(c.mechanism='totp' AND p.method='password' AND NOT p.uv AND p.verified<=c.factor_at AND c.factor_at<=c.completed) FROM session_auth.completion c JOIN session_auth.primary_evidence p USING(attempt_id,account) WHERE c.account=$1`, a.user.ID).Scan(&completions, &preserved)
	if err != nil || completions != 1 || !preserved {
		t.Fatal("completion truth", err)
	}
	if err = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.accepted_step WHERE account=$1", a.user.ID).Scan(&steps); err != nil || steps != 1 {
		t.Fatal("step count", err)
	}
	if _, err = f.pool.Exec(f.ctx, "UPDATE users SET auth_version=auth_version+1 WHERE id=$1", a.user.ID); err != nil {
		t.Fatal(err)
	}
	if head = sqlRequest(t, restarted, f.browser, http.MethodHead, "/api/v1/users/me", nil, cookie, sid, false); head.Code != 401 {
		t.Fatal("revoked session survived")
	}
	var gen int64
	if err = f.pool.QueryRow(f.ctx, "SELECT generation FROM session_auth.factor_generation WHERE account=$1", a.user.ID).Scan(&gen); err != nil || gen != 1 {
		t.Fatal("unrelated version reset generation", err)
	}
}

func TestSQLMFAUnknownCommitIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	dsn, _, identity := sessionRoleFixture(t, f)
	seed, err := session.OpenSessionPrimary(f.ctx, dsn, identity)
	if err != nil {
		t.Fatal(err)
	}
	base := seed.Config()
	seed.Close()
	for _, committed := range []bool{false, true} {
		a := f.account(t, "dual", true)
		if _, err := f.pool.Exec(f.ctx, "INSERT INTO session_auth.factor_generation VALUES($1,1,true)", a.user.ID); err != nil {
			t.Fatal(err)
		}
		cfg := base.Copy()
		var armed atomic.Bool
		dial := cfg.ConnConfig.DialFunc
		cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, e := dial(ctx, network, addr)
			if e != nil {
				return nil, e
			}
			return &lostCommitConn{Conn: c, arm: &armed, committed: committed}, nil
		}
		p, err := pgxpool.NewWithConfig(f.ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		srv := sqlReplica(t, f, p, func(context.Context, pgx.Tx, session.FreshLogin) error { armed.Store(true); return nil })
		srv.deps.SQLSessions.Login.MFA = &login.SQLMFA{Keys: []session.CodeKey{{Version: 1, Key: bytes.Repeat([]byte{6}, 32)}}, Decrypt: f.cipher.Decrypt}
		srv = New(srv.cfg, srv.logger, srv.deps)
		primary := sqlRequest(t, srv, f.browser, "POST", "/api/v1/auth/login", []byte(loginHTTPBody(t, map[string]string{"username": a.name, "password": a.secret})), nil, "", false)
		var v struct {
			Handle string `json:"preauthentication"`
		}
		if primary.Code != 200 || json.Unmarshal(primary.Body.Bytes(), &v) != nil || v.Handle == "" {
			t.Fatal("primary failed", primary.Code)
		}
		r := sqlRequest(t, srv, f.browser, "POST", loginMFAPath, []byte(loginHTTPBody(t, map[string]string{"preauthentication": v.Handle, "code": realLoginCode(t, a)})), nil, "", false)
		if armed.Load() || r.Code != 503 || !strings.Contains(r.Body.String(), "unknown") || len(r.Result().Cookies()) != 0 || r.Header().Get(portalSessionHeader) != "" || r.Header().Get("X-Portal-Subject") != "" {
			t.Fatal("unknown MFA delivered authority", r.Code)
		}
		var n int
		if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.browser_session WHERE account=$1", a.user.ID).Scan(&n); err != nil || !committed && n != 0 || committed && n != 1 {
			t.Fatal("commit witness", n, err)
		}
	}
}

func TestSQLMFACompetingCompletionsIntegration(t *testing.T) {
	f := newRealLoginFixture(t, false, false)
	a := f.account(t, "dual", true)
	dsn, _, identity := sessionRoleFixture(t, f)
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO session_auth.factor_generation VALUES($1,1,true)", a.user.ID); err != nil {
		t.Fatal(err)
	}
	var replicas []*Server
	var handles []string
	for range 2 {
		p, err := session.OpenSessionPrimary(f.ctx, dsn, identity)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		srv := sqlReplica(t, f, p, nil)
		srv.deps.SQLSessions.Login.MFA = &login.SQLMFA{Keys: []session.CodeKey{{Version: 1, Key: bytes.Repeat([]byte{6}, 32)}}, Decrypt: f.cipher.Decrypt}
		srv = New(srv.cfg, srv.logger, srv.deps)
		replicas = append(replicas, srv)
		r := sqlRequest(t, srv, f.browser, "POST", "/api/v1/auth/login", []byte(loginHTTPBody(t, map[string]string{"username": a.name, "password": a.secret})), nil, "", false)
		var v struct {
			Handle string `json:"preauthentication"`
		}
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &v) != nil || v.Handle == "" {
			t.Fatal("primary", r.Code)
		}
		handles = append(handles, v.Handle)
	}
	start := make(chan struct{})
	results := make(chan bool, 2)
	code := realLoginCode(t, a)
	for i, srv := range replicas {
		go func() {
			<-start
			d, err := srv.deps.SQLSessions.Login.CompleteMFA(f.ctx, handles[i], f.browser.jkt, code, session.Metadata{})
			results <- err == nil && d.Cookie != ""
		}()
	}
	close(start)
	winners := 0
	for range 2 {
		if <-results {
			winners++
		}
	}
	if winners != 1 {
		t.Fatal("competing winners", winners)
	}
	var completions, attempts int
	if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.completion WHERE account=$1", a.user.ID).Scan(&completions); err != nil || completions != 1 {
		t.Fatal("completion count", completions, err)
	}
	if err := f.pool.QueryRow(f.ctx, "SELECT sum(attempts) FROM session_auth.preauth WHERE account=$1", a.user.ID).Scan(&attempts); err != nil || attempts != 2 {
		t.Fatal("durable attempt count", attempts, err)
	}
}

func TestSQLMFARechecksMatchedFactorIntegration(t *testing.T) {
	for _, change := range []string{"generation", "disabled", "version", "role", "encryption-rotation", "other-purpose"} {
		t.Run(change, func(t *testing.T) {
			f := newRealLoginFixture(t, false, false)
			a := f.account(t, "dual", true)
			dsn, _, identity := sessionRoleFixture(t, f)
			if _, err := f.pool.Exec(f.ctx, "INSERT INTO session_auth.factor_generation VALUES($1,1,true)", a.user.ID); err != nil {
				t.Fatal(err)
			}
			p, err := session.OpenSessionPrimary(f.ctx, dsn, identity)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			srv := sqlReplica(t, f, p, nil)
			code := realLoginCode(t, a)
			decrypt := func(ctx context.Context, encrypted []byte) ([]byte, error) {
				secret, err := f.cipher.Decrypt(ctx, encrypted)
				if err != nil {
					return nil, err
				}
				switch change {
				case "generation":
					_, err = f.pool.Exec(ctx, "UPDATE session_auth.factor_generation SET generation=generation+1 WHERE account=$1", a.user.ID)
				case "disabled":
					_, err = f.pool.Exec(ctx, "UPDATE users SET is_mfa_enabled=false WHERE id=$1", a.user.ID)
				case "version":
					_, err = f.pool.Exec(ctx, "UPDATE users SET auth_version=auth_version+1 WHERE id=$1", a.user.ID)
				case "role":
					_, err = f.pool.Exec(ctx, "INSERT INTO roles(id,description) VALUES('mfa_test_operator','fixture')")
					if err == nil {
						_, err = f.pool.Exec(ctx, "INSERT INTO user_roles(user_id,role_id) VALUES($1,'mfa_test_operator')", a.user.ID)
					}
				case "encryption-rotation":
					var ciphertext []byte
					ciphertext, err = f.cipher.Encrypt(ctx, secret)
					if err == nil {
						_, err = f.pool.Exec(ctx, "UPDATE users SET mfa_totp_secret_encrypted=$2 WHERE id=$1", a.user.ID, ciphertext)
					}
				case "other-purpose":
					at := time.Now().UTC().Truncate(time.Microsecond)
					step, ok := totp.MatchCode(string(secret), code, at, 1)
					if !ok {
						t.Fatal("fixture step no longer valid")
					}
					_, err = f.pool.Exec(ctx, "INSERT INTO session_auth.accepted_step(account,generation,step,accepted,valid_through,purpose,source_id) VALUES($1,1,$2,$3,$4,'stepup',$5)", a.user.ID, step, at, totp.StepExpiry(step, 1), uuid.New())
				}
				if err != nil {
					clear(secret)
					return nil, err
				}
				return secret, nil
			}
			srv.deps.SQLSessions.Login.MFA = &login.SQLMFA{Keys: []session.CodeKey{{Version: 1, Key: bytes.Repeat([]byte{6}, 32)}}, Decrypt: decrypt}
			srv = New(srv.cfg, srv.logger, srv.deps)
			r := sqlRequest(t, srv, f.browser, "POST", "/api/v1/auth/login", []byte(loginHTTPBody(t, map[string]string{"username": a.name, "password": a.secret})), nil, "", false)
			var v struct {
				Handle string `json:"preauthentication"`
			}
			if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &v) != nil || v.Handle == "" {
				t.Fatal("primary", r.Code)
			}
			r = sqlRequest(t, srv, f.browser, "POST", loginMFAPath, []byte(loginHTTPBody(t, map[string]string{"preauthentication": v.Handle, "code": code})), nil, "", false)
			if change == "encryption-rotation" {
				if r.Code != 204 {
					t.Fatal("unchanged generation rejected rotation", r.Code)
				}
			} else {
				if r.Code < 400 || len(r.Result().Cookies()) != 0 || r.Header().Get("X-Portal-Subject") != "" {
					t.Fatal("changed factor released authority", r.Code)
				}
				var n int
				if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM session_auth.completion WHERE account=$1", a.user.ID).Scan(&n); err != nil || n != 0 {
					t.Fatal("denied completion persisted", n, err)
				}
			}
		})
	}
}
