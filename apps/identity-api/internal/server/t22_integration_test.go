//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/actionproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactadmission"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactcode"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/passwordmanager"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

// Each replica has independent PostgreSQL and Redis connections. Only the
// existing legacy session mode is exercised here; T22 does not activate T16A.
func t22HTTPReplica(t *testing.T, f *realPasswordFixture, fault *atomic.Int32) *httptest.Server {
	t.Helper()
	cfg := f.pool.Config()
	if fault != nil {
		commit, err := (&pgproto3.Query{String: "commit"}).Encode(nil)
		if err != nil {
			t.Fatal(err)
		}
		dial := cfg.ConnConfig.DialFunc
		cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &signupCommitConnection{Conn: conn, commitMessage: commit, fault: fault}, nil
		}
	}
	writer, err := pgxpool.NewWithConfig(f.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	// Contact admission has its own unfaulted pool. A lost deciding COMMIT
	// must never make a previously claimed OTP available for another proof.
	ledger, err := pgxpool.NewWithConfig(f.ctx, f.pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ledger.Close)
	cache := redis.NewClient(f.sessionClient.Options())
	t.Cleanup(func() { _ = cache.Close() })
	manager := newLoginSessionManager(t, cache, session.NewDBAccountState(ledger))
	admission, err := contactadmission.New(session.PrimaryDB{Pool: ledger}, bytes.Repeat([]byte{0x46}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := contactcode.NewSQLStore(admission)
	if err != nil {
		t.Fatal(err)
	}
	codes, err := contactcode.New(contactcode.Config{HashKey: bytes.Repeat([]byte{0x45}, 32), PasswordChangeEmail: loginEmailCapture{f.delivery}, PerDestinationPerMinute: 5, PerDestinationPerHour: 20, PerSourcePerHour: 100}, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	proofs, err := actionproof.NewPasswordChange(actionproof.Config{BindingKey: bytes.Repeat([]byte{0x68}, 32)}, actionproof.Deps{DB: writer, Queries: db.New(writer), Codes: codes, Cipher: f.cipher, Limiter: admission, Sessions: manager})
	if err != nil {
		t.Fatal(err)
	}
	mutations, err := passwordmanager.New(passwordmanager.Deps{DB: writer, Queries: db.New(writer), Sessions: manager, Limiter: admission, Policy: accountpolicy.Policy{PasswordLoginEnabled: true, Usernames: f.names, ContactCipher: f.cipher}, Proofs: proofs})
	if err != nil {
		t.Fatal(err)
	}
	deps := f.server.deps
	deps.SessionManager, deps.Passwords, deps.PasswordChangeProofs = manager, mutations, passwordProofHTTPAdapter{proofs}
	replica := httptest.NewServer(New(f.server.cfg, f.server.logger, deps).Handler())
	t.Cleanup(replica.Close)
	return replica
}

func t22Request(t *testing.T, f *realPasswordFixture, target *httptest.Server, current session.Session, cookies []*http.Cookie, method, path, body, proof string) *http.Request {
	t.Helper()
	r, err := http.NewRequestWithContext(f.ctx, method, target.URL+path, bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	if proof != "" {
		r.Header.Set("X-Action-Proof", proof)
	}
	f.browser.authorize(t, r, current, cookies...)
	return r
}

func t22Exchange(t *testing.T, client *http.Client, request *http.Request, want int) map[string]json.RawMessage {
	t.Helper()
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("owned HTTP exchange failed")
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 8193))
	if err != nil || len(body) > 8192 || response.StatusCode != want {
		t.Fatalf("owned HTTP response status=%d want=%d", response.StatusCode, want)
	}
	if !bytes.Contains([]byte(response.Header.Get("Cache-Control")), []byte("no-store")) {
		t.Fatal("sensitive response permits caching")
	}
	var result map[string]json.RawMessage
	if len(body) != 0 && json.Unmarshal(body, &result) != nil {
		t.Fatal("invalid bounded HTTP response")
	}
	return result
}

func TestT22HTTPReplicasOneUseIntegration(t *testing.T) {
	f := newRealPasswordFixture(t, true)
	a := f.account(t, "password_only", false)
	login := f.request(t, f.browser, "/api/v1/auth/login", map[string]string{"identifier_type": "username", "identifier": a.name, "password": a.secret}, 204)
	current, cookies := f.session(t, login), login.Result().Cookies()
	first, second := t22HTTPReplica(t, f, nil), t22HTTPReplica(t, f, nil)
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 20 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	challenge := t22Exchange(t, client, t22Request(t, f, first, current, cookies, "POST", passwordChangeProofPath+"/challenge", loginHTTPBody(t, map[string]string{"password": a.secret, "channel": "email"}), ""), 202)
	var handle string
	if json.Unmarshal(challenge["challenge"], &handle) != nil || handle == "" {
		t.Fatal("challenge missing")
	}
	verified := t22Exchange(t, client, t22Request(t, f, second, current, cookies, "POST", passwordChangeProofPath+"/verify", loginHTTPBody(t, map[string]string{"challenge": handle, "code": f.delivery.last()}), ""), 200)
	var proof string
	if json.Unmarshal(verified["action_proof"], &proof) != nil || proof == "" || !bytes.Equal(challenge["expires_at"], verified["expires_at"]) {
		t.Fatal("replica exchange lost original proof/deadline")
	}
	// Sign independently before the barrier; each request has its own nonce/JTI.
	requests := []*http.Request{
		t22Request(t, f, first, current, cookies, "PUT", passwordPath, passwordMutationBody(t, "change", a.secret), proof),
		t22Request(t, f, second, current, cookies, "PUT", passwordPath, passwordMutationBody(t, "change", a.secret), proof),
	}
	start, result := make(chan struct{}), make(chan int, 2)
	for _, request := range requests {
		go func() {
			<-start
			response, err := client.Do(request)
			if err != nil {
				result <- 0
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 8193))
			_ = response.Body.Close()
			result <- response.StatusCode
		}()
	}
	close(start)
	aStatus, bStatus := <-result, <-result
	if aStatus > bStatus {
		aStatus, bStatus = bStatus, aStatus
	}
	if aStatus != 204 || bStatus != 403 {
		t.Fatalf("two replicas returned %d/%d; want one authorized no-op", aStatus, bStatus)
	}
	digest := sha256.Sum256([]byte(proof))
	var remaining int
	if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM password_change_action_proofs WHERE proof_digest=$1", digest[:]).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatal("independent SQL witness found reusable proof")
	}
	f.assertState(t, a, a.user.AuthVersion, &a.secret)
}

func TestT22HTTPWireLostCommitAcknowledgementsIntegration(t *testing.T) {
	for _, operation := range []string{"issuance", "mutation"} {
		for _, outcome := range []struct {
			name  string
			fault int32
		}{{"before_commit", disconnectBeforeCommit}, {"after_commit", disconnectAfterCommit}} {
			t.Run(operation+"/"+outcome.name, func(t *testing.T) {
				f := newRealPasswordFixture(t, true)
				a := f.account(t, "password_only", false)
				login := f.request(t, f.browser, "/api/v1/auth/login", map[string]string{"identifier_type": "username", "identifier": a.name, "password": a.secret}, 204)
				current, cookies := f.session(t, login), login.Result().Cookies()
				var fault atomic.Int32
				first, second := t22HTTPReplica(t, f, &fault), t22HTTPReplica(t, f, nil)
				client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 20 * time.Second}
				t.Cleanup(client.CloseIdleConnections)
				challenge := t22Exchange(t, client, t22Request(t, f, first, current, cookies, "POST", passwordChangeProofPath+"/challenge", loginHTTPBody(t, map[string]string{"password": a.secret, "channel": "email"}), ""), 202)
				var handle string
				if json.Unmarshal(challenge["challenge"], &handle) != nil || handle == "" {
					t.Fatal("challenge missing")
				}
				body := loginHTTPBody(t, map[string]string{"challenge": handle, "code": f.delivery.last()})
				if operation == "issuance" {
					fault.Store(outcome.fault)
					response := t22Exchange(t, client, t22Request(t, f, first, current, cookies, "POST", passwordChangeProofPath+"/verify", body, ""), 503)
					if string(response["error"]) != `"outcome_unknown"` || response["action_proof"] != nil {
						t.Fatal("uncertain issuance released tentative authority")
					}
					// The SQL claim was made through an independent connection before
					// the deciding commit fault. It cannot be verified a second time.
					t22Exchange(t, client, t22Request(t, f, second, current, cookies, "POST", passwordChangeProofPath+"/verify", body, ""), 401)
					var rows int
					if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM password_change_action_proofs WHERE user_id=$1", a.user.ID).Scan(&rows); err != nil || rows != boolCount(outcome.fault == disconnectAfterCommit) {
						t.Fatal("SQL witness disagrees with actual issuance commit boundary")
					}
					f.assertState(t, a, a.user.AuthVersion, &a.secret)
					return
				}
				verified := t22Exchange(t, client, t22Request(t, f, second, current, cookies, "POST", passwordChangeProofPath+"/verify", body, ""), 200)
				var proof string
				if json.Unmarshal(verified["action_proof"], &proof) != nil || proof == "" {
					t.Fatal("proof missing")
				}
				fault.Store(outcome.fault)
				replacement := "T22 wire outcome exact replacement password"
				response := t22Exchange(t, client, t22Request(t, f, first, current, cookies, "PUT", passwordPath, passwordMutationBody(t, "change", replacement), proof), 503)
				if string(response["error"]) != `"outcome_unknown"` {
					t.Fatal("uncertain mutation was reported as a known outcome")
				}
				var rows int
				if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM password_change_action_proofs WHERE user_id=$1", a.user.ID).Scan(&rows); err != nil {
					t.Fatal("independent SQL witness unavailable")
				}
				if outcome.fault == disconnectAfterCommit {
					if rows != 0 {
						t.Fatal("lost acknowledgement restored spent authority")
					}
					f.assertState(t, a, a.user.AuthVersion+1, &replacement)
				} else {
					if rows != 1 {
						t.Fatal("known database rollback lost the original proof row")
					}
					f.assertState(t, a, a.user.AuthVersion, &a.secret)
				}
				// Deliberately no automatic mutation retry or proof recreation.
				if fault.Load() != 0 {
					t.Fatal("test did not intercept the actual COMMIT wire message")
				}
			})
		}
	}
}

func boolCount(value bool) int {
	if value {
		return 1
	}
	return 0
}
