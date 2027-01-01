package session

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
)

// newTestManager builds a Manager backed by a MemoryStore and a plain
// (non-__Host-, insecure) cookie so tests round-trip cookies over HTTP. Both
// the manager and the store share the same injectable clock via *at.
func newTestManager(t *testing.T, at *time.Time) *Manager {
	t.Helper()
	store := NewMemoryStore()
	store.now = func() time.Time { return *at }

	codec, err := NewCookieCodec(CookieConfig{Name: "session", Secure: false, TTL: 24 * time.Hour})
	if err != nil {
		t.Fatalf("NewCookieCodec: %v", err)
	}

	m, err := NewManager(store, codec, ManagerConfig{AbsoluteTTL: 24 * time.Hour, IdleTTL: 2 * time.Hour})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	m.now = func() time.Time { return *at }
	return m
}

// requestWithCookies copies the Set-Cookie headers from rec onto a fresh GET
// request so a session issued on one response can authenticate the next.
func requestWithCookies(rec *httptest.ResponseRecorder) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, ck := range rec.Result().Cookies() {
		req.AddCookie(ck)
	}
	return req
}

func TestNewManagerValidation(t *testing.T) {
	codec, err := NewCookieCodec(CookieConfig{Name: "session", Secure: false, TTL: time.Hour})
	if err != nil {
		t.Fatalf("NewCookieCodec: %v", err)
	}
	store := NewMemoryStore()
	valid := ManagerConfig{AbsoluteTTL: 24 * time.Hour, IdleTTL: 2 * time.Hour}

	if _, err := NewManager(nil, codec, valid); err == nil {
		t.Error("NewManager(nil store) succeeded, want error")
	}
	if _, err := NewManager(store, nil, valid); err == nil {
		t.Error("NewManager(nil codec) succeeded, want error")
	}
	if _, err := NewManager(store, codec, ManagerConfig{AbsoluteTTL: 0, IdleTTL: time.Hour}); err == nil {
		t.Error("NewManager(AbsoluteTTL=0) succeeded, want error")
	}
	if _, err := NewManager(store, codec, ManagerConfig{AbsoluteTTL: time.Hour, IdleTTL: 0}); err == nil {
		t.Error("NewManager(IdleTTL=0) succeeded, want error")
	}
	if _, err := NewManager(store, codec, ManagerConfig{AbsoluteTTL: time.Hour, IdleTTL: 2 * time.Hour}); err == nil {
		t.Error("NewManager(IdleTTL > AbsoluteTTL) succeeded, want error")
	}
}

func TestManagerNeverSynthesizesOrRefreshesAuthenticationEvidence(t *testing.T) {
	for _, evidence := range []Evidence{
		{},
		{PrimaryMethod: MethodPassword, UV: UVNotApplicable, TOTPSet: true, AuthenticatedAt: time.Now().UTC().Add(-time.Hour)},
		{PrimaryMethod: MethodPasskey, UV: UVVerified, TOTPSet: true, AuthenticatedAt: time.Now().UTC().Add(-time.Hour)},
	} {
		now := time.Now().UTC()
		manager := newTestManager(t, &now)
		w := httptest.NewRecorder()
		issued, err := manager.Issue(w, IssueParams{UserID: "subject", Evidence: evidence})
		if err != nil || issued.Evidence != evidence {
			t.Fatalf("issue changed evidence: %+v %v", issued.Evidence, err)
		}
		for range 2 {
			now = now.Add(time.Minute)
			current, err := manager.Authenticate(requestWithCookies(w))
			if err != nil || current.Evidence != evidence || current.CreatedAt != issued.CreatedAt {
				t.Fatalf("activity changed authentication: %+v %v", current.Evidence, err)
			}
			persisted, err := manager.LookupByID(t.Context(), issued.UserID, issued.ID)
			if err != nil || persisted.Evidence != evidence {
				t.Fatalf("touch changed stored proof: %+v %v", persisted.Evidence, err)
			}
		}
		future := httptest.NewRecorder()
		if _, err := manager.Issue(future, IssueParams{UserID: "subject", Evidence: Evidence{PrimaryMethod: MethodPasskey, UV: UVVerified, AuthenticatedAt: now.Add(time.Nanosecond)}}); !errors.Is(err, ErrAccountIneligible) || len(future.Result().Cookies()) != 0 {
			t.Fatalf("future evidence admitted: %v", err)
		}
	}
}

func TestRetiredContactEvidenceCannotIssueOrResolveSession(t *testing.T) {
	for _, totp := range []bool{false, true} {
		t.Run("totp="+strconv.FormatBool(totp), func(t *testing.T) {
			now := time.Now().UTC()
			manager := newTestManager(t, &now)
			evidence := Evidence{PrimaryMethod: MethodContactCode, UV: UVNotApplicable, TOTPSet: true, TOTP: totp, AuthenticatedAt: now}
			for _, accounts := range []AccountState{nil, &testEvidenceAccountState{testAccountState: &testAccountState{active: true}, required: true}} {
				manager.accounts = accounts
				response := httptest.NewRecorder()
				params := IssueParams{UserID: "subject", AuthVersionSet: true, Evidence: evidence}
				if _, err := manager.Issue(response, params); !errors.Is(err, ErrAccountIneligible) || len(response.Result().Cookies()) != 0 {
					t.Fatalf("retired evidence issued a session: %v", err)
				}
				if records, err := manager.List(t.Context(), params.UserID); err != nil || len(records) != 0 {
					t.Fatalf("rejected evidence persisted authority: count=%d err=%v", len(records), err)
				}
			}

			old := liveSession(now, "subject", "old-session")
			old.Evidence, old.AuthVersionSet = evidence, true
			token, hash, err := NewToken()
			if err != nil {
				t.Fatal(err)
			}
			if err := manager.store.Create(t.Context(), hash, old); err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			manager.cookie.Write(response, token)
			request := requestWithCookies(response)
			if _, err := manager.Authenticate(request); !errors.Is(err, ErrSessionNotFound) {
				t.Fatalf("retired cookie resolved: %v", err)
			}
			if _, err := manager.LookupByID(t.Context(), old.UserID, old.ID); !errors.Is(err, ErrSessionNotFound) {
				t.Fatalf("retired owner/SID resolved: %v", err)
			}
			if _, err := manager.renew(request, old); !errors.Is(err, ErrAccountIneligible) {
				t.Fatalf("retired activity renewed: %v", err)
			}
			if stored, err := manager.store.Get(t.Context(), hash); err != nil || stored != old {
				t.Fatalf("retired evidence or lifetime rewritten: %v", err)
			}
		})
	}
}

func TestManagerIssueRequiresUserID(t *testing.T) {
	now := time.Now()
	m := newTestManager(t, &now)
	rec := httptest.NewRecorder()
	if _, err := m.Issue(rec, IssueParams{}); err != ErrMissingUserID {
		t.Fatalf("Issue(no user) error = %v, want ErrMissingUserID", err)
	}
}

func TestManagerIssueWritesCookieAndPersists(t *testing.T) {
	now := time.Now()
	m := newTestManager(t, &now)
	rec := httptest.NewRecorder()

	s, err := m.Issue(rec, IssueParams{UserID: "user-1", IP: "203.0.113.5", UserAgent: "test-agent"})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if s.ID == "" {
		t.Error("Issue returned a session with an empty public ID")
	}
	if !s.AbsoluteExpiry.Equal(now.Add(24 * time.Hour)) {
		t.Errorf("AbsoluteExpiry = %v, want %v", s.AbsoluteExpiry, now.Add(24*time.Hour))
	}
	if !s.IdleExpiry.Equal(now.Add(2 * time.Hour)) {
		t.Errorf("IdleExpiry = %v, want %v", s.IdleExpiry, now.Add(2*time.Hour))
	}

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Value == "" {
		t.Fatalf("Issue did not write a session cookie: %+v", cookies)
	}
	// The raw token must never equal the public ID.
	if cookies[0].Value == s.ID {
		t.Error("session cookie carries the public ID instead of an opaque token")
	}
}

func TestManagerIssueRecoveryEnrollmentIsRestrictedToTenMinutes(t *testing.T) {
	now := time.Now()
	m := newTestManager(t, &now)
	rec := httptest.NewRecorder()

	s, err := m.Issue(rec, IssueParams{UserID: "user-1", Kind: KindRecoveryEnrollment})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if s.Kind != KindRecoveryEnrollment {
		t.Fatalf("Kind = %q, want %q", s.Kind, KindRecoveryEnrollment)
	}
	want := now.Add(RecoveryEnrollmentTTL)
	if !s.AbsoluteExpiry.Equal(want) || !s.IdleExpiry.Equal(want) {
		t.Fatalf("restricted expiries = %v / %v, want %v", s.AbsoluteExpiry, s.IdleExpiry, want)
	}

	now = want.Add(time.Nanosecond)
	if _, err := m.Authenticate(requestWithCookies(rec)); err != ErrSessionNotFound {
		t.Fatalf("Authenticate after restricted TTL = %v, want ErrSessionNotFound", err)
	}
}

func TestRecoveryEnrollmentHandoffDeadline(t *testing.T) {
	now := time.Now().UTC()
	m := newTestManager(t, &now)
	p := IssueParams{UserID: uuid.NewString(), Kind: KindRecoveryEnrollment, RecoverySessionID: uuid.New(),
		Evidence: Evidence{Earned: Earned{Profile: ProfileRepair, PolicyVersion: EvidencePolicyVersion}}, RecoveryDeadline: now.Add(RecoveryEnrollmentTTL)}
	now = now.Add(8 * time.Minute)
	r := httptest.NewRecorder()
	s, err := m.Issue(r, p)
	if err != nil || s.ID != p.RecoverySessionID.String() || !s.AbsoluteExpiry.Equal(p.RecoveryDeadline) || !s.IdleExpiry.Equal(p.RecoveryDeadline) ||
		len(r.Result().Cookies()) != 1 || r.Result().Cookies()[0].MaxAge != 120 {
		t.Fatal("delayed enrollment renewed or lost the SQL deadline", err)
	}
	now = p.RecoveryDeadline
	for _, deadline := range []time.Time{now, now.Add(-time.Microsecond), {}} {
		p.RecoveryDeadline = deadline
		r := httptest.NewRecorder()
		if _, err := m.Issue(r, p); !errors.Is(err, ErrAccountIneligible) || len(r.Result().Cookies()) != 0 {
			t.Fatal("expired or missing enrollment deadline admitted", err)
		}
	}
}

func TestManagerAuthenticateNoCookie(t *testing.T) {
	now := time.Now()
	m := newTestManager(t, &now)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if _, err := m.Authenticate(req); err != ErrNoSession {
		t.Fatalf("Authenticate(no cookie) error = %v, want ErrNoSession", err)
	}
}

func TestManagerIssueThenAuthenticate(t *testing.T) {
	now := time.Now()
	m := newTestManager(t, &now)

	rec := httptest.NewRecorder()
	issued, err := m.Issue(rec, IssueParams{UserID: "user-1"})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// Advance one hour, then authenticate; the idle deadline should slide.
	now = now.Add(time.Hour)
	req := requestWithCookies(rec)
	got, err := m.Authenticate(req)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if got.ID != issued.ID {
		t.Errorf("Authenticate returned session ID %q, want %q", got.ID, issued.ID)
	}
	if got.UserID != "user-1" {
		t.Errorf("Authenticate returned UserID %q, want user-1", got.UserID)
	}
	wantIdle := now.Add(2 * time.Hour)
	if !got.IdleExpiry.Equal(wantIdle) {
		t.Errorf("IdleExpiry = %v, want slid to %v", got.IdleExpiry, wantIdle)
	}
}

func TestManagerAuthenticateClampsIdleToAbsolute(t *testing.T) {
	now := time.Now()

	// This test needs an idle window that fits inside a shorter absolute
	// ceiling so that sliding the idle deadline forward while the session is
	// still live would overshoot the ceiling. The shared newTestManager uses a
	// 2h idle / 24h absolute policy, under which the session would lapse on
	// idle (at 2h) long before the absolute deadline is ever approached, so we
	// build a dedicated 2h-idle / 3h-absolute manager here.
	store := NewMemoryStore()
	store.now = func() time.Time { return now }
	codec, err := NewCookieCodec(CookieConfig{Name: "session", Secure: false, TTL: 24 * time.Hour})
	if err != nil {
		t.Fatalf("NewCookieCodec: %v", err)
	}
	m, err := NewManager(store, codec, ManagerConfig{AbsoluteTTL: 3 * time.Hour, IdleTTL: 2 * time.Hour})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	m.now = func() time.Time { return now }

	rec := httptest.NewRecorder()
	issued, err := m.Issue(rec, IssueParams{UserID: "user-1"})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// Advance 90 minutes: still inside the 2h idle window (session live), but
	// sliding idle forward by 2h now reaches 3.5h, past the 3h absolute ceiling
	// — so it must be clamped back to the absolute deadline.
	now = now.Add(90 * time.Minute)
	got, err := m.Authenticate(requestWithCookies(rec))
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if got.IdleExpiry.After(issued.AbsoluteExpiry) {
		t.Errorf("IdleExpiry %v exceeded AbsoluteExpiry %v (not clamped)", got.IdleExpiry, issued.AbsoluteExpiry)
	}
	if !got.IdleExpiry.Equal(issued.AbsoluteExpiry) {
		t.Errorf("IdleExpiry = %v, want clamped to %v", got.IdleExpiry, issued.AbsoluteExpiry)
	}
}

func TestManagerAuthenticateExpired(t *testing.T) {
	now := time.Now()
	m := newTestManager(t, &now)

	rec := httptest.NewRecorder()
	if _, err := m.Issue(rec, IssueParams{UserID: "user-1"}); err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// Advance past the absolute ceiling.
	now = now.Add(25 * time.Hour)
	if _, err := m.Authenticate(requestWithCookies(rec)); err != ErrSessionNotFound {
		t.Fatalf("Authenticate(expired) error = %v, want ErrSessionNotFound", err)
	}
}

func TestManagerRevokeIdempotent(t *testing.T) {
	now := time.Now()
	m := newTestManager(t, &now)

	// Revoking with no cookie still succeeds and clears the client cookie.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/logout", nil)
	revoked, ok, err := m.Revoke(rec, req)
	if err != nil {
		t.Fatalf("Revoke(no cookie): %v", err)
	}
	// Nothing was revoked, so there is no account to attribute a logout to. The
	// audit trail relies on this to keep an unauthenticated endpoint from
	// appending unattributable rows.
	if ok {
		t.Error("Revoke(no cookie) reported a revoked session")
	}
	if revoked != (Session{}) {
		t.Errorf("Revoke(no cookie) returned a session: %+v", revoked)
	}
	if len(rec.Result().Cookies()) != 1 {
		t.Fatal("Revoke(no cookie) did not clear the cookie")
	}

	// Issue, then revoke; the session must no longer authenticate.
	issueRec := httptest.NewRecorder()
	issued, err := m.Issue(issueRec, IssueParams{UserID: "user-1"})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	revokeRec := httptest.NewRecorder()
	revoked, ok, err = m.Revoke(revokeRec, requestWithCookies(issueRec))
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if !ok {
		t.Fatal("Revoke did not report the revoked session")
	}
	// The returned session identifies who logged out, which the caller cannot
	// learn any other way: logout is unauthenticated and the store is keyed by
	// token hash.
	if revoked.UserID != "user-1" {
		t.Errorf("revoked.UserID = %q, want %q", revoked.UserID, "user-1")
	}
	if revoked.ID != issued.ID {
		t.Errorf("revoked.ID = %q, want %q", revoked.ID, issued.ID)
	}
	if _, err := m.Authenticate(requestWithCookies(issueRec)); err != ErrSessionNotFound {
		t.Fatalf("Authenticate after revoke error = %v, want ErrSessionNotFound", err)
	}

	// A second revoke of the same cookie is a no-op: the session is already gone,
	// so it reports no state change rather than a second logout.
	secondRec := httptest.NewRecorder()
	_, ok, err = m.Revoke(secondRec, requestWithCookies(issueRec))
	if err != nil {
		t.Fatalf("Revoke(already revoked): %v", err)
	}
	if ok {
		t.Error("revoking an already-revoked session reported a state change")
	}
}

func TestManagerListAndRevokeByID(t *testing.T) {
	now := time.Now()
	m := newTestManager(t, &now)

	rec1 := httptest.NewRecorder()
	s1, err := m.Issue(rec1, IssueParams{UserID: "user-1"})
	if err != nil {
		t.Fatalf("Issue 1: %v", err)
	}
	rec2 := httptest.NewRecorder()
	if _, err := m.Issue(rec2, IssueParams{UserID: "user-1"}); err != nil {
		t.Fatalf("Issue 2: %v", err)
	}

	sessions, err := m.List(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("List returned %d sessions, want 2", len(sessions))
	}

	// Revoke by ID scoped to a different user must not remove it.
	removed, err := m.RevokeByID(t.Context(), "user-2", s1.ID)
	if err != nil {
		t.Fatalf("RevokeByID: %v", err)
	}
	if removed {
		t.Fatal("RevokeByID allowed cross-user revocation")
	}

	removed, err = m.RevokeByID(t.Context(), "user-1", s1.ID)
	if err != nil {
		t.Fatalf("RevokeByID: %v", err)
	}
	if !removed {
		t.Fatal("RevokeByID did not remove the owner's session")
	}
}

func TestManagerRevokeAllForUser(t *testing.T) {
	now := time.Now()
	m := newTestManager(t, &now)

	for i := 0; i < 3; i++ {
		if _, err := m.Issue(httptest.NewRecorder(), IssueParams{UserID: "user-1"}); err != nil {
			t.Fatalf("Issue: %v", err)
		}
	}
	if err := m.RevokeAllForUser(t.Context(), "user-1"); err != nil {
		t.Fatalf("RevokeAllForUser: %v", err)
	}
	sessions, err := m.List(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("user-1 still has %d sessions after RevokeAllForUser", len(sessions))
	}
}

func TestManagerCookieName(t *testing.T) {
	now := time.Now()
	m := newTestManager(t, &now)
	if m.CookieName() != "session" {
		t.Fatalf("CookieName() = %q, want session", m.CookieName())
	}
}

func TestManagerContextCancellation(t *testing.T) {
	now := time.Now()
	m := newTestManager(t, &now)
	rec := httptest.NewRecorder()
	s, err := m.Issue(rec, IssueParams{UserID: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	request := requestWithCookies(rec).WithContext(ctx)
	operations := map[string]func() error{
		"issue": func() error {
			_, err := m.IssueContext(ctx, httptest.NewRecorder(), IssueParams{UserID: "owner"})
			return err
		},
		"authenticate": func() error { _, err := m.Authenticate(request); return err },
		"lookup":       func() error { _, err := m.LookupByID(ctx, s.UserID, s.ID); return err },
		"list":         func() error { _, err := m.List(ctx, s.UserID); return err },
		"revoke":       func() error { _, _, err := m.Revoke(httptest.NewRecorder(), request); return err },
		"revoke_id":    func() error { _, err := m.RevokeByID(ctx, s.UserID, s.ID); return err },
		"revoke_all":   func() error { return m.RevokeAllForUser(ctx, s.UserID) },
		"claim":        func() error { _, err := m.ClaimRecoveryEnrollment(ctx, s.UserID, s.ID); return err },
		"release":      func() error { return m.ReleaseRecoveryEnrollment(ctx, s.UserID, s.ID) },
	}
	for name, operation := range operations {
		if err := operation(); !errors.Is(err, context.Canceled) {
			t.Errorf("%s lost request cancellation: %v", name, err)
		}
	}
	if _, err := m.LookupByID(t.Context(), s.UserID, s.ID); err != nil {
		t.Fatalf("canceled revocation removed the session: %v", err)
	}
}

type lookupStore struct {
	Store
	lookup Session
}

func (s lookupStore) GetByID(context.Context, string, string) (Session, error) { return s.lookup, nil }

func TestManagerLookupDefendsAgainstMalformedOrExpiredStoreResults(t *testing.T) {
	now := time.Now()
	m := newTestManager(t, &now)
	s := liveSession(now, "owner", "id")
	for _, test := range []struct {
		name   string
		change func(*Session)
		want   error
	}{
		{"owner mismatch", func(s *Session) { s.UserID = "other" }, ErrStoreUnavailable},
		{"ID mismatch", func(s *Session) { s.ID = "other" }, ErrStoreUnavailable},
		{"unsupported kind", func(s *Session) { s.Kind = "" }, ErrStoreUnavailable},
		{"invalid version", func(s *Session) { s.AuthVersion = -1 }, ErrStoreUnavailable},
		{"deadline reached", func(s *Session) { s.CreatedAt = now.Add(-time.Hour); s.LastSeenAt = s.CreatedAt; s.IdleExpiry = now }, ErrSessionNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			value := s
			test.change(&value)
			m.store = lookupStore{lookup: value}
			if _, err := m.LookupByID(t.Context(), s.UserID, s.ID); !errors.Is(err, test.want) {
				t.Fatalf("LookupByID: %v, want %v", err, test.want)
			}
		})
	}
}
