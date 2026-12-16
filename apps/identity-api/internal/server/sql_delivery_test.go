package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

func TestSQLDeliveryCannotOutliveDecisionDeadline(t *testing.T) {
	s := &Server{}
	w := httptest.NewRecorder()
	d := session.SQLDelivery{Subject: uuid.New(), SID: uuid.New(), Cookie: "not-released", Expires: time.Now().Add(time.Hour), DecisionUntil: time.Now()}
	s.deliverSQLLogin(w, httptest.NewRequest("POST", "/api/v1/auth/login/mfa", nil), d, session.MethodPassword)
	if w.Code != 503 || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-Portal-Subject") != "" || w.Header().Get(portalSessionHeader) != "" {
		t.Fatal("expired delivery released authority")
	}
}

type loginDeliveryRecorder func()

func (record loginDeliveryRecorder) Record(context.Context, audit.Event) error {
	record()
	return nil
}

func TestSQLDeliveryRechecksDeadlineAfterAuditing(t *testing.T) {
	cookie, err := session.NewCookieCodec(session.CookieConfig{
		Name: session.DefaultCookieName, Secure: true, TTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	var audited bool
	deadline := time.Now().Add(150 * time.Millisecond)
	s := &Server{deps: Deps{
		SQLSessions: &SQLSessions{Cookie: cookie},
		AuditRecorder: loginDeliveryRecorder(func() {
			audited = true
			time.Sleep(time.Until(deadline) + time.Millisecond)
		}),
	}}
	w := httptest.NewRecorder()
	d := session.SQLDelivery{Subject: uuid.New(), SID: uuid.New(), Cookie: "disposable-cookie", Expires: deadline.Add(time.Hour), DecisionUntil: deadline}
	s.deliverSQLLogin(w, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil), d, session.MethodPassword)
	if !audited {
		t.Fatal("delivery did not reach the audit recorder")
	}
	if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != `{"error":"outcome_unknown"}` {
		t.Fatalf("audit delay returned status %d", w.Code)
	}
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-Portal-Subject") != "" || w.Header().Get(portalSessionHeader) != "" {
		t.Fatal("audit delay released expired authority")
	}
}
