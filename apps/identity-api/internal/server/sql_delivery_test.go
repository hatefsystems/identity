package server

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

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
