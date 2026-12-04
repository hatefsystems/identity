package contactadmission

import (
	"errors"
	"testing"
	"time"
)

func TestBudgetWindowsAndFailClosedStore(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		key    string
		window time.Duration
		name   string
	}{
		{"rate:otp:phone:fixture:1m", time.Minute, "contact-minute"},
		{"rate:otp:phone:fixture:1h", time.Hour, "contact-hour"},
		{"rate:registration:email:fixture", time.Hour, "contact-hour"},
		{"rate:registration:global:1d", 24 * time.Hour, "contact-day"},
		{"rate:registration:global:1d", time.Minute, ""},
		{"rate:otp:phone:fixture:1m", time.Hour, ""},
		{"rate:registration:username:fixture", time.Minute, ""},
	} {
		if got := budgetName(Budget{Key: tc.key, Limit: 1, Window: tc.window}); got != tc.name {
			t.Errorf("budget %s at %s: got %q, want %q", tc.key, tc.window, got, tc.name)
		}
	}
	var absent *Store
	if allowed, err := absent.Allow(t.Context(), "rate:otp:phone:fixture:1m", 1, time.Minute); allowed || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing primary permitted admission: %t (%v)", allowed, err)
	}
}
