package config

import "testing"

func TestLoginValidatesOnlyPasswordGate(t *testing.T) {
	for _, key := range []string{"LOGIN_EMAIL_ENABLED", "LOGIN_CODE_HMAC_KEY", "LOGIN_SMTP_PORT", "SMS_ENABLED"} {
		t.Setenv(key, "unused-invalid")
	}
	for _, tc := range []struct {
		gate string
		want bool
	}{{"", false}, {"false", false}, {"true", true}} {
		t.Setenv("LOGIN_ENABLED", tc.gate)
		cfg, err := LoadLogin("production")
		if err != nil || cfg.Enabled != tc.want {
			t.Fatalf("password gate %q: %+v %v", tc.gate, cfg, err)
		}
	}
	t.Setenv("LOGIN_ENABLED", "TRUE")
	if _, err := LoadLogin("development"); err == nil {
		t.Fatal("noncanonical rollout gate accepted")
	}
}
