package session

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
	"time"
)

type waitingAccountState struct {
	testAccountState
	before func()
}

func (a *waitingAccountState) WithActive(ctx context.Context, id string, version int64, fn func() error) error {
	a.before()
	return a.testAccountState.WithActive(ctx, id, version, fn)
}

func TestEarnedEvidenceAdmission(t *testing.T) {
	primaryAt := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	factorAt := primaryAt.Add(time.Minute)
	for _, primary := range []struct {
		name, method, credential string
		uv                       UV
		eligible                 bool
	}{
		{"password", MethodPassword, "password", UVNotApplicable, true},
		{"passkey_uv", MethodPasskey, "credential", UVVerified, true},
		{"passkey_up", MethodPasskey, "credential", UVNotVerified, false},
		{"passkey_unknown", MethodPasskey, "credential", UVUnknown, false},
		{"enrollment", "enrollment", "credential", UVVerified, false},
		{"inventory", MethodPasskey, "", UVVerified, false},
		{"contact", MethodContactCode, "contact", UVNotApplicable, false},
		{"no_primary", "", "", UVUnknown, false},
	} {
		for _, second := range []string{"none", "totp", "backup", "both"} {
			t.Run(primary.name+"/"+second, func(t *testing.T) {
				e := PrimaryEvidence(primary.method, primary.uv, primary.credential, primaryAt)
				if e.Admits(ProfilePreauth, true, false) != primary.eligible || e.Admits(ProfileNormal, false, true) {
					t.Fatal("wrong preauthentication profile admission")
				}
				e.Earned.Profile, e.Earned.CompletedAt = ProfileNormal, factorAt
				if second == "totp" || second == "both" {
					e.TOTP, e.Earned.TOTPVerifiedAt, e.Earned.TOTPStep = true, factorAt, factorAt.Unix()/30
				}
				if second == "backup" || second == "both" {
					e.Earned.Backup = BackupConsumption{Reference: "spent-code", Generation: 1, ConsumedAt: factorAt}
				}
				for _, required := range []bool{false, true} {
					for _, allowBackup := range []bool{false, true} {
						want := primary.eligible && (second == "totp" || second == "backup" && allowBackup || second == "none" && !required)
						if e.Admits(ProfileNormal, required, allowBackup) != want || e.Admits(ProfilePreauth, true, allowBackup) {
							t.Fatalf("profile admission: MFA required=%t, backup allowed=%t, want=%t", required, allowBackup, want)
						}
					}
				}
				if second == "backup" && (e.TOTP || !e.TOTPSet || e.AdminEligible()) {
					t.Fatal("backup was promoted to actual TOTP or administrative authority")
				}
			})
		}
	}
}

func TestEarnedSerializationRejectsUnknownFieldsAndPolicyVersions(t *testing.T) {
	evidence := PrimaryEvidence(MethodPasskey, UVVerified, "credential", time.Now())
	raw, err := json.Marshal(evidence.Earned)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{`{"unexpected":true,`, `{"Profile":"normal",`} {
		var decoded Earned
		if DecodeCanonicalEvidenceJSON(prefix+string(raw[1:]), &decoded) {
			t.Fatal("accepted noncanonical evidence")
		}
	}
	evidence.Earned.PolicyVersion++
	if evidence.Admits(ProfilePreauth, true, false) {
		t.Fatal("admitted unknown policy version")
	}
}

func TestIssueRejectsWrongProfileAndExpiredPreauthUnderLock(t *testing.T) {
	now := time.Now().UTC()
	manager := newTestManager(t, &now)
	evidence := PrimaryEvidence(MethodPassword, UVNotApplicable, "password", now)
	params := IssueParams{UserID: "subject", AuthVersionSet: true, DPoPJKT: "key", Evidence: evidence}
	for _, kind := range []Kind{KindAuthenticated, KindRecoveryEnrollment} {
		params.Kind = kind
		w := httptest.NewRecorder()
		if _, err := manager.Issue(w, params); !errors.Is(err, ErrAccountIneligible) || len(w.Result().Cookies()) != 0 {
			t.Fatalf("preauth granted %s cookie: %v", kind, err)
		}
	}

	params.Kind = KindAuthenticated
	params.Evidence.Earned.Profile = ProfileNormal
	params.Evidence.Earned.CompletedAt = now
	params.PreauthDeadline = now.Add(time.Second)
	manager.accounts = &waitingAccountState{testAccountState: testAccountState{active: true}, before: func() {
		now = params.PreauthDeadline
	}}
	w := httptest.NewRecorder()
	if _, err := manager.Issue(w, params); !errors.Is(err, ErrAccountIneligible) || len(w.Result().Cookies()) != 0 {
		t.Fatalf("preauth expired while waiting for account authority: %v", err)
	}
}
