package identification

import (
	"bytes"
	"testing"
)

func TestExplicitKindsAndCanonicalEmailBudget(t *testing.T) {
	for _, kind := range []Kind{Username, Email} {
		if !kind.Valid() {
			t.Fatal("supported kind rejected")
		}
	}
	for _, kind := range []Kind{"", "Email", "mobile", "legacy-email"} {
		if kind.Valid() {
			t.Fatal("unsupported kind admitted")
		}
	}
	canonical := Selection{Kind: Email, Value: "üser@example.test"}.BudgetValue(nil)
	if canonical != (Selection{Kind: Email, Value: " U\u0308SER@EXAMPLE.TEST "}).BudgetValue(nil) {
		t.Fatal("equivalent mailboxes used different quotas")
	}
	if canonical == (Selection{Kind: Username, Value: "üser@example.test"}).BudgetValue(nil) {
		t.Fatal("email and username selection collapsed")
	}
}

func TestBindingRejectsMixedOrMissingProvenance(t *testing.T) {
	digest := bytes.Repeat([]byte{5}, 32)
	email := Binding{Kind: Email, Digest: digest}
	username := Binding{Kind: Username, Digest: digest, UsernameEpoch: 1, UsernamePolicyID: "fixture", UsernameFingerprint: digest, UsernameLookupKeyID: "fixture"}
	if !email.Valid() || !username.Valid() {
		t.Fatal("valid provenance rejected")
	}
	for _, binding := range []Binding{
		{Kind: Email, Digest: digest, UsernameEpoch: 1},
		{Kind: Username, Digest: digest},
		{Kind: Email, Digest: []byte{1}},
		{Kind: "mobile", Digest: digest},
	} {
		if binding.Valid() {
			t.Fatal("malformed binding admitted")
		}
	}
}
