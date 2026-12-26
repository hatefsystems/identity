package session

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
)

func TestRepairDecisionBindings(t *testing.T) {
	base := RepairDecision{Account: uuid.New(), RepairID: uuid.New(), Version: 1, Epoch: 2,
		PolicyRevision: SQLPolicyRevision, FamilyGeneration: 1, Factor: RepairPassword, Deadline: time.Now().Add(time.Minute)}
	for _, tc := range []struct {
		name   string
		change func(*RepairDecision)
		valid  bool
	}{
		{"password", func(*RepairDecision) {}, true},
		{"totp", func(d *RepairDecision) { d.Factor = RepairTOTP }, true},
		{"passkey", func(d *RepairDecision) { d.Factor = RepairPasskey; d.CredentialID = []byte{1} }, true},
		{"named replacement", func(d *RepairDecision) {
			d.Factor = RepairPasskey
			d.CredentialID = []byte{1}
			d.PreviousCredentialID = []byte{2}
		}, true},
		{"unknown factor", func(d *RepairDecision) { d.Factor = "arc" }, false},
		{"missing repair identity", func(d *RepairDecision) { d.RepairID = uuid.Nil }, false},
		{"missing account", func(d *RepairDecision) { d.Account = uuid.Nil }, false},
		{"stale policy", func(d *RepairDecision) { d.PolicyRevision-- }, false},
		{"missing family", func(d *RepairDecision) { d.FamilyGeneration = 0 }, false},
		{"incomplete clear fence", func(d *RepairDecision) { d.Fence.RepairID = uuid.New() }, false},
		{"missing deadline", func(d *RepairDecision) { d.Deadline = time.Time{} }, false},
		{"negative version", func(d *RepairDecision) { d.Version = -1 }, false},
		{"negative epoch", func(d *RepairDecision) { d.Epoch = -1 }, false},
		{"missing passkey", func(d *RepairDecision) { d.Factor = RepairPasskey }, false},
		{"same credential", func(d *RepairDecision) {
			d.Factor = RepairPasskey
			d.CredentialID = []byte{1}
			d.PreviousCredentialID = []byte{1}
		}, false},
		{"password with passkey", func(d *RepairDecision) { d.CredentialID = []byte{1} }, false},
		{"TOTP with old passkey", func(d *RepairDecision) { d.Factor = RepairTOTP; d.PreviousCredentialID = []byte{1} }, false},
		{"oversized credential", func(d *RepairDecision) { d.Factor = RepairPasskey; d.CredentialID = make([]byte, 1025) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := base
			tc.change(&d)
			if d.valid() != tc.valid {
				t.Fatal("unexpected repair binding decision")
			}
		})
	}
}

func TestRepairPreservesUnrelatedCredentialMaterial(t *testing.T) {
	owner := uuid.New()
	lost := db.WebauthnCredential{ID: []byte{1}, UserID: owner, PublicKey: []byte{1}, UserPresent: true, UserVerified: true}
	survivor := db.WebauthnCredential{ID: []byte{2}, UserID: owner, PublicKey: []byte{2}, UserPresent: true, UserVerified: true}
	newKey := db.WebauthnCredential{ID: []byte{3}, UserID: owner, PublicKey: []byte{3}, UserPresent: true, UserVerified: true}
	r := LockedRepair{decision: RepairDecision{Factor: RepairPasskey, CredentialID: newKey.ID, PreviousCredentialID: lost.ID}, credentials: []db.WebauthnCredential{lost, survivor}}
	changed := survivor
	changed.PublicKey = []byte{4}
	for _, tc := range []struct {
		name string
		keys []db.WebauthnCredential
		ok   bool
	}{
		{"exact replacement", []db.WebauthnCredential{survivor, newKey}, true},
		{"lost unrelated credential", []db.WebauthnCredential{newKey}, false},
		{"substituted survivor", []db.WebauthnCredential{changed, newKey}, false},
		{"extra credential", []db.WebauthnCredential{lost, survivor, newKey}, false},
		{"wrong removal", []db.WebauthnCredential{lost, newKey}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if r.sameSurvivingKeys(tc.keys) != tc.ok {
				t.Fatal("unexpected surviving key decision")
			}
		})
	}
	r.decision = RepairDecision{Factor: RepairTOTP}
	if !r.sameSurvivingKeys([]db.WebauthnCredential{lost, survivor}) || r.sameSurvivingKeys([]db.WebauthnCredential{lost, newKey}) {
		t.Fatal("TOTP repair changed primary inventory")
	}
}
