package contactproof

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
)

func TestRecoveryEligibility(t *testing.T) {
	stamp := func(at time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: at, Valid: true} }
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	verified := time.Date(2026, 3, 7, 15, 0, 0, 123456000, time.UTC)
	at := verified.Add(24 * time.Hour)
	if at.In(zone).Hour() == verified.In(zone).Hour() {
		t.Fatal("fixture must span DST")
	}
	for _, channel := range []string{Email, Phone} {
		t.Run(channel, func(t *testing.T) {
			method := EmailOTP
			if channel == Phone {
				method = SMSOTP
			}
			proof := Evidence{AccountID: uuid.New(), Channel: channel, VerifiedAt: verified, Origin: OriginMaintenance, Method: method}
			envelope := []byte("opaque-test-generation")
			digest := sha256.Sum256(envelope)
			row := db.CurrentRecoveryContactRow{UserID: proof.AccountID, Channel: channel, Method: method, AssociationID: uuid.New(),
				EvidenceEncrypted: envelope, VerificationSha256: digest[:], PolicyRevision: 1,
				VerifiedAt: stamp(verified), AssociatedAt: stamp(verified.Add(time.Second)), RecoveryEligibleAt: stamp(at)}
			for _, delta := range []time.Duration{-time.Microsecond, 0, time.Microsecond, 24 * time.Hour} {
				row.DecisionTime = stamp(at.Add(delta).In(zone))
				d, err := decideRecovery(row, proof)
				if err != nil || d.Eligible != (delta >= 0) || (d.Binding() != "") != d.Eligible || d.EligibleAt != at || (d.State() == "cooling") != (delta < 0) {
					t.Fatal("absolute boundary", delta, err)
				}
			}
			original, _ := decideRecovery(row, proof)
			for _, mutate := range []func(*db.CurrentRecoveryContactRow){
				func(r *db.CurrentRecoveryContactRow) { r.AssociationID = uuid.New() },
				func(r *db.CurrentRecoveryContactRow) { r.PolicyRevision++ },
				func(r *db.CurrentRecoveryContactRow) { r.CurrentVersion++ },
			} {
				next := row
				mutate(&next)
				d, err := decideRecovery(next, proof)
				if err != nil || !d.Eligible || d.Binding() == original.Binding() || d.EligibleAt != at {
					t.Fatal("stale pending authority")
				}
			}
			for _, mutate := range []func(*db.CurrentRecoveryContactRow){
				func(r *db.CurrentRecoveryContactRow) { r.AssociationID = uuid.Nil },
				func(r *db.CurrentRecoveryContactRow) { r.VerificationSha256 = nil },
				func(r *db.CurrentRecoveryContactRow) { r.VerifiedAt.Valid = false },
				func(r *db.CurrentRecoveryContactRow) {
					r.InitialRegistration = true
					r.RecoveryEligibleAt = r.VerifiedAt
				},
				func(r *db.CurrentRecoveryContactRow) { r.EndedAt = stamp(at) },
				func(r *db.CurrentRecoveryContactRow) { r.AuthVersion++ },
				func(r *db.CurrentRecoveryContactRow) { r.RecoveryEligibleAt = stamp(at.Add(-time.Microsecond)) },
			} {
				next := row
				mutate(&next)
				d, err := decideRecovery(next, proof)
				if err == nil || d.State() != "unknown" || d.Binding() != "" {
					t.Fatal("invalid history granted authority")
				}
			}
			proof.Origin = OriginUnknown
			if _, err := decideRecovery(row, proof); err == nil {
				t.Fatal("unknown origin accepted")
			}
			proof.Origin = OriginRegistration
			if channel == Email {
				proof.Method = EmailLink
				row.Method = EmailLink
			}
			row.InitialRegistration = true
			row.RecoveryEligibleAt = row.VerifiedAt
			row.DecisionTime = row.AssociatedAt
			if d, err := decideRecovery(row, proof); err != nil || !d.Eligible || d.EligibleAt != verified {
				t.Fatal("genuine birth exemption")
			}
		})
	}
}
