package session

import (
	"encoding/json"
	"time"
)

// DecodeCanonicalEvidenceJSON validates private, server-written records. The
// round trip rejects missing, unknown and duplicate fields before use.
func DecodeCanonicalEvidenceJSON[T any](body string, record *T) bool {
	if len(body) > 4096 || json.Unmarshal([]byte(body), record) != nil {
		return false
	}
	canonical, err := json.Marshal(record)
	return err == nil && string(canonical) == body
}

// EvidenceProfile identifies the authority earned by a ceremony.
type EvidenceProfile string

// The evidence profiles define separate admission boundaries.
const (
	ProfileNormal  EvidenceProfile = "normal"
	ProfilePreauth EvidenceProfile = "preauth"
	ProfileRepair  EvidenceProfile = "repair"

	// EvidencePolicyVersion identifies this composition policy. The existing
	// account auth version independently fences account-specific changes.
	EvidencePolicyVersion = 1
)

// Earned records immutable facts associated with an Evidence profile. References
// identify a credential slot or credential digest, never authentication input.
type Earned struct {
	Profile           EvidenceProfile
	PolicyVersion     int
	PrimaryCredential string
	TOTPVerifiedAt    time.Time
	TOTPStep          int64
	Backup            BackupConsumption
	CompletedAt       time.Time
}

// BackupConsumption is reserved for a policy-admitted, consumed MFA backup.
// It is independent of both assertion UV and actual TOTP.
type BackupConsumption struct {
	Reference  string
	Generation int64
	ConsumedAt time.Time
}

// PrimaryEvidence starts a profile from a verified primary. Its timestamp is
// the original primary verification time and is also the session's auth_time.
func PrimaryEvidence(method string, uv UV, credential string, at time.Time) Evidence {
	return Evidence{
		PrimaryMethod: method, UV: uv, TOTPSet: true, AuthenticatedAt: at.UTC(),
		Earned: Earned{Profile: ProfilePreauth, PolicyVersion: EvidencePolicyVersion, PrimaryCredential: credential},
	}
}

// EligiblePrimary admits password and actual-UV assertions. Neither enrollment
// nor possession of a contact or backup code is an eligible primary.
func (e Evidence) EligiblePrimary() bool {
	return e.Earned.PolicyVersion == EvidencePolicyVersion && e.Earned.PrimaryCredential != "" &&
		len(e.Earned.PrimaryCredential) <= 128 && validEvidenceTime(e.AuthenticatedAt) &&
		(e.PrimaryMethod == MethodPassword && e.UV == UVNotApplicable ||
			e.PrimaryMethod == MethodPasskey && e.UV == UVVerified)
}

// Admits evaluates an explicitly typed profile against the applicable independent
// MFA policy. Callers still check account, credential and browser bindings.
func (e Evidence) Admits(profile EvidenceProfile, requiredMFA, allowBackup bool) bool {
	if e.Earned.Profile != profile || !e.valid() {
		return false
	}
	switch profile {
	case ProfileNormal:
		return (e.Earned.Backup == (BackupConsumption{}) || allowBackup) &&
			(!requiredMFA || e.TOTP || e.Earned.Backup != (BackupConsumption{}))
	case ProfilePreauth:
		return requiredMFA
	case ProfileRepair:
		return true
	default:
		return false
	}
}

func validEvidenceTime(at time.Time) bool {
	return at.UnixNano() > 0 && time.Unix(0, at.UnixNano()).Equal(at)
}

func (e Evidence) validEarned() bool {
	facts := e.Earned
	if facts.Profile == ProfileRepair {
		return e == (Evidence{Earned: Earned{Profile: ProfileRepair, PolicyVersion: EvidencePolicyVersion}})
	}
	if !e.EligiblePrimary() || !e.TOTPSet {
		return false
	}
	if e.TOTP {
		if facts.TOTPStep <= 0 || !validEvidenceTime(facts.TOTPVerifiedAt) || facts.TOTPVerifiedAt.Before(e.AuthenticatedAt) {
			return false
		}
	} else if !facts.TOTPVerifiedAt.IsZero() || facts.TOTPStep != 0 {
		return false
	}
	if backup := facts.Backup; backup != (BackupConsumption{}) {
		if e.TOTP || backup.Reference == "" || len(backup.Reference) > 128 ||
			backup.Generation <= 0 || !validEvidenceTime(backup.ConsumedAt) || backup.ConsumedAt.Before(e.AuthenticatedAt) {
			return false
		}
	}
	switch facts.Profile {
	case ProfileNormal:
		return validEvidenceTime(facts.CompletedAt) && !facts.CompletedAt.Before(e.AuthenticatedAt) &&
			!facts.CompletedAt.Before(facts.TOTPVerifiedAt) && !facts.CompletedAt.Before(facts.Backup.ConsumedAt)
	case ProfilePreauth:
		return !e.TOTP && facts.Backup == (BackupConsumption{}) && facts.CompletedAt.IsZero()
	default:
		return false
	}
}

func (e Evidence) fitsSession(kind Kind) bool {
	if !e.valid() {
		return false
	}
	if e.Earned == (Earned{}) {
		// Existing Redis records use the historical evidence shape. Preserve
		// their recorded facts without conferring a typed profile.
		return kind == KindAuthenticated || kind == KindRecoveryEnrollment && e == (Evidence{})
	}
	return kind == KindAuthenticated && e.Earned.Profile == ProfileNormal ||
		kind == KindRecoveryEnrollment && e.Earned.Profile == ProfileRepair
}

// Historical records remain readable for cleanup, but never grant authority.
func (e Evidence) admitsSession(kind Kind) bool {
	return e.PrimaryMethod != MethodContactCode && e.fitsSession(kind)
}
