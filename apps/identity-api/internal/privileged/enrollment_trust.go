package privileged

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// DecodeEnrollmentTrust verifies an operator-staged bundle against the pinned
// metadata signer. It installs no metadata revision or approved SQL profile.
func DecodeEnrollmentTrust(wire []byte, now time.Time) (EnrollmentTrust, error) {
	if len(wire) > 16<<20 || !uniqueJSON(wire) {
		return EnrollmentTrust{}, ErrDenied
	}
	var artifact struct {
		Metadata string                `json:"metadata"`
		CRLs     [][]byte              `json:"revocation_lists"`
		Profiles map[uuid.UUID]Profile `json:"profiles"`
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&artifact); err != nil || len(artifact.CRLs) == 0 ||
		len(artifact.CRLs) > 16 || len(artifact.Profiles) == 0 || len(artifact.Profiles) > 64 {
		return EnrollmentTrust{}, ErrDenied
	}
	lists := make([]*x509.RevocationList, 0, len(artifact.CRLs))
	for _, der := range artifact.CRLs {
		list, err := x509.ParseRevocationList(der)
		if err != nil {
			return EnrollmentTrust{}, ErrDenied
		}
		lists = append(lists, list)
	}
	snapshot, err := VerifyMetadata([]byte(artifact.Metadata), lists, now)
	if err != nil {
		return EnrollmentTrust{}, err
	}
	for id, profile := range artifact.Profiles {
		if id == uuid.Nil || profile.Format != "packed" || profile.PackedBatch == ([32]byte{}) ||
			len(profile.CertificateAlgorithms) == 0 || profile.Firmware == 0 {
			return EnrollmentTrust{}, ErrDenied
		}
		if _, err := snapshot.approvedRoot(profile, now); err != nil {
			return EnrollmentTrust{}, err
		}
	}
	return EnrollmentTrust{Snapshot: snapshot, Profiles: artifact.Profiles, CRLs: lists}, nil
}
