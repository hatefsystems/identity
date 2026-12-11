package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const securityChangePrefix = "security.change."

var errSecurityChange = errors.New("invalid_security_change")

// Only the reserved event types use these payload rules. Previously signed
// events retain their existing admission and hashing rules.
func (e Envelope) validSecurityChange() bool {
	if e.SubjectID == "" || e.SubjectID == uuid.Nil.String() || e.ActionStatus != StatusSuccess ||
		e.ActorID == uuid.Nil.String() ||
		e.Security != nil || e.ClientIP != "" || e.UserAgent != "" || len(e.Payload) > 512 {
		return false
	}
	if e.ActorSPIFFEID != APIActorSPIFFEID {
		// Reader compatibility is structural. The originating SQL capability
		// binds the workload and operator to the actual role transaction.
		id, err := spiffeid.FromString(e.ActorSPIFFEID)
		if e.EventType != securityChangePrefix+"role" || err != nil || id.Path() == "" {
			return false
		}
	}
	fields := uniqueAuditObject([]byte(e.Payload))
	op := auditString(fields["operation"])
	if !validChangeRevision(auditString(fields["revision"]), false) {
		return false
	}
	switch strings.TrimPrefix(e.EventType, securityChangePrefix) {
	case "code_family":
		family := auditString(fields["family"])
		return len(fields) == 3 && validChangeRevision(auditString(fields["revision"]), true) &&
			(family == "mfa_backup" || family == "arc") &&
			(slices.Contains([]string{"issued", "regenerated", "revoked"}, op) || op == "used" && family == "mfa_backup")
	case "arc":
		switch op {
		case "granted":
			return len(fields) == 2 && validChangeRevision(auditString(fields["revision"]), true)
		case "repaired":
			return len(fields) == 4 && validChangeRevision(auditString(fields["family_generation"]), true) &&
				slices.Contains([]string{"password", "passkey", "totp"}, auditString(fields["factor"]))
		}
	case "password":
		return len(fields) == 2 && (op == "added" || op == "changed" || op == "removed")
	case "passkey":
		return len(fields) == 2 && (op == "added" || op == "removed")
	case "totp":
		return len(fields) == 2 && (op == "enabled" || op == "replaced" || op == "disabled")
	case "contact":
		channel := auditString(fields["channel"])
		return len(fields) == 3 && (channel == "email" || channel == "mobile") &&
			slices.Contains([]string{"added", "replaced", "removed", "verified", "cooldown_started", "cooldown_cleared"}, op)
	case "role":
		return len(fields) == 2 && (op == "granted" || op == "revoked")
	case "authority":
		return len(fields) == 2 && (op == "issued" || op == "revoked")
	}
	return false
}

func validChangeRevision(value string, positive bool) bool {
	n, err := strconv.ParseUint(value, 10, 63)
	return err == nil && (!positive || n > 0) && strconv.FormatUint(n, 10) == value
}

func auditString(raw json.RawMessage) string {
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return ""
	}
	return value
}

// uniqueAuditObject rejects duplicate, null, and trailing values without
// rewriting the original JSON. Callers supply exact field allowlists.
func uniqueAuditObject(raw []byte) map[string]json.RawMessage {
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil
	}
	fields := make(map[string]json.RawMessage)
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || fields[name] != nil {
			return nil
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil || bytes.Equal(value, []byte("null")) {
			return nil
		}
		fields[name] = value
	}
	if _, err := d.Token(); err != nil {
		return nil
	}
	if _, err := d.Token(); err != io.EOF {
		return nil
	}
	return fields
}
