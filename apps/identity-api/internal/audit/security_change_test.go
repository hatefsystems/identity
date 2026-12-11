package audit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func securityChangeEnvelope(kind, payload string) Envelope {
	return Envelope{
		EventID: uuid.New(), SchemaVersion: EnvelopeSchemaVersion, OccurredAt: time.Now().UTC(),
		EventType: securityChangePrefix + kind, ActionStatus: StatusSuccess, ActorID: uuid.NewString(),
		ActorSPIFFEID: APIActorSPIFFEID, SubjectID: uuid.NewString(), Payload: payload,
	}
}

func TestSecurityChangeObligations(t *testing.T) {
	for _, tc := range []struct{ kind, op, revision, extra string }{
		{"code_family", "issued", "1", `,"family":"mfa_backup"`},
		{"code_family", "regenerated", "2", `,"family":"mfa_backup"`},
		{"code_family", "revoked", "2", `,"family":"mfa_backup"`},
		{"code_family", "used", "2", `,"family":"mfa_backup"`},
		{"code_family", "issued", "1", `,"family":"arc"`},
		{"code_family", "regenerated", "2", `,"family":"arc"`},
		{"code_family", "revoked", "2", `,"family":"arc"`},
		{"arc", "granted", "2", ""},
		{"arc", "repaired", "4", `,"family_generation":"2","factor":"password"`},
		{"arc", "repaired", "5", `,"family_generation":"3","factor":"passkey"`},
		{"arc", "repaired", "6", `,"family_generation":"4","factor":"totp"`},
		{"password", "added", "1", ""},
		{"password", "changed", "9007199254740993", ""},
		{"password", "removed", "2", ""},
		{"passkey", "added", "1", ""},
		{"passkey", "removed", "2", ""},
		{"totp", "enabled", "1", ""},
		{"totp", "replaced", "2", ""},
		{"totp", "disabled", "3", ""},
		{"contact", "added", "1", `,"channel":"email"`},
		{"contact", "replaced", "2", `,"channel":"email"`},
		{"contact", "removed", "3", `,"channel":"mobile"`},
		{"contact", "verified", "4", `,"channel":"mobile"`},
		{"contact", "cooldown_started", "4", `,"channel":"mobile"`},
		{"contact", "cooldown_cleared", "5", `,"channel":"mobile"`},
		{"role", "granted", "1", ""},
		{"role", "revoked", "2", ""},
		{"authority", "issued", "0", ""},
		{"authority", "revoked", "1", ""},
	} {
		t.Run(tc.kind+"/"+tc.op+"/"+tc.extra, func(t *testing.T) {
			payload := `{"operation":"` + tc.op + `", "revision":"` + tc.revision + `"` + tc.extra + `}`
			env := securityChangeEnvelope(tc.kind, payload)
			raw, err := json.Marshal(env)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := DecodeEnvelope(raw)
			if err != nil || decoded.Payload != payload || decoded.EventID != env.EventID || decoded.SubjectID != env.SubjectID || IsLedgerEventType(env.EventType) {
				t.Fatalf("metadata changed, rejected, or added to the ledger class: %v", err)
			}
		})
	}
}

func TestSecurityChangeRejectsDataAndSubstitutions(t *testing.T) {
	const private = "not-for-diagnostics@example.test"
	base := securityChangeEnvelope("password", `{"operation":"changed","revision":"1"}`)
	for _, key := range []string{"dob", "gender", "location", "private_profile", "email", "phone", "recipient", "code", "password", "secret", "secret_hash", "proof", "session", "jkt", "delivery"} {
		t.Run(key, func(t *testing.T) {
			e := base
			e.Payload = strings.TrimSuffix(e.Payload, "}") + `,"` + key + `":"` + private + `"}`
			if err := e.Validate(); err != errSecurityChange || strings.Contains(err.Error(), private) {
				t.Fatal("unexpected admission or non-redacted rejection")
			}
		})
	}
	for _, tc := range []struct {
		name string
		edit func(*Envelope)
	}{
		{"schema", func(e *Envelope) { e.SchemaVersion++ }},
		{"unknown_kind", func(e *Envelope) { e.EventType = securityChangePrefix + "other" }},
		{"unknown_operation", func(e *Envelope) { e.Payload = `{"operation":"` + private + `","revision":"1"}` }},
		{"numeric_revision", func(e *Envelope) { e.Payload = `{"operation":"changed","revision":1}` }},
		{"leading_zero", func(e *Envelope) { e.Payload = `{"operation":"changed","revision":"01"}` }},
		{"overflow", func(e *Envelope) { e.Payload = `{"operation":"changed","revision":"9223372036854775808"}` }},
		{"duplicate", func(e *Envelope) { e.Payload = `{"operation":"changed","operation":"changed","revision":"1"}` }},
		{"null", func(e *Envelope) { e.Payload = `{"operation":"changed","revision":null}` }},
		{"trailing", func(e *Envelope) { e.Payload += ` {}` }},
		{"arc_as_backup", func(e *Envelope) {
			e.EventType, e.Payload = securityChangePrefix+"code_family", `{"operation":"used","revision":"1","family":"arc"}`
		}},
		{"missing_subject", func(e *Envelope) { e.SubjectID = "" }},
		{"zero_subject", func(e *Envelope) { e.SubjectID = uuid.Nil.String() }},
		{"actor", func(e *Envelope) { e.ActorSPIFFEID = private }},
		{"network", func(e *Envelope) { e.UserAgent = private }},
		{"ledger", func(e *Envelope) { e.Security = &EnvelopeSecurity{AccountRef: e.SubjectID} }},
		{"failure", func(e *Envelope) { e.ActionStatus = StatusFailure }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := base
			tc.edit(&e)
			raw, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeEnvelope(raw); err == nil || strings.Contains(err.Error(), private) {
				t.Fatal("unexpected admission or non-redacted rejection")
			}
		})
	}
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, addition := range []string{`,"` + private + `":1`, `,"subject_id":"` + base.SubjectID + `"`, `,"security":null`} {
		if _, err := DecodeEnvelope([]byte(strings.TrimSuffix(string(raw), "}") + addition + "}")); err != errSecurityChange {
			t.Fatal("reserved wire envelope accepted an unknown or repeated key")
		}
	}
	// Historical v2 intake ignored extension fields; never reinterpret or
	// reserialize its stored payload when deploying the reader.
	legacy := base
	legacy.EventType, legacy.Payload = EventSessionLoggedOut, `{ "legacy": true }`
	raw, err = json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeEnvelope([]byte(strings.TrimSuffix(string(raw), "}") + `,"extension":true}`))
	if err != nil || got.AuditRecord() != legacy.AuditRecord() {
		t.Fatalf("established reader/hashing contract changed: %v", err)
	}
}

func TestSecurityChangeRoleReadsOperatorAttribution(t *testing.T) {
	const operator = "spiffe://identity.test/operators/role-provisioner"
	role := securityChangeEnvelope("role", `{"operation":"granted","revision":"3"}`)
	role.ActorSPIFFEID = operator
	raw, err := json.Marshal(role)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeEnvelope(raw)
	if err != nil || decoded.ActorSPIFFEID != operator || decoded.ActorID != role.ActorID || decoded.SubjectID != role.SubjectID || decoded.Payload != role.Payload {
		t.Fatal("role reader lost authenticated operator or canonical event metadata")
	}

	role.ActorSPIFFEID = "spiffe://identity.test"
	if err := role.Validate(); err != errSecurityChange {
		t.Fatalf("role reader accepted a trust domain without a workload path: %v", err)
	}
	password := securityChangeEnvelope("password", `{"operation":"added","revision":"3"}`)
	password.ActorSPIFFEID = operator
	if err := password.Validate(); err != errSecurityChange {
		t.Fatalf("password reader accepted operator attribution: %v", err)
	}
}
