package main

import (
	"context"
	"log/slog"
	"os"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/accountpolicy"
	"github.com/hatefsystems/identity/apps/identity-api/internal/actionproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/config"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactadmission"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactcode"
	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification/securitynotice"
	"github.com/hatefsystems/identity/apps/identity-api/internal/passwordmanager"
	"github.com/hatefsystems/identity/apps/identity-api/internal/server"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
	"github.com/hatefsystems/identity/apps/identity-api/internal/smtptransport"
	"github.com/hatefsystems/identity/apps/identity-api/internal/stepup"
)

// The ordinary-action installation also fences contact admission, purpose
// switches and crypto configuration shared across its replicas.
func sqlActionFingerprintInputs() [][]byte {
	var entries []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if name == "LOGIN_CODE_HMAC_KEY" || strings.HasPrefix(name, "CONTACT_") || strings.HasPrefix(name, "SMS_") ||
			strings.HasPrefix(name, "LOGIN_SMTP_") || strings.HasPrefix(name, "ENVELOPE_") ||
			strings.HasPrefix(name, "PASSWORD_CHANGE_") || strings.HasPrefix(name, "FIRST_PASSKEY_") ||
			strings.HasPrefix(name, "MFA_ENROLLMENT_") || strings.HasPrefix(name, "ACCOUNT_DELETION_") {
			entries = append(entries, entry)
		}
	}
	sort.Strings(entries)
	out := make([][]byte, len(entries))
	for i, entry := range entries {
		out[i] = []byte(entry)
	}
	return out
}

// Configure only the existing ordinary maintenance APIs on the independently
// gated disposable SQL installation. All contact providers retain their own
// explicit switches and existing purpose-specific policies.
func configureSQLActionProofs(ctx context.Context, env string, primary session.PrimaryDB, policy accountpolicy.Policy, deps *server.Deps, logger *slog.Logger) error {
	password, err := config.LoadPasswordChangeProofs(env)
	if err != nil {
		return err
	}
	first, err := config.LoadFirstPasskeyProofs(env)
	if err != nil {
		return err
	}
	mfa, err := config.LoadMFAEnrollmentProofs(env)
	if err != nil {
		return err
	}
	deletion, err := config.LoadAccountDeletionProofs(env)
	if err != nil {
		return err
	}
	contact, err := config.LoadContactManagement(env)
	if err != nil {
		return err
	}
	var admission *contactadmission.Store
	if password.Enabled || first.Enabled || mfa.Enabled || deletion.Enabled || len(contact.CodeKey) > 0 {
		key, err := loadContactAdmissionKey()
		if err != nil {
			return err
		}
		defer clear(key)
		if err := checkContactAdmissionReady(ctx, primary.Pool); err != nil {
			return err
		}
		admission, err = contactadmission.New(primary, key)
		if err != nil {
			return err
		}
	}
	sms, err := buildSMSOTPService(env, primary.Pool, admission, logger)
	if err != nil {
		return err
	}
	build := func(enabled, email, useSMS bool, code, binding []byte, smtp smtptransport.Config, purpose string) (*actionproof.Service, error) {
		if !enabled {
			return nil, nil
		}
		p, err := buildActionProofsForPrimary(primary.Pool, admission, nil, &primary, sms, email, useSMS, code, binding, smtp, purpose)
		if err == nil {
			p.SetAccountPolicy(policy)
		}
		return p, err
	}
	pw, err := build(password.Enabled, password.EmailEnabled, password.SMSEnabled, password.CodeKey, password.BindingKey, password.SMTP, contactcode.PurposePasswordChange)
	if err != nil {
		return err
	}
	var passwordProof passwordmanager.Proofs
	if pw != nil {
		deps.PasswordChangeProofs, passwordProof = passwordChangeCeremony{service: pw}, pw
	}
	notices := &securitynotice.Writer{PolicyRevision: 1, ContactKey: deps.SQLSessions.Cipher}
	deps.WebAuthn.SetSQLRegistrationGrants(session.ActionGrantAuthority{Consume: stepup.ConsumeSQLGrantTx, Validate: stepup.ValidateSQLGrantTx}, notices)
	deps.Passwords, err = passwordmanager.New(passwordmanager.Deps{Primary: &primary, Queries: db.New(primary.Pool),
		Limiter: deps.SQLSessions.Login.Admission, Policy: policy, Proofs: passwordProof,
		Notices: notices})
	if err != nil {
		return err
	}
	fp, err := build(first.Enabled, first.EmailEnabled, first.SMSEnabled, first.CodeKey, first.BindingKey, first.SMTP, contactcode.PurposeFirstPasskey)
	if err != nil {
		return err
	}
	if fp != nil {
		deps.FirstPasskeyProofs = fp
		deps.WebAuthn.SetFirstPasskeyDependencies(fp, nil, policy.Usernames)
	}
	mp, err := build(len(mfa.BindingKey) > 0, mfa.EmailEnabled, mfa.SMSEnabled, mfa.CodeKey, mfa.BindingKey, mfa.SMTP, contactcode.PurposeMFAEnrollment)
	if err != nil {
		return err
	}
	if mp != nil {
		deps.MFAEnrollmentProofs = mp
		deps.MFA.SetEnrollmentProofs(mp)
	}
	dp, err := build(deletion.Enabled, deletion.EmailEnabled, deletion.SMSEnabled, deletion.CodeKey, deletion.BindingKey, deletion.SMTP, contactcode.PurposeAccountDeletion)
	if err != nil {
		return err
	}
	if dp != nil {
		deps.AccountDeletionProofs = dp
	}
	manager, cp, err := buildContactMaintenanceForPrimary(env, primary.Pool, admission, nil, &primary, deps.SQLSessions.Login.Authority,
		session.ActionGrantAuthority{Consume: stepup.ConsumeSQLGrantTx, Validate: stepup.ValidateSQLGrantTx}, sms, policy, notices)
	if err != nil {
		return err
	}
	if manager != nil {
		deps.Contacts = manager
	}
	if cp != nil {
		deps.ContactManagementProofs = cp
	}
	return nil
}

// Maintain the same finite, expired-only proof and pending-operation retention
// as the original maintenance services. Each relation has its own bounded
// primary transaction; no cleanup transaction acquires a later account lock.
func maintainSQLActions(ctx context.Context, primary session.PrimaryDB, logger *slog.Logger) {
	maintainActionProofs(ctx, func(ctx context.Context, batch int32) (int64, error) {
		var total int64
		for _, purge := range []func(*db.Queries, context.Context, int32) (int64, error){
			(*db.Queries).CleanupExpiredAccountDeletionActionProofs,
			(*db.Queries).CleanupExpiredPasswordChangeActionProofs,
			(*db.Queries).CleanupExpiredFirstPasskeyActionProofs,
			(*db.Queries).CleanupExpiredMFAEnrollmentActionProofs,
			(*db.Queries).CleanupExpiredContactManagementActionProofs,
			(*db.Queries).CleanupExpiredContactChangeAttempts,
			(*db.Queries).CleanupExpiredMfaTotpEnrollments,
		} {
			var count int64
			if err := primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
				var err error
				count, err = purge(db.New(tx), ctx, batch)
				return err
			}); err != nil {
				return total, err
			}
			total += count
		}
		return total, nil
	}, logger, "ordinary SQL action cleanup unavailable")
}
