package securitynotice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/hatefsystems/identity/apps/identity-api/internal/audit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/contactproof"
	"github.com/hatefsystems/identity/apps/identity-api/internal/notification"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
)

// ErrIntent omits contacts, proof detail, encryption and database diagnostics.
var ErrIntent = errors.New("security notice: mandatory intent unavailable")

// Writer receives scoped local encryption handles, not provider credentials.
// Admission still requires the checked database policy and originating grants.
type Writer struct {
	PolicyRevision int32
	AuditSubject   string
	ContactKey     contactproof.Cipher
	EmailKey       contactproof.Encryptor
	SMSKey         contactproof.Encryptor
	MailSenders    map[string]string // exact sender per admitted SMTP profile
}

// Change is supplied only by the trusted deciding service for its primary fact.
// Birth, companion events, no-ops and replays must not call Record.
type Change struct {
	Subject, Actor uuid.UUID
	Category       string
	Revision       int64
	Metadata       map[string]string
	Locale         notification.Locale
	Before         *BeforeContactChange
	Operator       *OperatorRole
}

// OperatorRole binds this role change to the original trusted operator request.
type OperatorRole struct {
	EventID  uuid.UUID
	SPIFFEID string
	Role     string
}

// Decision identifies this transaction's pending intent, not a commit receipt.
type Decision struct {
	ID, EventID uuid.UUID
	OccurredAt  time.Time
	State       string
}

// BeforeContactChange binds the unchanged candidate to this transaction, never
// granting use of a removed or newly admitted destination.
type BeforeContactChange struct {
	tx      pgx.Tx
	account uuid.UUID
	changed Channel
	digest  []byte
}

type contacts struct {
	active                      bool
	mailbox                     *string
	phone, emailBody, phoneBody []byte
}

func loadContacts(ctx context.Context, tx pgx.Tx, id uuid.UUID) (contacts, error) {
	var c contacts
	err := tx.QueryRow(ctx, `
		SELECT u.status = 'active' AND u.deleted_at IS NULL, u.email, u.phone_encrypted,
		       e.evidence_encrypted, p.evidence_encrypted
		FROM public.users u
		LEFT JOIN public.contact_verification_evidence e ON e.user_id = u.id AND e.channel = 'email'
		LEFT JOIN public.contact_verification_evidence p ON p.user_id = u.id AND p.channel = 'phone'
		WHERE u.id = $1`, id).Scan(&c.active, &c.mailbox, &c.phone, &c.emailBody, &c.phoneBody)
	return c, err
}

func (c contacts) verified(ctx context.Context, key contactproof.Cipher, id uuid.UUID, ch Channel) (string, []byte, error) {
	var proof *contactproof.Evidence
	var body []byte
	var err error
	switch ch {
	case Email:
		body = c.emailBody
		var email string
		if c.mailbox != nil {
			email = *c.mailbox
		}
		proof, err = contactproof.Open(ctx, key, body, id, contactproof.Email, email)
	case SMS:
		body = c.phoneBody
		proof, err = contactproof.OpenPhone(ctx, key, c.phone, body, id)
	default:
		return "", nil, ErrIntent
	}
	if err != nil {
		return "", nil, ErrIntent
	}
	if proof == nil {
		return "", nil, nil
	}
	digest := sha256.Sum256(body)
	return proof.Destination, digest[:], nil
}

func alternate(ch Channel) Channel {
	if ch == Email {
		return SMS
	}
	return Email
}

// CaptureContactChange must run before an admitted contact mutation, with the
// same transaction that will record its post-change state.
func (w Writer) CaptureContactChange(ctx context.Context, tx pgx.Tx, account uuid.UUID, changed Channel) (*BeforeContactChange, error) {
	if (changed != Email && changed != SMS) || pglock.LockAccount(ctx, tx, account) != nil {
		return nil, ErrIntent
	}
	c, err := loadContacts(ctx, tx, account)
	if err != nil || !c.active {
		return nil, ErrIntent
	}
	_, digest, err := c.verified(ctx, w.ContactKey, account, alternate(changed))
	if err != nil {
		return nil, err
	}
	return &BeforeContactChange{tx: tx, account: account, changed: changed, digest: digest}, nil
}

type admittedRoute struct {
	id         uuid.UUID
	profile    string
	eaiAllowed bool
}

func (w Writer) admittedRoutes(ctx context.Context, tx pgx.Tx, locale notification.Locale) (map[Channel]admittedRoute, error) {
	rows, err := tx.Query(ctx, `SELECT id, channel::text, profile, eai_allowed
		FROM public.security_notice_routes_v1($1) WHERE locale = $2`, w.PolicyRevision, string(locale))
	if err != nil {
		return nil, ErrIntent
	}
	defer rows.Close()
	routes := make(map[Channel]admittedRoute, 2)
	for rows.Next() {
		var route admittedRoute
		var channel Channel
		if err := rows.Scan(&route.id, &channel, &route.profile, &route.eaiAllowed); err != nil {
			return nil, ErrIntent
		}
		routes[channel] = route
	}
	if rows.Err() != nil {
		return nil, ErrIntent
	}
	return routes, nil
}

func noticeKind(change Change) (string, Channel) {
	op := change.Metadata["operation"]
	switch change.Category {
	case "password", "passkey", "totp", "role":
		return change.Category + "_" + op, ""
	case "contact":
		switch op {
		case "added", "replaced", "removed", "verified":
			if change.Metadata["channel"] == "email" {
				return "email_" + op, Email
			}
			if change.Metadata["channel"] == "mobile" {
				return "mobile_" + op, SMS
			}
		}
	case "code_family":
		return change.Metadata["family"] + "_" + op, ""
	case "arc":
		switch op {
		case "granted":
			return "repair_granted", ""
		case "repaired":
			return "repair_" + change.Metadata["factor"], ""
		}
	}
	return "", ""
}

// Record persists the audit fact and mandatory notice in the same deciding
// transaction. The caller must roll back on every error. Unknown commit outcomes
// must be reconciled through the original operation, not by calling Record again.
func (w Writer) Record(ctx context.Context, tx pgx.Tx, change Change) (Decision, error) {
	kind, changed := noticeKind(change)
	if kind == "" || w.PolicyRevision < 1 || w.AuditSubject == "" || pglock.LockAccount(ctx, tx, change.Subject) != nil {
		return Decision{}, ErrIntent
	}
	if changed != "" && (change.Before == nil || change.Before.tx != tx || change.Before.account != change.Subject || change.Before.changed != changed) {
		return Decision{}, ErrIntent
	}
	var sendAge int32
	if err := tx.QueryRow(ctx, `SELECT send_age_s FROM public.security_notice_policy_v1($1)`, w.PolicyRevision).Scan(&sendAge); err != nil {
		return Decision{}, ErrIntent
	}
	c, err := loadContacts(ctx, tx, change.Subject)
	if err != nil {
		return Decision{}, ErrIntent
	}
	if !change.Locale.Valid() || change.Subject != change.Actor {
		change.Locale = notification.English
	}
	env, raw, err := prepareNoticeAudit(ctx, tx, change)
	if err != nil {
		return Decision{}, ErrIntent
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return Decision{}, ErrIntent
	}
	b := Binding{ID: id, EventID: env.EventID, AccountID: change.Subject, Kind: kind,
		PolicyRevision: w.PolicyRevision, TemplateRevision: 1, CreatedAt: env.OccurredAt,
		SendUntil: env.OccurredAt.Add(time.Duration(sendAge) * time.Second), Locale: change.Locale}
	sealed, suppression, err := w.selectWork(ctx, tx, c, change.Before, changed, &b)
	if err != nil {
		return Decision{}, err
	}
	var channel, route, locale, reason any
	if suppression == "" {
		channel, route, locale = string(b.Channel), b.RouteID, string(b.Locale)
	} else {
		reason = suppression
	}
	dec := Decision{ID: b.ID, EventID: b.EventID, OccurredAt: b.CreatedAt}
	args := []any{b.EventID, w.AuditSubject, string(raw), b.CreatedAt, b.ID, b.PolicyRevision, b.Kind,
		channel, route, locale, b.EvidenceSHA256, sealed, reason}
	if change.Operator == nil {
		err = tx.QueryRow(ctx, `SELECT public.record_security_notice_v1($1,$2,$3,$4,$5,$6,$7,
			$8::text::public.security_notice_channel,$9,$10,$11,$12,$13)`, args...).Scan(&dec.State)
	} else {
		err = tx.QueryRow(ctx, `SELECT public.record_operator_role_notice_v1($1,$2,$3,$4,$5,$6,$7,
			$8::text::public.security_notice_channel,$9,$10,$11,$12,$13,$14)`, append(args, change.Operator.Role)...).Scan(&dec.State)
	}
	if err != nil || dec.State != "queued" && dec.State != "suppressed" {
		return Decision{}, ErrIntent
	}
	return dec, nil
}

func prepareNoticeAudit(ctx context.Context, tx pgx.Tx, change Change) (audit.Envelope, []byte, error) {
	if change.Operator == nil {
		return audit.PrepareSecurityChangeTx(ctx, tx, change.Subject, change.Actor, change.Category, change.Revision, change.Metadata)
	}
	if change.Category != "role" || change.Operator.Role == "" {
		return audit.Envelope{}, nil, ErrIntent
	}
	return audit.PrepareOperatorRoleChangeTx(ctx, tx, change.Operator.EventID, change.Subject, change.Actor,
		change.Operator.SPIFFEID, change.Revision, change.Metadata)
}

func (w Writer) selectWork(ctx context.Context, tx pgx.Tx, c contacts, before *BeforeContactChange, changed Channel, b *Binding) ([]byte, string, error) {
	if !c.active {
		return nil, "subject_ineligible", nil
	}
	routes, err := w.admittedRoutes(ctx, tx, b.Locale)
	if err != nil {
		return nil, "", err
	}
	chs := []Channel{Email, SMS}
	reason := "no_verified_contact"
	if changed != "" {
		chs = []Channel{alternate(changed)}
		reason = "no_unchanged_contact"
	}
	for _, ch := range chs {
		dst, digest, err := c.verified(ctx, w.ContactKey, b.AccountID, ch)
		if err != nil {
			return nil, "", err
		}
		if len(digest) == 0 || changed != "" && !bytes.Equal(digest, before.digest) {
			continue
		}
		route, ok := routes[ch]
		if !ok || ch == Email && !route.eaiAllowed && strings.IndexFunc(dst, func(r rune) bool { return r > 127 }) >= 0 {
			reason = "no_admitted_route"
			continue
		}
		b.Channel, b.RouteID, b.Profile, b.EvidenceSHA256 = ch, route.id, route.profile, digest
		key, sender := w.SMSKey, ""
		if ch == Email {
			key, sender = w.EmailKey, w.MailSenders[route.profile]
		}
		sealed, err := Seal(ctx, key, *b, dst, sender)
		if err != nil {
			return nil, "", ErrIntent
		}
		return sealed, "", nil
	}
	return nil, reason, nil
}
