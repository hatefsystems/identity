package stepup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/hatefsystems/identity/apps/identity-api/internal/db"
	"github.com/hatefsystems/identity/apps/identity-api/internal/pglock"
	"github.com/hatefsystems/identity/apps/identity-api/internal/ratelimit"
	"github.com/hatefsystems/identity/apps/identity-api/internal/session"
)

type sqlBudget struct {
	name   string
	window time.Duration
	limit  int32
	tags   [][]byte
}

// The existing admission ledger has fixed minute/hour storage classes. Use
// distinct keyed scopes, not login's looser limits or any contact-code scope.
// Rotate both versions together for at least the longest window (one hour).
func sqlBudgets(keys []session.CodeKey, subject uuid.UUID, ip string) ([]sqlBudget, []int32) {
	var budgets []sqlBudget
	var locks []int32
	for _, scope := range []struct {
		name, value string
		window      time.Duration
		limit       int32
	}{
		{"contact-hour", subnetRateKey(ratelimit.Subnet(ip)), time.Hour, defaultPerSubnetPerHour},
		{"contact-minute", accountRateKey(subject), time.Minute, defaultPerAccountPerMinute},
		{"contact-hour", accountRateKeyHourly(subject), time.Hour, defaultPerAccountPerHour},
	} {
		b := sqlBudget{name: scope.name, window: scope.window, limit: scope.limit}
		for _, key := range keys {
			mac := hmac.New(sha256.New, key.Key)
			_, _ = mac.Write([]byte("session_auth/stepup/budget/v1\x00" + scope.value))
			tag := mac.Sum(nil)
			b.tags = append(b.tags, tag)
			locks = append(locks, int32(binary.BigEndian.Uint32(tag))) // #nosec G115 -- opaque advisory key bits.
		}
		budgets = append(budgets, b)
	}
	slices.Sort(locks)
	return budgets, slices.Compact(locks)
}

// Charge independently of both the code burn and the grant decision. Lock by
// sorted keys but debit in policy order: even a denial commits earlier debits.
func (s *SQL) charge(ctx context.Context, subject uuid.UUID, ip string) error {
	budgets, locks := sqlBudgets(s.Keys, subject, ip)
	limited := false
	err := s.Admission.Primary.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := pglock.LockSessionPolicy(ctx, tx); err != nil {
			return err
		}
		q := db.New(tx)
		policy, err := q.SessionAuthorityPolicy(ctx)
		digest := session.AuthorityDigest()
		if err != nil || policy.Revision != session.SQLPolicyRevision || !bytes.Equal(policy.RulesHash, digest[:]) {
			return session.ErrStoreUnavailable
		}
		for _, key := range locks {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(5400003,$1::integer)", key); err != nil {
				return err
			}
		}
		at, err := q.SessionDecisionTime(ctx)
		if err != nil {
			return err
		}
		for _, b := range budgets {
			for _, tag := range b.tags {
				n, err := q.CountContactAdmission(ctx, db.CountContactAdmissionParams{
					Budget: b.name, ScopeHash: tag, At: at, MaxRows: b.limit,
					Since: pgtype.Timestamptz{Time: at.Time.Add(-b.window), Valid: true},
				})
				if err != nil {
					return err
				}
				if n >= b.limit {
					limited = true
					return nil
				}
			}
			for _, tag := range b.tags {
				if err := q.AppendContactAdmission(ctx, db.AppendContactAdmissionParams{
					ChargeID: uuid.New(), Budget: b.name, ScopeHash: tag, Charged: at,
					Expires: pgtype.Timestamptz{Time: at.Time.Add(b.window), Valid: true},
				}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if limited {
		return ErrRateLimited
	}
	return nil
}
