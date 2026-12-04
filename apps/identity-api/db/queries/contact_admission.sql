-- name: WritableContactPrimary :one
SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off' AS writable;

-- name: CountContactAdmission :one
SELECT count(*)::integer FROM (
    SELECT 1 FROM session_auth.admission_charge
    WHERE budget = sqlc.arg(budget) AND scope_hash = sqlc.arg(scope_hash)
    AND charged > sqlc.arg(since)::timestamptz AND expires > sqlc.arg(at)::timestamptz
    LIMIT sqlc.arg(max_rows)::integer
) AS live;

-- name: AppendContactAdmission :exec
INSERT INTO session_auth.admission_charge(charge_id,budget,scope_hash,charged,expires)
VALUES ($1,$2,$3,$4,$5);

-- name: CountPendingContactCodes :one
SELECT count(*)::integer FROM (
    SELECT 1 FROM session_auth.contact_code
    WHERE domain = sqlc.arg(domain) AND state IN ('pending','active') AND deadline > sqlc.arg(at)::timestamptz
    LIMIT sqlc.arg(max_rows)::integer
) AS live;

-- name: ReserveContactCode :execrows
INSERT INTO session_auth.contact_code(domain,digest,binding,verifier,lock_tag,lockout_ms,deadline,max_attempts)
SELECT sqlc.arg(domain),sqlc.arg(digest),sqlc.arg(binding),sqlc.arg(verifier),sqlc.arg(lock_tag),sqlc.arg(lockout_ms),
       sqlc.arg(deadline)::timestamptz,sqlc.arg(max_attempts)
WHERE sqlc.arg(deadline)::timestamptz > clock_timestamp()
  AND sqlc.arg(deadline)::timestamptz <= clock_timestamp() + interval '3 minutes'
ON CONFLICT (domain,digest) DO NOTHING;

-- name: ActivateContactCode :execrows
UPDATE session_auth.contact_code SET state = 'active'
WHERE domain = $1 AND digest = $2 AND state = 'pending' AND deadline > clock_timestamp();

-- name: GetActiveContactCode :one
SELECT binding FROM session_auth.contact_code
WHERE domain = $1 AND digest = $2 AND state = 'active' AND deadline > clock_timestamp();

-- name: ContactCodeLockTag :one
SELECT lock_tag FROM session_auth.contact_code WHERE domain = $1 AND digest = $2;

-- name: LockContactCode :one
SELECT * FROM session_auth.contact_code WHERE domain = $1 AND digest = $2 FOR UPDATE;

-- name: RejectContactCodeAttempt :execrows
UPDATE session_auth.contact_code SET attempts = attempts + 1,
    state = CASE WHEN attempts + 1 = max_attempts THEN 'exhausted' ELSE 'active' END
WHERE domain = $1 AND digest = $2 AND state = 'active' AND deadline > clock_timestamp();

-- name: ClaimContactCode :execrows
UPDATE session_auth.contact_code SET state = 'claimed', claim = $3
WHERE domain = $1 AND digest = $2 AND state = 'active' AND deadline > clock_timestamp();

-- name: SpendContactCode :execrows
UPDATE session_auth.contact_code SET state = 'spent'
WHERE domain = $1 AND digest = $2 AND state = 'claimed' AND claim = $3 AND deadline > clock_timestamp();

-- name: PurgeContactAdmission :one
SELECT session_auth.purge_contact_admission(sqlc.arg(batch_size)::integer)::integer;
