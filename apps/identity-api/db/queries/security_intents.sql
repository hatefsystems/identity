-- name: EnqueueSecurityChange :exec
SELECT public.enqueue_security_change(sqlc.arg('id')::uuid,sqlc.arg('subject')::text,sqlc.arg('payload')::text,sqlc.arg('occurred_at')::timestamptz);

-- name: ClaimSecurityChanges :many
SELECT c.id,c.subject,c.payload,c.created_at,c.published_at,c.attempts
FROM public.claim_security_changes(sqlc.arg('subject')::text,sqlc.arg('batch_size')::integer) c;

-- name: ListSecurityCopies :many
SELECT c.id,c.subject,c.payload,c.created_at,c.published_at,c.attempts
FROM public.list_security_copies(sqlc.arg('subject')::text,sqlc.arg('batch_size')::integer) c;

-- name: InspectSecurityChange :one
SELECT public.inspect_security_change(sqlc.arg('id')::uuid,sqlc.arg('subject')::text,sqlc.arg('expected_leaf')::bytea)::text AS state;

-- name: UpdateSecurityDelivery :one
SELECT public.update_security_delivery(sqlc.arg('id')::uuid,sqlc.arg('subject')::text,sqlc.arg('accepted')::boolean,sqlc.arg('retry_at')::timestamptz,sqlc.arg('reason')::text)::boolean AS updated;

-- name: CleanupSecurityChange :one
SELECT public.cleanup_security_change(sqlc.arg('id')::uuid,sqlc.arg('subject')::text,sqlc.arg('expected_leaf')::bytea,sqlc.arg('proof_limit')::integer)::text AS state;

-- name: DeferSecurityCleanup :one
SELECT public.defer_security_cleanup(sqlc.arg('id')::uuid,sqlc.arg('subject')::text,sqlc.arg('state')::text)::boolean AS updated;

-- name: SecurityChangeBacklog :one
SELECT c.pending::bigint AS pending,c.broker_accepted::bigint AS broker_accepted,
 c.publication_failed::bigint AS publication_failed,c.reconciliation_failed::bigint AS reconciliation_failed,c.observed_included::bigint AS observed_included,
 c.poisoned::bigint AS poisoned,c.conflicting::bigint AS conflicting,c.observed_held::bigint AS observed_held,
 c.proof_pending::bigint AS proof_pending,c.oldest_pending::timestamptz AS oldest_pending,
 c.oldest_accepted::timestamptz AS oldest_accepted,c.table_bytes::bigint AS table_bytes
FROM public.security_change_backlog(sqlc.arg('subject')::text) c;

-- name: SecurityEnqueueReady :one
SELECT public.security_enqueue_ready(sqlc.arg('subject')::text)::boolean AS ready;

-- name: RecordSecurityInclusion :exec
SELECT public.record_security_inclusion(sqlc.arg('id')::uuid,sqlc.arg('sequence')::bigint,sqlc.arg('wire_hash')::bytea);

-- name: SecurityWireConflict :one
SELECT public.security_wire_conflict(sqlc.arg('id')::uuid,sqlc.arg('wire_hash')::bytea)::boolean AS conflict;
