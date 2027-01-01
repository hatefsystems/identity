-- name: RecordRegistrationContacts :exec
SELECT public.record_registration_contacts_v1(sqlc.arg('user_id')::uuid);

-- name: RecordMaintenanceContact :exec
SELECT public.record_maintenance_contact_v1(sqlc.arg('user_id')::uuid,sqlc.arg('channel')::text,sqlc.arg('verified_at')::timestamptz);

-- name: CurrentRecoveryContact :one
-- The caller holds the account mutex and user row for a deciding read.
SELECT a.*, u.email, u.phone_encrypted, e.evidence_encrypted,
       u.auth_version AS current_version, pol.revision AS policy_revision, clock_timestamp()::timestamptz AS decision_time
FROM public.contact_associations a
JOIN session_auth.policy pol ON pol.singleton=1
JOIN public.users u ON u.id=a.user_id
JOIN public.contact_verification_evidence e ON e.user_id=a.user_id AND e.channel=a.channel
WHERE a.user_id=sqlc.arg('user_id')::uuid AND a.channel=sqlc.arg('channel')::text
  AND a.ended_at IS NULL AND u.status='active' AND u.deleted_at IS NULL AND NOT u.privileged_governed
  AND NOT EXISTS(SELECT FROM public.user_roles r WHERE r.user_id=u.id)
  AND NOT EXISTS(SELECT FROM session_auth.repair_barrier b WHERE b.account=u.id AND b.reset_attempt IS NULL);

-- name: ReserveRecoveryFence :one
SELECT public.reserve_recovery_fence_v1(sqlc.arg('handle')::bytea,sqlc.arg('user_id')::uuid,
       sqlc.arg('basis')::bytea,sqlc.arg('enrollment')::boolean)::timestamptz AS deadline;

-- name: StartRecoveryTransaction :one
-- Issue the same primary-clock deadline shape even when no authority exists.
WITH reservation AS MATERIALIZED (
  SELECT public.reserve_recovery_fence_v1(sqlc.arg('handle')::bytea,
         CASE WHEN sqlc.arg('eligible')::boolean THEN sqlc.arg('user_id')::uuid END,
         sqlc.arg('basis')::bytea, false) AS expires
)
SELECT (expires IS NOT NULL)::boolean AS reserved,
       COALESCE(expires, clock_timestamp() + interval '10 minutes')::timestamptz AS deadline
FROM reservation;

-- name: TakeRecoveryFence :one
SELECT public.take_recovery_fence_v1(sqlc.arg('handle')::bytea,sqlc.arg('user_id')::uuid,
       sqlc.arg('basis')::bytea,sqlc.arg('enrollment')::boolean,sqlc.arg('consume')::boolean)::timestamptz AS deadline;
