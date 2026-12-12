-- name: PublishPrivilegedMetadata :one
SELECT privileged_auth.publish_metadata_v1(
    sqlc.arg(revision_number)::bigint, sqlc.arg(digest)::bytea, sqlc.arg(validated_at)::timestamptz,
    sqlc.arg(signed_next_update)::timestamptz, sqlc.arg(expires_at)::timestamptz
)::boolean AS published;

-- name: CheckPrivilegedPair :one
-- This predicate covers the live hardware only. Callers still need the
-- original reservation, account and contact eligibility, signed assertion
-- replay controls, role permissions and operation-specific evidence.
SELECT EXISTS (
    SELECT FROM privileged_auth.pair pair
    JOIN public.users u ON u.id=pair.account
    JOIN privileged_auth.hardware a ON a.account=pair.account AND a.id=pair.primary_device
    JOIN privileged_auth.hardware b ON b.account=pair.account AND b.id=pair.backup_device
    JOIN privileged_auth.profile pa ON pa.id=a.profile
    JOIN privileged_auth.profile pb ON pb.id=b.profile
    JOIN privileged_auth.metadata m ON m.singleton
    CROSS JOIN LATERAL (SELECT clock_timestamp() AS at_time OFFSET 0) clock
    WHERE pair.account=sqlc.arg(account)::uuid AND pair.generation=sqlc.arg(generation)::bigint
    AND pair.ended_at IS NULL AND u.status='active' AND u.deleted_at IS NULL AND u.privileged_governed
    AND u.auth_version=sqlc.arg(auth_version)::bigint
    AND EXISTS (SELECT FROM public.user_roles r WHERE r.user_id=u.id)
    AND a.revoked_at IS NULL AND b.revoked_at IS NULL AND pa.revoked_at IS NULL AND pb.revoked_at IS NULL
    AND (pa.format<>'packed' OR a.attestation_leaf=pa.attestation_batch)
    AND pb.format='packed' AND b.attestation_leaf=pb.attestation_batch
    AND a.metadata_number=m.blob_number AND b.metadata_number=m.blob_number
    AND a.metadata_digest=m.blob_digest AND b.metadata_digest=m.blob_digest
    AND isfinite(sqlc.arg(deadline)::timestamptz) AND clock.at_time >= m.checked_at
    AND clock.at_time < least(m.valid_until,a.chain_until,b.chain_until,sqlc.arg(deadline)::timestamptz)
    AND sqlc.arg(verified_at)::timestamptz >= pair.activated_at
    AND sqlc.arg(verified_at)::timestamptz <= clock.at_time
    AND clock.at_time < sqlc.arg(verified_at)::timestamptz+interval '5 minutes'
    AND ((a.credential_digest=sqlc.arg(credential_digest)::bytea AND a.key_digest=sqlc.arg(key_digest)::bytea)
      OR (b.credential_digest=sqlc.arg(credential_digest)::bytea AND b.key_digest=sqlc.arg(key_digest)::bytea))
)::boolean AS live_pair;

-- name: ContainPrivilegedHardware :one
SELECT privileged_auth.contain_hardware_v1(
    sqlc.arg(operation_id)::uuid, sqlc.arg(account)::uuid, sqlc.arg(device)::uuid
)::boolean AS contained;

-- name: ConfirmPrivilegedContainment :one
SELECT privileged_auth.confirm_containment_v1(
    sqlc.arg(operation_id)::uuid, sqlc.arg(account)::uuid, sqlc.arg(device)::uuid
)::boolean AS confirmed;
