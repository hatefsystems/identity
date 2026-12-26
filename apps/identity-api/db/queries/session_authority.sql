-- name: SessionAuthorityPolicy :one
SELECT revision,rules_hash FROM session_auth.policy WHERE singleton=1;

-- name: SessionDecisionTime :one
SELECT clock_timestamp()::timestamptz AS decision_time;

-- name: CaptureDiscoverableEpoch :one
SELECT session_auth.capture_discoverable_epoch()::bigint AS epoch;

-- name: BeginSessionAttempt :exec
INSERT INTO session_auth.attempt(attempt_id,request_hash,challenge_hash,flow,account,version,
    begin_epoch,policy_revision,key,binding,opened,deadline)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12);

-- name: ReserveSessionAttempt :one
UPDATE session_auth.attempt SET state='verifying', reserved=sqlc.arg(owner)::uuid
WHERE attempt_id=sqlc.arg(id) AND state='open' AND key=sqlc.arg(jkt)
    AND deadline>clock_timestamp() AND policy_revision=sqlc.arg(revision)
RETURNING *;

-- name: LockSessionAttempt :one
SELECT * FROM session_auth.attempt WHERE attempt_id=$1 FOR UPDATE;

-- name: SetSessionDisposition :execrows
UPDATE session_auth.attempt SET state=sqlc.arg(disposition), account=sqlc.narg(account)::uuid, version=sqlc.narg(version)::bigint
WHERE attempt_id=sqlc.arg(id) AND state='verifying' AND reserved=sqlc.arg(owner)::uuid;

-- name: RejectSessionAttempt :execrows
UPDATE session_auth.attempt SET state='rejected'
WHERE attempt_id=$1 AND state='verifying' AND reserved=$2;

-- name: InsertPrimaryEvidence :exec
INSERT INTO session_auth.primary_evidence(attempt_id,account,version,policy_revision,category,key,method,
    credential_ref,credential_generation,uv,verified,requires_mfa)
VALUES ($1,$2,$3,$4,'ordinary',$5,$6,$7,$3,$8,$9,$10);

-- name: CountLivePreauth :one
SELECT count(*) FROM session_auth.preauth WHERE state IN ('ready','claimed') AND expires>clock_timestamp();

-- name: InsertSessionPreauth :exec
INSERT INTO session_auth.preauth(attempt_id,account,handle_hash,issued,expires) VALUES ($1,$2,$3,$4,$5);

-- name: InsertSessionCompletion :exec
INSERT INTO session_auth.completion(attempt_id,account,mechanism,factor_generation,step,factor_at,completed,claim)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8);

-- name: InsertNormalSession :exec
INSERT INTO session_auth.browser_session(sid,cookie_hash,attempt_id,account,issued,last_seen,idle_until,absolute_until,ip,user_agent)
VALUES ($1,$2,$3,$4,$5,$5,$6,$7,$8,$9);

-- name: GetSessionPrimary :one
SELECT * FROM session_auth.primary_evidence WHERE attempt_id=$1;

-- name: LockSessionPreauth :one
SELECT * FROM session_auth.preauth WHERE attempt_id=$1 FOR UPDATE;

-- name: SpendSessionPreauth :execrows
UPDATE session_auth.preauth SET state='spent', ended=$3,claim=NULL
WHERE attempt_id=$1 AND claim=$2 AND state='claimed' AND expires>clock_timestamp();

-- name: SetSessionMFADone :execrows
UPDATE session_auth.attempt SET state='mfa_done' WHERE attempt_id=$1 AND state='pending';

-- name: GetLoginStep :one
SELECT s.* FROM session_auth.accepted_step s JOIN session_auth.factor_generation f
    ON f.account=s.account AND f.generation=s.generation AND f.enabled
WHERE s.account=$1 AND s.purpose='login' AND s.source_id=$2
  AND s.xmin=pg_current_xact_id()::xid;

-- name: LookupNormalSession :one
SELECT s.*, p.key,p.method,p.credential_ref,p.version,p.verified,p.uv,p.category,p.policy_revision,p.credential_generation,p.requires_mfa,
       c.mechanism,c.factor_generation,c.factor_at,c.step,c.completed,u.display_name,u.email,u.lifecycle_revision,ec.evidence_encrypted AS email_evidence
FROM session_auth.browser_session s
JOIN session_auth.primary_evidence p USING (attempt_id,account)
JOIN session_auth.completion c USING (attempt_id,account)
JOIN session_auth.policy pol ON pol.revision=p.policy_revision AND pol.singleton=1
JOIN public.users u ON u.id=s.account AND u.auth_version=p.version
LEFT JOIN public.contact_verification_evidence ec ON ec.user_id=u.id AND ec.channel='email'
WHERE (s.cookie_hash=sqlc.narg(cookie_hash)::bytea OR
    (sqlc.narg(cookie_hash)::bytea IS NULL AND s.sid=sqlc.narg(sid)::uuid AND s.account=sqlc.narg(subject)::uuid))
AND (sqlc.narg(sid)::uuid IS NULL OR s.sid=sqlc.narg(sid)::uuid)
AND (sqlc.narg(subject)::uuid IS NULL OR s.account=sqlc.narg(subject)::uuid)
AND (sqlc.narg(jkt)::bytea IS NULL OR p.key=sqlc.narg(jkt)::bytea)
AND s.revoked IS NULL AND clock_timestamp() < least(s.idle_until,s.absolute_until,sqlc.arg(consumer_until)::timestamptz)
AND u.status='active' AND u.deleted_at IS NULL AND u.is_mfa_enabled=p.requires_mfa AND NOT u.privileged_governed
AND p.category='ordinary' AND pol.rules_hash=sqlc.arg(policy_digest)::bytea AND pol.revision=4
AND NOT EXISTS (SELECT FROM public.user_roles r WHERE r.user_id=s.account)
AND NOT EXISTS (SELECT FROM session_auth.repair_barrier b WHERE b.account=s.account AND b.reset_attempt IS NULL)
AND ((NOT p.requires_mfa AND c.mechanism='none') OR
    (p.requires_mfa AND c.mechanism='totp' AND EXISTS (SELECT FROM session_auth.factor_generation f
     WHERE f.account=s.account AND f.enabled AND f.generation=c.factor_generation)));

-- name: LockNormalSID :one
SELECT sid FROM session_auth.browser_session WHERE sid=$1 AND account=$2 FOR UPDATE;

-- name: TouchNormalSession :execrows
UPDATE session_auth.browser_session SET last_seen=greatest(last_seen,sqlc.arg(at)::timestamptz),
    idle_until=least(absolute_until,greatest(last_seen,sqlc.arg(at)::timestamptz)+interval '2 hours')
WHERE sid=$1 AND revoked IS NULL AND idle_until>clock_timestamp();

-- name: RevokeNormalSession :execrows
UPDATE session_auth.browser_session SET revoked=clock_timestamp()
WHERE sid=$1 AND account=$2 AND revoked IS NULL;

-- name: IssueBrowserNonce :exec
INSERT INTO session_auth.nonce(nonce_hash,realm,key,expires) VALUES ($1,$2,$3,clock_timestamp()+interval '5 minutes');

-- name: SpendBrowserNonce :one
UPDATE session_auth.nonce SET spent=clock_timestamp() WHERE nonce_hash=$1 AND realm=$2 AND key=$3
AND spent IS NULL AND clock_timestamp()<expires RETURNING expires;

-- name: InsertBrowserProof :execrows
INSERT INTO session_auth.proof_use(realm,key,jti_hash,accepted,valid_through) VALUES($1,$2,$3,$4,$5)
ON CONFLICT DO NOTHING;

-- name: CountAdmissionCharges :one
SELECT count(*) FROM session_auth.admission_charge WHERE budget=$1 AND scope_hash=$2 AND expires>sqlc.arg(at)::timestamptz;

-- name: AddAdmissionCharge :exec
INSERT INTO session_auth.admission_charge(charge_id,budget,scope_hash,charged,expires)
VALUES ($1,$2,$3,sqlc.arg(at)::timestamptz,sqlc.arg(at)::timestamptz + interval '1 minute');

-- name: SessionAttemptByChallenge :one
SELECT attempt_id FROM session_auth.attempt WHERE challenge_hash=$1;

-- name: ListLiveNormalSessions :many
SELECT s.sid,s.ip,s.user_agent,s.issued,s.last_seen FROM session_auth.browser_session s
JOIN session_auth.primary_evidence p USING (attempt_id,account)
JOIN session_auth.completion c USING (attempt_id,account)
JOIN session_auth.policy pol ON pol.revision=p.policy_revision
JOIN public.users u ON u.id=s.account AND u.auth_version=p.version AND u.is_mfa_enabled=p.requires_mfa
WHERE (NOT p.requires_mfa OR EXISTS (SELECT FROM session_auth.factor_generation f
    WHERE f.account=s.account AND f.enabled AND f.generation=c.factor_generation))
AND NOT EXISTS (SELECT FROM session_auth.repair_barrier b WHERE b.account=s.account AND b.reset_attempt IS NULL)
AND s.account=$1 AND p.version=$2 AND pol.rules_hash=$3 AND s.revoked IS NULL AND s.idle_until>clock_timestamp()
ORDER BY s.issued DESC,s.sid;

-- name: FindSessionPreauth :one
SELECT attempt_id,account FROM session_auth.preauth WHERE handle_hash=$1;

-- name: ClaimSessionPreauth :execrows
UPDATE session_auth.preauth SET state='claimed',claim=$2,attempts=attempts+1
WHERE attempt_id=$1 AND state='ready' AND attempts<3 AND expires>clock_timestamp();

-- name: RejectSessionClaim :execrows
UPDATE session_auth.preauth SET state=CASE WHEN attempts=3 THEN 'exhausted' ELSE 'ready' END,
    claim=NULL,ended=CASE WHEN attempts=3 THEN clock_timestamp() ELSE NULL END
WHERE attempt_id=$1 AND state='claimed' AND claim=$2 AND expires>clock_timestamp();

-- name: ProtectedCodeTag :one
SELECT EXISTS(SELECT FROM session_auth.code_burn WHERE account=$1 AND key_version=$2 AND code_tag=$3
    AND protected_until>sqlc.arg(at)::timestamptz) AS protected;

-- name: ChargeCodeTag :execrows
INSERT INTO session_auth.code_burn AS b(account,key_version,code_tag,charged,protected_until)
VALUES ($1,$2,$3,sqlc.arg(at)::timestamptz,sqlc.arg(at)::timestamptz+interval '90 seconds')
ON CONFLICT (account,key_version,code_tag) DO UPDATE SET charged=excluded.charged,protected_until=excluded.protected_until
WHERE b.protected_until<=excluded.charged;

-- name: RecordAcceptedStep :exec
INSERT INTO session_auth.accepted_step(account,generation,step,accepted,valid_through,purpose,source_id)
VALUES($1,$2,$3,$4,$5,$6,$7);

-- name: CurrentTOTPGeneration :one
SELECT generation FROM session_auth.factor_generation WHERE account=$1 AND enabled;

-- name: AdvanceTOTPGeneration :exec
INSERT INTO session_auth.factor_generation AS f(account,generation,enabled) VALUES($1,1,$2)
ON CONFLICT(account) DO UPDATE SET generation=f.generation+1,enabled=excluded.enabled;
