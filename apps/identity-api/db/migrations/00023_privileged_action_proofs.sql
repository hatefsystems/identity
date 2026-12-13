-- +goose Up
SET ROLE identity_session_owner;
ALTER TABLE privileged_auth.reauthentication
    ADD COLUMN purpose text,
    ADD COLUMN target uuid,
    ADD COLUMN consumed timestamptz,
    ADD CHECK ((purpose IS NULL AND target IS NULL AND consumed IS NULL)
        OR (purpose IS NOT NULL AND purpose IN ('admin.users.status.write','admin.users.read.pii')
            AND target IS NOT NULL AND target<>'00000000-0000-0000-0000-000000000000'
            AND (consumed IS NULL OR (verified IS NOT NULL AND consumed>=verified AND consumed<deadline))));
RESET ROLE;

CREATE TRIGGER privileged_permission_policy BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
ON public.role_permissions FOR EACH STATEMENT EXECUTE FUNCTION privileged_auth.lock_profile_policy();

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.action_allowed(subject uuid, action text, target_id uuid)
RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT privileged_auth.disposable_enrollment_installation()
      AND CASE action WHEN 'admin.users.status.write' THEN target_id<>subject
                       WHEN 'admin.users.read.pii' THEN EXISTS (
                           SELECT FROM public.user_roles r
                           JOIN public.role_permissions p ON p.role_id=r.role_id
                           WHERE r.user_id=subject AND p.permission_id='admin.users.read'
                       )
                       ELSE false END
      AND target_id IS NOT NULL AND target_id<>'00000000-0000-0000-0000-000000000000'
      AND EXISTS (
        SELECT FROM public.user_roles r JOIN public.role_permissions p ON p.role_id=r.role_id
        WHERE r.user_id=subject AND p.permission_id=action
      )
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.action_allowed(uuid,text,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION privileged_auth.fresh_parent_v1(subject uuid, session_id uuid, digest bytea, jkt bytea)
RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM (SELECT clock_timestamp() AS at_time OFFSET 0) at
        CROSS JOIN LATERAL privileged_auth.reauthentication_parent(subject,session_id,digest,jkt,at.at_time) parent
        WHERE parent.attempt IS NOT NULL AND parent.verified<=at.at_time AND (at.at_time<parent.verified+interval '5 minutes'
          OR EXISTS (
            SELECT FROM privileged_auth.reauthentication r WHERE r.sid=session_id AND r.source=parent.attempt
              AND r.purpose IS NULL AND r.verified<=at.at_time AND r.verified+interval '5 minutes'>at.at_time
        ))
    )
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.begin_hardware_assertion(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, challenge_digest bytea, action text, target_id uuid)
RETURNS TABLE(opened timestamptz, deadline timestamptz, credential bytea)
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    parent privileged_auth.login_source;
    deciding_time timestamptz;
    expires timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time:=clock_timestamp();
    SELECT * INTO parent FROM privileged_auth.reauthentication_parent(subject,session_id,digest,jkt,deciding_time);
    IF action IS NOT NULL AND NOT (privileged_auth.action_allowed(subject,action,target_id)
        AND privileged_auth.fresh_parent_v1(subject,session_id,digest,jkt)) THEN RETURN; END IF;
    IF parent.attempt IS NULL THEN RETURN; END IF;
    SELECT least(s.idle_until,s.absolute_until,deciding_time+interval '5 minutes')
    INTO expires FROM session_auth.browser_session s WHERE s.sid=session_id;
    INSERT INTO privileged_auth.reauthentication(attempt,sid,source,challenge,opened,deadline,purpose,target)
    VALUES(attempt_id,session_id,parent.attempt,challenge_digest,deciding_time,expires,action,target_id);
    RETURN QUERY SELECT deciding_time,expires,c.credential
    FROM privileged_auth.credential c WHERE c.device=parent.device;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.begin_hardware_assertion(uuid,uuid,uuid,bytea,bytea,bytea,text,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION privileged_auth.begin_reauthentication_v1(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, challenge_digest bytea)
RETURNS TABLE(opened timestamptz, deadline timestamptz, credential bytea)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT * FROM privileged_auth.begin_hardware_assertion(attempt_id,subject,session_id,digest,jkt,challenge_digest,NULL::text,NULL::uuid)
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.begin_reauthentication_v1(uuid,uuid,uuid,bytea,bytea,bytea) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.begin_action_assertion_v1(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, challenge_digest bytea, action text, target_id uuid)
RETURNS TABLE(opened timestamptz, deadline timestamptz, credential bytea)
LANGUAGE sql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT * FROM privileged_auth.begin_hardware_assertion(attempt_id,subject,session_id,digest,jkt,challenge_digest,action,target_id)
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.begin_action_assertion_v1(uuid,uuid,uuid,bytea,bytea,bytea,text,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.reserve_hardware_assertion(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, challenge_digest bytea, reservation uuid, action text, target_id uuid)
RETURNS TABLE(opened timestamptz, deadline timestamptz, credential bytea, cose_key bytea)
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    parent privileged_auth.login_source;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time:=clock_timestamp();
    SELECT * INTO parent FROM privileged_auth.reauthentication_parent(subject,session_id,digest,jkt,deciding_time);
    IF action IS NOT NULL AND NOT (privileged_auth.action_allowed(subject,action,target_id)
        AND privileged_auth.fresh_parent_v1(subject,session_id,digest,jkt)) THEN RETURN; END IF;
    IF parent.attempt IS NULL OR reservation IS NULL THEN RETURN; END IF;
    RETURN QUERY
    WITH claimed AS (
        UPDATE privileged_auth.reauthentication x SET reserved=reservation
        WHERE x.attempt=attempt_id AND x.sid=session_id AND x.source=parent.attempt
          AND x.purpose IS NOT DISTINCT FROM action AND x.target IS NOT DISTINCT FROM target_id
          AND x.challenge=challenge_digest AND x.reserved IS NULL AND deciding_time<x.deadline
        RETURNING x.opened,x.deadline
    )
    SELECT x.opened,x.deadline,c.credential,c.cose_key FROM claimed x
    CROSS JOIN privileged_auth.credential c WHERE c.device=parent.device;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.reserve_hardware_assertion(uuid,uuid,uuid,bytea,bytea,bytea,uuid,text,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION privileged_auth.reserve_reauthentication_v1(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, challenge_digest bytea, reservation uuid)
RETURNS TABLE(opened timestamptz, deadline timestamptz, credential bytea, cose_key bytea)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT * FROM privileged_auth.reserve_hardware_assertion(attempt_id,subject,session_id,digest,jkt,challenge_digest,reservation,NULL::text,NULL::uuid)
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.reserve_reauthentication_v1(uuid,uuid,uuid,bytea,bytea,bytea,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.reserve_action_assertion_v1(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, challenge_digest bytea, reservation uuid, action text, target_id uuid)
RETURNS TABLE(opened timestamptz, deadline timestamptz, credential bytea, cose_key bytea)
LANGUAGE sql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT * FROM privileged_auth.reserve_hardware_assertion(attempt_id,subject,session_id,digest,jkt,challenge_digest,reservation,action,target_id)
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.reserve_action_assertion_v1(uuid,uuid,uuid,bytea,bytea,bytea,uuid,text,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.complete_hardware_assertion(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, reservation uuid, verified_at timestamptz, credential_digest bytea,
    key_identity bytea, sign_count bigint, action text, target_id uuid) RETURNS boolean
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    parent privileged_auth.login_source;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time:=clock_timestamp();
    SELECT * INTO parent FROM privileged_auth.reauthentication_parent(subject,session_id,digest,jkt,deciding_time);
    IF action IS NOT NULL AND NOT (privileged_auth.action_allowed(subject,action,target_id)
        AND privileged_auth.fresh_parent_v1(subject,session_id,digest,jkt)) THEN RETURN false; END IF;
    IF parent.attempt IS NULL OR credential_digest IS DISTINCT FROM parent.credential_digest
       OR key_identity IS DISTINCT FROM parent.key_digest OR NOT EXISTS (
        SELECT FROM privileged_auth.reauthentication x WHERE x.attempt=attempt_id AND x.sid=session_id
          AND x.source=parent.attempt
          AND x.purpose IS NOT DISTINCT FROM action AND x.target IS NOT DISTINCT FROM target_id AND x.reserved=reservation AND x.verified IS NULL
          AND verified_at>=x.opened AND verified_at<=deciding_time AND deciding_time<x.deadline
       ) THEN RETURN false; END IF;
    UPDATE privileged_auth.credential c SET counter=sign_count
    WHERE c.device=parent.device AND (sign_count>c.counter OR (sign_count=0 AND c.counter=0));
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE privileged_auth.reauthentication x SET verified=verified_at WHERE x.attempt=attempt_id;
    RETURN true;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.complete_hardware_assertion(uuid,uuid,uuid,bytea,bytea,uuid,timestamptz,bytea,bytea,bigint,text,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION privileged_auth.complete_reauthentication_v1(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, reservation uuid, verified_at timestamptz, credential_digest bytea,
    key_identity bytea, sign_count bigint)
RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT privileged_auth.complete_hardware_assertion(attempt_id,subject,session_id,digest,jkt,reservation,verified_at,credential_digest,key_identity,sign_count,NULL::text,NULL::uuid)
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.complete_reauthentication_v1(uuid,uuid,uuid,bytea,bytea,uuid,timestamptz,bytea,bytea,bigint) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.complete_action_assertion_v1(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, reservation uuid, verified_at timestamptz, credential_digest bytea,
    key_identity bytea, sign_count bigint, action text, target_id uuid)
RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT CASE WHEN action IS NOT NULL AND target_id IS NOT NULL THEN privileged_auth.complete_hardware_assertion(attempt_id,subject,session_id,digest,jkt,reservation,verified_at,credential_digest,key_identity,sign_count,action,target_id) ELSE false END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.complete_action_assertion_v1(uuid,uuid,uuid,bytea,bytea,uuid,timestamptz,bytea,bytea,bigint,text,uuid) FROM PUBLIC;

-- The consumer calls this inside the same transaction as the protected
-- operation and audit. Rollback restores proof availability and the mutation.
-- +goose StatementBegin
CREATE FUNCTION privileged_auth.consume_action_assertion_v1(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, action text, target_id uuid)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    parent privileged_auth.login_source;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    deciding_time:=clock_timestamp();
    SELECT * INTO parent FROM privileged_auth.reauthentication_parent(subject,session_id,digest,jkt,deciding_time);
    IF parent.attempt IS NULL OR NOT privileged_auth.fresh_parent_v1(subject,session_id,digest,jkt)
       OR NOT privileged_auth.action_allowed(subject,action,target_id) THEN RETURN false; END IF;
    UPDATE privileged_auth.reauthentication AS r SET consumed=deciding_time
    WHERE r.attempt=attempt_id AND r.sid=session_id AND r.source=parent.attempt
      AND r.purpose=action AND r.target=target_id AND r.consumed IS NULL
      AND r.verified<=deciding_time AND deciding_time<r.deadline;
    RETURN FOUND;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.consume_action_assertion_v1(uuid,uuid,uuid,bytea,bytea,text,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.check_consumed_action() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF clock_timestamp()>=NEW.deadline OR NOT EXISTS (
        SELECT FROM session_auth.browser_session s
        JOIN session_auth.primary_evidence p ON p.attempt_id=s.attempt_id AND p.account=s.account
        WHERE s.sid=NEW.sid AND s.attempt_id=NEW.source
          AND privileged_auth.fresh_parent_v1(s.account,s.sid,s.cookie_hash,p.key)
          AND privileged_auth.action_allowed(s.account,NEW.purpose,NEW.target)
    ) THEN
        RAISE EXCEPTION 'privileged action authority changed' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.check_consumed_action() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER privileged_action_commit AFTER UPDATE ON privileged_auth.reauthentication
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.consumed IS NULL AND NEW.consumed IS NOT NULL)
EXECUTE FUNCTION privileged_auth.check_consumed_action();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN RAISE EXCEPTION 'migration 23 is forward-only'; END $$;
-- +goose StatementEnd
