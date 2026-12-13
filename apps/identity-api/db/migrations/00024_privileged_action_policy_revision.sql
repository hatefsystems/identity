-- +goose Up
SET ROLE identity_session_owner;
CREATE TABLE privileged_auth.action_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL CHECK (revision>0)
);
INSERT INTO privileged_auth.action_policy(revision) VALUES (1);
REVOKE ALL ON privileged_auth.action_policy FROM PUBLIC;
-- Earlier scoped evidence remains available for inspection and carries no
-- revision that can match the current policy.
ALTER TABLE privileged_auth.reauthentication ADD COLUMN permission_revision bigint
    CHECK (permission_revision IS NULL OR (permission_revision>0 AND purpose IS NOT NULL));

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.advance_action_policy() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(5400001::bigint);
    UPDATE privileged_auth.action_policy SET revision=revision+1 WHERE singleton;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'privileged permission policy unavailable' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.advance_action_policy() FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.pin_action_policy() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NEW.purpose IS NOT NULL THEN
        SELECT revision INTO STRICT NEW.permission_revision FROM privileged_auth.action_policy WHERE singleton;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.pin_action_policy() FROM PUBLIC;
CREATE TRIGGER privileged_action_policy_source BEFORE INSERT ON privileged_auth.reauthentication
FOR EACH ROW EXECUTE FUNCTION privileged_auth.pin_action_policy();
RESET ROLE;

CREATE TRIGGER privileged_permission_revision BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
ON public.role_permissions FOR EACH STATEMENT EXECUTE FUNCTION privileged_auth.advance_action_policy();

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.current_action_attempt(attempt_id uuid, session_id uuid, action text, target_id uuid)
RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM privileged_auth.reauthentication r
        JOIN privileged_auth.action_policy p ON p.singleton AND p.revision=r.permission_revision
        WHERE r.attempt=attempt_id AND r.sid=session_id AND r.purpose=action AND r.target=target_id
    )
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.current_action_attempt(uuid,uuid,text,uuid) FROM PUBLIC;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION privileged_auth.reserve_action_assertion_v1(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, challenge_digest bytea, reservation uuid, action text, target_id uuid)
RETURNS TABLE(opened timestamptz, deadline timestamptz, credential bytea, cose_key bytea)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    IF NOT privileged_auth.current_action_attempt(attempt_id,session_id,action,target_id) THEN RETURN; END IF;
    RETURN QUERY SELECT * FROM privileged_auth.reserve_hardware_assertion(
        attempt_id,subject,session_id,digest,jkt,challenge_digest,reservation,action,target_id);
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION privileged_auth.complete_action_assertion_v1(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, reservation uuid, verified_at timestamptz, credential_digest bytea,
    key_identity bytea, sign_count bigint, action text, target_id uuid)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    IF NOT privileged_auth.current_action_attempt(attempt_id,session_id,action,target_id) THEN RETURN false; END IF;
    RETURN privileged_auth.complete_hardware_assertion(
        attempt_id,subject,session_id,digest,jkt,reservation,verified_at,credential_digest,key_identity,sign_count,action,target_id);
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION privileged_auth.consume_action_assertion_v1(attempt_id uuid, subject uuid, session_id uuid,
    digest bytea, jkt bytea, action text, target_id uuid)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    parent privileged_auth.login_source;
    deciding_time timestamptz;
BEGIN
    PERFORM privileged_auth.lock_enrollment_account(subject);
    IF NOT privileged_auth.current_action_attempt(attempt_id,session_id,action,target_id) THEN RETURN false; END IF;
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

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION privileged_auth.check_consumed_action() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF clock_timestamp()>=NEW.deadline
       OR NOT privileged_auth.current_action_attempt(NEW.attempt,NEW.sid,NEW.purpose,NEW.target)
       OR NOT EXISTS (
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

-- +goose StatementBegin
CREATE FUNCTION privileged_auth.check_replacement_commit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    deciding_time timestamptz := clock_timestamp();
BEGIN
    IF deciding_time>=least(NEW.deadline,NEW.retained_verified+interval '5 minutes')
       OR NOT privileged_auth.replacement_survivor_live(NEW.account,NEW.replaces_generation+1,NEW.retained_device,deciding_time)
       OR NOT EXISTS (
        SELECT FROM privileged_auth.enrollment_device d
        JOIN privileged_auth.pair p ON p.account=d.account AND p.generation=NEW.replaces_generation+1 AND p.ended_at IS NULL
        JOIN public.users u ON u.id=p.account AND u.auth_version=NEW.version+1
        JOIN public.event_outbox o ON o.id=NEW.operation AND o.id=NEW.grant_event AND o.subject=NEW.audit_subject AND o.admin_action
        WHERE d.operation=NEW.operation AND d.slot=NEW.replacement_slot
          AND privileged_auth.live_staged_device(d,deciding_time)
          AND p.primary_device=CASE WHEN d.slot=1 THEN d.device ELSE NEW.retained_device END
          AND p.backup_device=CASE WHEN d.slot=2 THEN d.device ELSE NEW.retained_device END
          AND o.payload::json->>'event_type'='admin.privileged.hardware.replaced'
          AND o.payload::json->>'subject_id'=NEW.account::text
    ) THEN
        RAISE EXCEPTION 'invalid privileged replacement commit' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.check_replacement_commit() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER enrollment_replacement_commit AFTER UPDATE ON privileged_auth.enrollment
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.consumed IS NULL AND NEW.consumed IS NOT NULL AND NEW.replaces_generation IS NOT NULL)
EXECUTE FUNCTION privileged_auth.check_replacement_commit();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN RAISE EXCEPTION 'migration 24 is forward-only'; END $$;
-- +goose StatementEnd
