-- +goose Up
SET LOCAL ROLE identity_session_owner;
-- One live barrier per account. Retain completed repair identities and exact
-- clearing evidence independently of the short-lived login graph.
CREATE TABLE session_auth.repair_barrier (
    repair_id uuid PRIMARY KEY CHECK (repair_id <> '00000000-0000-0000-0000-000000000000'),
    account uuid NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
    factor text NOT NULL CHECK (factor IN ('password','passkey','totp')),
    credential_ref bytea CHECK (octet_length(credential_ref)=32),
    previous_credential_ref bytea CHECK (octet_length(previous_credential_ref)=32),
    generation bigint NOT NULL CHECK (generation>0),
    repair_version bigint NOT NULL CHECK (repair_version>0),
    repair_epoch bigint NOT NULL CHECK (repair_epoch>0),
    policy_revision bigint NOT NULL CHECK (policy_revision>0),
    requires_mfa boolean NOT NULL,
    totp_generation bigint CHECK (totp_generation>0),
    repaired_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(repaired_at)),
    reset_attempt uuid UNIQUE,
    reset_sid uuid UNIQUE,
    reset_version bigint,
    reset_policy bigint,
    reset_method text,
    reset_credential_ref bytea CHECK (octet_length(reset_credential_ref)=32),
    reset_verified timestamptz,
    reset_factor_generation bigint,
    reset_step bigint,
    reset_factor_at timestamptz,
    reset_completed timestamptz,
    cleared_at timestamptz,
    UNIQUE(account,repair_epoch),
    CHECK ((factor='passkey')=(credential_ref IS NOT NULL)),
    CHECK (previous_credential_ref IS NULL OR factor='passkey' AND previous_credential_ref<>credential_ref),
    CHECK (requires_mfa=(totp_generation IS NOT NULL)),
    CHECK ((factor='totp' AND requires_mfa AND generation=totp_generation) OR
           (factor<>'totp' AND generation=repair_version)),
    CHECK ((reset_attempt IS NULL AND reset_sid IS NULL AND reset_version IS NULL AND reset_policy IS NULL
            AND reset_method IS NULL AND reset_credential_ref IS NULL AND reset_verified IS NULL
            AND reset_factor_generation IS NULL AND reset_step IS NULL AND reset_factor_at IS NULL
            AND reset_completed IS NULL AND cleared_at IS NULL) OR
           (reset_attempt IS NOT NULL AND reset_sid IS NOT NULL AND reset_version IS NOT NULL
            AND reset_policy IS NOT NULL AND reset_method IS NOT NULL AND reset_verified IS NOT NULL
            AND reset_completed IS NOT NULL AND cleared_at IS NOT NULL
            AND reset_version>=repair_version AND reset_policy>=policy_revision
            AND reset_verified>=repaired_at AND reset_completed>=reset_verified AND cleared_at>=reset_completed
            AND (reset_method='password' AND reset_credential_ref IS NULL OR reset_method='passkey' AND reset_credential_ref IS NOT NULL)
            AND (requires_mfa AND reset_factor_generation IS NOT NULL AND reset_factor_generation=totp_generation
                 AND reset_step IS NOT NULL AND reset_step>=0 AND reset_factor_at IS NOT NULL
                 AND reset_factor_at BETWEEN reset_verified AND reset_completed
                 OR NOT requires_mfa AND reset_factor_generation IS NULL AND reset_step IS NULL AND reset_factor_at IS NULL)))
);
CREATE UNIQUE INDEX repair_barrier_active ON session_auth.repair_barrier(account) WHERE reset_attempt IS NULL;

-- A checked operation writer can lock security state without receiving
-- authority to update barrier provenance or clearing columns. The caller has
-- already taken the account advisory and user-row locks.
-- +goose StatementBegin
CREATE FUNCTION session_auth.lock_active_repair_v1(subject uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM repair_id FROM session_auth.repair_barrier WHERE account=subject AND reset_attempt IS NULL FOR UPDATE;
END $$;
-- +goose StatementEnd

-- The application holds the account mutex and row lock. The insertion guard
-- independently binds activation to a security change in this transaction.
-- The reset guard derives every clearing fact from the newly staged SQL graph.
-- +goose StatementBegin
CREATE FUNCTION session_auth.guard_repair_barrier() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    fact record;
BEGIN
    IF TG_OP='INSERT' THEN
        IF NEW.reset_attempt IS NOT NULL OR NOT EXISTS (
            SELECT FROM public.users u JOIN session_auth.policy pol ON pol.singleton=1
            LEFT JOIN session_auth.factor_generation f ON f.account=u.id AND f.enabled
            WHERE u.id=NEW.account AND u.status='active' AND u.deleted_at IS NULL AND NOT u.privileged_governed
              AND NOT EXISTS (SELECT FROM public.user_roles r WHERE r.user_id=u.id)
              AND u.xmin=pg_current_xact_id()::xid AND u.auth_version=NEW.repair_version AND u.auth_epoch=NEW.repair_epoch
              AND u.is_mfa_enabled=NEW.requires_mfa AND pol.revision=NEW.policy_revision
              AND f.generation IS NOT DISTINCT FROM NEW.totp_generation
        ) THEN RAISE EXCEPTION 'invalid repair activation' USING ERRCODE='23514'; END IF;
        NEW.repaired_at:=clock_timestamp();
        RETURN NEW;
    END IF;
    IF OLD.reset_attempt IS NOT NULL OR NEW.reset_attempt IS NULL OR NEW.reset_sid IS NULL
       OR EXISTS (SELECT FROM session_auth.repair_barrier b WHERE b.repair_id=OLD.repair_id AND b.xmin=pg_current_xact_id()::xid)
       OR ROW(NEW.repair_id,NEW.account,NEW.factor,NEW.credential_ref,NEW.previous_credential_ref,NEW.generation,NEW.repair_version,
              NEW.repair_epoch,NEW.policy_revision,NEW.requires_mfa,NEW.totp_generation,NEW.repaired_at)
          IS DISTINCT FROM
          ROW(OLD.repair_id,OLD.account,OLD.factor,OLD.credential_ref,OLD.previous_credential_ref,OLD.generation,OLD.repair_version,
              OLD.repair_epoch,OLD.policy_revision,OLD.requires_mfa,OLD.totp_generation,OLD.repaired_at)
    THEN RAISE EXCEPTION 'invalid repair transition' USING ERRCODE='23514'; END IF;
    SELECT p.version,p.policy_revision,p.method,p.credential_ref,p.verified,
           c.factor_generation,c.step,c.factor_at,c.completed INTO fact
      FROM session_auth.browser_session s
      JOIN session_auth.completion c USING (attempt_id,account)
      JOIN session_auth.primary_evidence p USING (attempt_id,account)
      JOIN session_auth.attempt a USING (attempt_id)
      JOIN session_auth.policy pol ON pol.singleton=1 AND pol.revision=p.policy_revision
      JOIN public.users u ON u.id=s.account AND u.auth_version=p.version
      WHERE s.sid=NEW.reset_sid AND s.attempt_id=NEW.reset_attempt AND s.account=OLD.account
        AND s.xmin=pg_current_xact_id()::xid AND c.xmin=pg_current_xact_id()::xid
        AND s.revoked IS NULL AND clock_timestamp()<least(s.idle_until,s.absolute_until)
        AND u.status='active' AND u.deleted_at IS NULL AND NOT u.privileged_governed
        AND NOT EXISTS (SELECT FROM public.user_roles r WHERE r.user_id=u.id)
        AND p.category='ordinary' AND p.version>=OLD.repair_version AND u.auth_epoch>=OLD.repair_epoch
        AND p.policy_revision>=OLD.policy_revision AND p.credential_generation=p.version
        AND a.account=u.id AND a.version=p.version AND a.opened>=OLD.repaired_at AND p.verified>=OLD.repaired_at
        AND (a.flow IN ('password','named') OR a.flow='discoverable' AND a.begin_epoch>OLD.repair_epoch)
        AND ((p.method='password' AND NOT p.uv AND u.password_hash IS NOT NULL) OR
             (p.method='passkey' AND p.uv AND EXISTS (SELECT FROM public.webauthn_credentials k
                WHERE k.user_id=u.id AND sha256(k.id)=p.credential_ref)))
        AND p.requires_mfa=OLD.requires_mfa AND u.is_mfa_enabled=p.requires_mfa
        AND ((NOT p.requires_mfa AND a.state='direct' AND c.mechanism='none') OR
             (p.requires_mfa AND a.state='mfa_done' AND c.mechanism='totp'
              AND c.factor_generation=OLD.totp_generation AND EXISTS (
                 SELECT FROM session_auth.factor_generation f WHERE f.account=u.id AND f.enabled AND f.generation=c.factor_generation)));
    IF NOT FOUND THEN RAISE EXCEPTION 'fresh full-policy repair reset required' USING ERRCODE='23514'; END IF;
    NEW.reset_version:=fact.version;
    NEW.reset_policy:=fact.policy_revision;
    NEW.reset_method:=fact.method;
    NEW.reset_credential_ref:=fact.credential_ref;
    NEW.reset_verified:=fact.verified;
    NEW.reset_factor_generation:=fact.factor_generation;
    NEW.reset_step:=fact.step;
    NEW.reset_factor_at:=fact.factor_at;
    NEW.reset_completed:=fact.completed;
    NEW.cleared_at:=clock_timestamp();
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER repair_barrier_transition BEFORE INSERT OR UPDATE ON session_auth.repair_barrier
FOR EACH ROW EXECUTE FUNCTION session_auth.guard_repair_barrier();

-- A staged normal session cannot commit while the account still has an
-- active barrier, even if a caller omitted the Go reset finalizer.
-- +goose StatementBegin
CREATE FUNCTION session_auth.check_repair_session() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM session_auth.repair_barrier WHERE account=NEW.account AND reset_attempt IS NULL) THEN
        RAISE EXCEPTION 'active repair barrier' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE CONSTRAINT TRIGGER repair_session_admission AFTER INSERT ON session_auth.browser_session
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION session_auth.check_repair_session();

-- Prevent an active consumer repair barrier from crossing into privileged
-- admission through role provisioning or enrollment activation.
-- +goose StatementBegin
CREATE FUNCTION session_auth.guard_repair_role() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM session_auth.repair_barrier WHERE account=NEW.user_id AND reset_attempt IS NULL) THEN
        RAISE EXCEPTION 'active repair barrier' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- Defense in depth for independent maintenance and policy writers. Cosmetic
-- names and assertion counters are deliberately outside these triggers.
-- +goose StatementBegin
CREATE FUNCTION session_auth.guard_repair_user() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF ROW(NEW.password_hash,NEW.is_mfa_enabled,NEW.mfa_totp_secret_encrypted,NEW.webauthn_user_handle,NEW.privileged_governed)
       IS DISTINCT FROM ROW(OLD.password_hash,OLD.is_mfa_enabled,OLD.mfa_totp_secret_encrypted,OLD.webauthn_user_handle,OLD.privileged_governed)
       AND EXISTS (SELECT FROM session_auth.repair_barrier WHERE account=OLD.id AND reset_attempt IS NULL) THEN
        RAISE EXCEPTION 'active repair barrier' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE FUNCTION session_auth.guard_repair_credential() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM session_auth.repair_barrier
        WHERE reset_attempt IS NULL AND (account=OLD.user_id OR account=NEW.user_id)) THEN
        RAISE EXCEPTION 'active repair barrier' USING ERRCODE='23514';
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE FUNCTION session_auth.guard_repair_totp() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM session_auth.repair_barrier
        WHERE reset_attempt IS NULL AND (account=OLD.account OR account=NEW.account)) THEN
        RAISE EXCEPTION 'active repair barrier' USING ERRCODE='23514';
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER repair_totp_admission BEFORE INSERT OR UPDATE OR DELETE ON session_auth.factor_generation
FOR EACH ROW EXECUTE FUNCTION session_auth.guard_repair_totp();

GRANT SELECT, DELETE ON session_auth.repair_barrier TO identity_session_expirer;
UPDATE session_auth.policy SET revision=4,rules_hash=decode('a11b4f8eaf133504b5a40e38527bfe08e818a5650428b3806f02cce3131921b8','hex') WHERE singleton=1;
RESET ROLE;
CREATE TRIGGER repair_role_admission BEFORE INSERT OR UPDATE ON public.user_roles
FOR EACH ROW EXECUTE FUNCTION session_auth.guard_repair_role();
CREATE TRIGGER repair_user_admission BEFORE UPDATE ON public.users
FOR EACH ROW EXECUTE FUNCTION session_auth.guard_repair_user();
CREATE TRIGGER repair_credential_admission BEFORE INSERT OR DELETE OR UPDATE OF id,user_id,public_key,attestation_type,user_present,user_verified,backup_eligible,backup_state,aaguid ON public.webauthn_credentials
FOR EACH ROW EXECUTE FUNCTION session_auth.guard_repair_credential();

-- The shared CP03 live-pair predicate also serves reauthentication, scoped
-- privileged action proof and admin/legal parent consumption. Contradictory
-- privileged/barrier state must fail closed even at those SQL boundaries.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION privileged_auth.live_login_pair(source privileged_auth.login_source, deciding_time timestamptz)
RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
   SELECT EXISTS (
      SELECT FROM privileged_auth.pair p
      JOIN privileged_auth.hardware a ON a.account=p.account AND a.id=p.primary_device
      JOIN privileged_auth.hardware b ON b.account=p.account AND b.id=p.backup_device
      JOIN privileged_auth.credential ca ON ca.device=a.id AND sha256(ca.credential)=a.credential_digest
      JOIN privileged_auth.credential cb ON cb.device=b.id AND sha256(cb.credential)=b.credential_digest
      JOIN privileged_auth.hardware selected ON selected.account=p.account AND selected.id=source.device
      JOIN privileged_auth.profile pa ON pa.id=a.profile
      JOIN privileged_auth.profile pb ON pb.id=b.profile
      JOIN privileged_auth.profile selected_profile ON selected_profile.id=selected.profile
      JOIN privileged_auth.metadata m ON m.singleton
      JOIN public.users u ON u.id=p.account AND u.privileged_governed AND u.status='active' AND u.deleted_at IS NULL
      WHERE p.account=source.account AND p.generation=source.generation AND p.ended_at IS NULL
        AND EXISTS (SELECT FROM public.user_roles r WHERE r.user_id=u.id)
        AND NOT EXISTS (SELECT FROM session_auth.repair_barrier b WHERE b.account=u.id AND b.reset_attempt IS NULL)
        AND (selected.id=a.id OR selected.id=b.id)
        AND source.credential_digest=selected.credential_digest AND source.key_digest=selected.key_digest
        AND source.approved_profile_revision=selected_profile.approved_revision
        AND a.revoked_at IS NULL AND b.revoked_at IS NULL AND pa.revoked_at IS NULL AND pb.revoked_at IS NULL
        AND a.asset<>b.asset AND a.custody<>b.custody AND NOT a.dependencies && b.dependencies
        AND (pa.format<>'packed' OR a.attestation_leaf=pa.attestation_batch)
        AND pb.format='packed' AND b.attestation_leaf=pb.attestation_batch
        AND a.metadata_number=m.blob_number AND b.metadata_number=m.blob_number AND source.metadata_number=m.blob_number
        AND a.metadata_digest=m.blob_digest AND b.metadata_digest=m.blob_digest AND source.metadata_digest=m.blob_digest
        AND deciding_time>=greatest(p.activated_at,m.checked_at)
        AND deciding_time<least(m.valid_until,a.chain_until,b.chain_until)
   )
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.live_login_pair(privileged_auth.login_source,timestamptz) FROM PUBLIC;

-- Extend the existing physical erasure fence. Routine session cleanup must
-- never erase either an active barrier or its durable clearing evidence.
GRANT CREATE ON SCHEMA session_auth TO identity_session_expirer;
SET LOCAL ROLE identity_session_expirer;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION session_auth.before_account_erasure() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM session_auth.attempt WHERE account=OLD.id)
       OR EXISTS (SELECT FROM session_auth.code_burn WHERE account=OLD.id)
       OR EXISTS (SELECT FROM session_auth.accepted_step WHERE account=OLD.id)
       OR EXISTS (SELECT FROM session_auth.factor_generation WHERE account=OLD.id)
       OR EXISTS (SELECT FROM session_auth.repair_barrier WHERE account=OLD.id) THEN
        IF OLD.status<>'pending_deletion' OR OLD.deleted_at IS NULL OR OLD.deleted_at>clock_timestamp()
           OR EXISTS (SELECT FROM public.legal_holds WHERE account_ref=OLD.id AND is_active)
        THEN RAISE EXCEPTION 'session retention fence' USING ERRCODE = '55000'; END IF;
        PERFORM session_auth.purge_subject(OLD.id,199);
        IF EXISTS (SELECT FROM session_auth.attempt WHERE account=OLD.id)
            OR EXISTS (SELECT FROM session_auth.code_burn WHERE account=OLD.id)
            OR EXISTS (SELECT FROM session_auth.accepted_step WHERE account=OLD.id) THEN
            RAISE EXCEPTION 'session retention deferred' USING ERRCODE = '55000', CONSTRAINT = 'session_authority_account_purge';
        END IF;
        DELETE FROM session_auth.repair_barrier WHERE account=OLD.id;
        DELETE FROM session_auth.factor_generation WHERE account=OLD.id;
    END IF;
    RETURN OLD;
END $$;
-- +goose StatementEnd
RESET ROLE;
REVOKE CREATE ON SCHEMA session_auth FROM identity_session_expirer;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'repair barrier authority is forward-only';
END $$;
-- +goose StatementEnd
