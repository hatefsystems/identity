-- +goose Up
-- Deployment preprovisions these cluster-scoped roles for a restricted migrator.
-- Cluster bootstrap may create them directly for disposable installations.
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'identity_session_owner') THEN
        IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
            RAISE EXCEPTION 'bootstrap identity_session_owner before migration 14';
        END IF;
        BEGIN
            CREATE ROLE identity_session_owner NOLOGIN NOINHERIT;
        EXCEPTION WHEN duplicate_object OR unique_violation THEN
            NULL; -- Concurrent migration of another database in the same cluster.
        END;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'identity_session_owner' AND
        (rolcanlogin OR rolinherit OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
        OR EXISTS (SELECT FROM pg_auth_members WHERE member = pg_roles.oid))) THEN
        RAISE EXCEPTION 'unsafe session schema owner';
    END IF;
END $$;
-- +goose StatementEnd
CREATE SCHEMA session_auth AUTHORIZATION identity_session_owner;
GRANT USAGE ON SCHEMA public TO identity_session_owner;
GRANT REFERENCES (id) ON public.users TO identity_session_owner;
GRANT USAGE ON SEQUENCE public.account_auth_epoch_seq TO identity_session_owner;
SET LOCAL ROLE identity_session_owner;
REVOKE ALL ON SCHEMA session_auth FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE FUNCTION session_auth.capture_discoverable_epoch() RETURNS bigint
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS 'SELECT pg_catalog.nextval(''public.account_auth_epoch_seq''::pg_catalog.regclass)';

CREATE TABLE session_auth.policy (
    singleton smallint PRIMARY KEY CHECK (singleton = 1),
    revision bigint NOT NULL CHECK (revision > 0),
    rules_hash bytea NOT NULL CHECK (octet_length(rules_hash) = 32)
);
INSERT INTO session_auth.policy VALUES (1, 1, decode('491064f7398b346677efd3ad153657b5e52f78a52a268cf395b7f3b2a8e93047','hex'));

CREATE TABLE session_auth.factor_generation (
    account uuid CHECK (account <> '00000000-0000-0000-0000-000000000000') PRIMARY KEY REFERENCES public.users(id) ON DELETE RESTRICT,
    generation bigint NOT NULL CHECK (generation > 0),
    enabled boolean NOT NULL
);
CREATE TABLE session_auth.attempt (
    attempt_id uuid CHECK (attempt_id <> '00000000-0000-0000-0000-000000000000') PRIMARY KEY,
    request_hash bytea CHECK (octet_length(request_hash) = 32) UNIQUE NOT NULL,
    challenge_hash bytea CHECK (octet_length(challenge_hash) = 32) UNIQUE,
    flow text NOT NULL CHECK (flow IN ('password','named','discoverable','decoy')),
    account uuid CHECK (account <> '00000000-0000-0000-0000-000000000000') REFERENCES public.users(id) ON DELETE RESTRICT,
    version bigint CHECK (version >= 0),
    begin_epoch bigint CHECK (begin_epoch >= 0),
    policy_revision bigint NOT NULL CHECK (policy_revision > 0),
    key bytea CHECK (octet_length(key) = 32) NOT NULL,
    binding bytea NOT NULL CHECK (octet_length(binding) BETWEEN 1 AND 65536),
    opened timestamptz CHECK (isfinite(opened)) NOT NULL,
    deadline timestamptz CHECK (isfinite(deadline)) NOT NULL CHECK (deadline > opened),
    reserved uuid CHECK (reserved <> '00000000-0000-0000-0000-000000000000'),
    state text NOT NULL DEFAULT 'open' CHECK (state IN ('open','verifying','direct','pending','rejected','mfa_done')),
    CHECK ((account IS NULL) = (version IS NULL)),
    CHECK ((flow = 'discoverable') = (begin_epoch IS NOT NULL)),
    CHECK (flow NOT IN ('password','named') OR account IS NOT NULL),
    CHECK (flow <> 'decoy' OR account IS NULL AND state IN ('open','verifying','rejected')),
    CHECK (flow NOT IN ('named','discoverable') OR challenge_hash IS NOT NULL),
    CHECK (flow <> 'password' OR challenge_hash IS NULL),
    CHECK ((state = 'open') = (reserved IS NULL))
);
CREATE INDEX attempt_subject ON session_auth.attempt(account);
CREATE INDEX attempt_expiry ON session_auth.attempt(deadline, attempt_id);
CREATE TABLE session_auth.primary_evidence (
    attempt_id uuid CHECK (attempt_id <> '00000000-0000-0000-0000-000000000000') PRIMARY KEY REFERENCES session_auth.attempt ON DELETE RESTRICT,
    account uuid CHECK (account <> '00000000-0000-0000-0000-000000000000') NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
    version bigint NOT NULL CHECK (version >= 0),
    policy_revision bigint NOT NULL CHECK (policy_revision > 0),
    category text NOT NULL CHECK (category = 'ordinary'),
    key bytea CHECK (octet_length(key) = 32) NOT NULL,
    method text NOT NULL,
    credential_ref bytea CHECK (octet_length(credential_ref) = 32),
    credential_generation bigint NOT NULL CHECK (credential_generation = version),
    uv boolean NOT NULL,
    verified timestamptz CHECK (isfinite(verified)) NOT NULL,
    requires_mfa boolean NOT NULL,
    UNIQUE (attempt_id, account),
    CHECK ((method = 'password' AND NOT uv AND credential_ref IS NULL)
        OR (method = 'passkey' AND uv AND credential_ref IS NOT NULL))
);
CREATE INDEX primary_subject ON session_auth.primary_evidence(account);
CREATE TABLE session_auth.preauth (
    attempt_id uuid CHECK (attempt_id <> '00000000-0000-0000-0000-000000000000') PRIMARY KEY,
    account uuid CHECK (account <> '00000000-0000-0000-0000-000000000000') NOT NULL,
    handle_hash bytea CHECK (octet_length(handle_hash) = 32) UNIQUE NOT NULL,
    issued timestamptz CHECK (isfinite(issued)) NOT NULL,
    expires timestamptz CHECK (isfinite(expires)) NOT NULL CHECK (issued < expires),
    attempts smallint NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 3),
    claim uuid CHECK (claim <> '00000000-0000-0000-0000-000000000000'),
    spent_claim uuid CHECK (spent_claim <> '00000000-0000-0000-0000-000000000000'),
    state text NOT NULL DEFAULT 'ready' CHECK (state IN ('ready','claimed','spent','exhausted','revoked')),
    ended timestamptz CHECK (isfinite(ended)) CHECK (ended >= issued),
    FOREIGN KEY (attempt_id,account) REFERENCES session_auth.primary_evidence(attempt_id,account) ON DELETE RESTRICT,
    CHECK ((state = 'claimed') = (claim IS NOT NULL)),
    CHECK ((state = 'spent') = (spent_claim IS NOT NULL)),
    CHECK ((state IN ('spent','exhausted','revoked')) = (ended IS NOT NULL))
);
CREATE INDEX preauth_expiry ON session_auth.preauth(expires,attempt_id);
CREATE TABLE session_auth.accepted_step (
    account uuid CHECK (account <> '00000000-0000-0000-0000-000000000000') NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
    generation bigint NOT NULL CHECK (generation > 0),
    step bigint NOT NULL CHECK (step >= 0),
    accepted timestamptz CHECK (isfinite(accepted)) NOT NULL,
    valid_through timestamptz CHECK (isfinite(valid_through)) NOT NULL CHECK (accepted <= valid_through),
    purpose text NOT NULL CHECK (purpose IN ('login','stepup','reclaim','enroll','replace')),
    source_id uuid CHECK (source_id <> '00000000-0000-0000-0000-000000000000') NOT NULL,
    CHECK (extract(epoch FROM valid_through) = (step::numeric+2)*30
        AND abs(floor(extract(epoch FROM accepted)/30)-step) <= 1),
    PRIMARY KEY (account,generation,step), UNIQUE (purpose,source_id)
);
CREATE INDEX accepted_step_expiry ON session_auth.accepted_step(valid_through);
CREATE TABLE session_auth.completion (
    attempt_id uuid CHECK (attempt_id <> '00000000-0000-0000-0000-000000000000') PRIMARY KEY,
    account uuid CHECK (account <> '00000000-0000-0000-0000-000000000000') NOT NULL,
    mechanism text NOT NULL CHECK (mechanism IN ('none','totp')),
    claim uuid CHECK (claim <> '00000000-0000-0000-0000-000000000000'),
    factor_generation bigint,
    step bigint,
    factor_at timestamptz CHECK (isfinite(factor_at)) CHECK (factor_at <= completed),
    backup_ref uuid CHECK (backup_ref <> '00000000-0000-0000-0000-000000000000') UNIQUE CHECK (backup_ref IS NULL),
    backup_generation bigint CHECK (backup_generation IS NULL),
    completed timestamptz CHECK (isfinite(completed)) NOT NULL,
    FOREIGN KEY (attempt_id,account) REFERENCES session_auth.primary_evidence(attempt_id,account) ON DELETE RESTRICT,
    FOREIGN KEY (account,factor_generation,step) REFERENCES session_auth.accepted_step ON DELETE RESTRICT,
    CHECK ((mechanism = 'totp') = (claim IS NOT NULL)
       AND (mechanism = 'totp') = (factor_generation IS NOT NULL)
       AND (mechanism = 'totp') = (step IS NOT NULL)
       AND (mechanism = 'totp') = (factor_at IS NOT NULL))
);
CREATE INDEX completion_step ON session_auth.completion(account,factor_generation,step);
CREATE TABLE session_auth.browser_session (
    sid uuid CHECK (sid <> '00000000-0000-0000-0000-000000000000') PRIMARY KEY,
    cookie_hash bytea CHECK (octet_length(cookie_hash) = 32) NOT NULL UNIQUE,
    attempt_id uuid CHECK (attempt_id <> '00000000-0000-0000-0000-000000000000') NOT NULL UNIQUE REFERENCES session_auth.completion ON DELETE RESTRICT,
    account uuid CHECK (account <> '00000000-0000-0000-0000-000000000000') NOT NULL,
    issued timestamptz CHECK (isfinite(issued)) NOT NULL,
    last_seen timestamptz CHECK (isfinite(last_seen)) NOT NULL,
    idle_until timestamptz CHECK (isfinite(idle_until)) NOT NULL,
    absolute_until timestamptz CHECK (isfinite(absolute_until)) NOT NULL,
    revoked timestamptz CHECK (isfinite(revoked)) CHECK (revoked >= issued),
    ip inet, user_agent varchar(256),
    FOREIGN KEY (attempt_id,account) REFERENCES session_auth.primary_evidence(attempt_id,account) ON DELETE RESTRICT,
    CHECK (issued <= last_seen AND last_seen < idle_until AND idle_until <= absolute_until)
);
CREATE INDEX live_sessions ON session_auth.browser_session(account,issued DESC,sid) WHERE revoked IS NULL;
CREATE INDEX session_expiry ON session_auth.browser_session(absolute_until,sid);
CREATE TABLE session_auth.nonce (
    nonce_hash bytea CHECK (octet_length(nonce_hash) = 32) PRIMARY KEY,
    realm text NOT NULL CHECK (length(realm) BETWEEN 1 AND 512),
    key bytea CHECK (octet_length(key) = 32) NOT NULL,
    expires timestamptz CHECK (isfinite(expires)) NOT NULL,
    spent timestamptz CHECK (isfinite(spent)) CHECK (spent < expires)
);
CREATE INDEX nonce_expiry ON session_auth.nonce(expires,nonce_hash);
CREATE TABLE session_auth.proof_use (
    realm text NOT NULL CHECK (length(realm) BETWEEN 1 AND 512),
    key bytea CHECK (octet_length(key) = 32) NOT NULL,
    jti_hash bytea CHECK (octet_length(jti_hash) = 32) NOT NULL,
    accepted timestamptz CHECK (isfinite(accepted)) NOT NULL,
    valid_through timestamptz CHECK (isfinite(valid_through)) NOT NULL CHECK (accepted <= valid_through),
    PRIMARY KEY (realm,key,jti_hash)
);
CREATE INDEX proof_expiry ON session_auth.proof_use(valid_through);
CREATE TABLE session_auth.code_burn (
    account uuid CHECK (account <> '00000000-0000-0000-0000-000000000000') NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
    key_version bigint NOT NULL CHECK (key_version > 0),
    code_tag bytea CHECK (octet_length(code_tag) = 32) NOT NULL,
    charged timestamptz CHECK (isfinite(charged)) NOT NULL,
    protected_until timestamptz CHECK (isfinite(protected_until)) NOT NULL CHECK (protected_until = charged + interval '90 seconds'),
    PRIMARY KEY (account,key_version,code_tag)
);
CREATE INDEX burn_expiry ON session_auth.code_burn(protected_until);
CREATE TABLE session_auth.admission_charge (
    charge_id uuid CHECK (charge_id <> '00000000-0000-0000-0000-000000000000') PRIMARY KEY,
    budget text NOT NULL CHECK (budget IN ('login-subnet','login-identifier','login-nonce','webauthn-subnet')),
    scope_hash bytea CHECK (octet_length(scope_hash) = 32) NOT NULL,
    charged timestamptz CHECK (isfinite(charged)) NOT NULL,
    expires timestamptz CHECK (isfinite(expires)) NOT NULL CHECK (expires = charged + interval '1 minute')
);
CREATE INDEX admission_scope ON session_auth.admission_charge(budget,scope_hash,charged);
CREATE INDEX admission_expiry ON session_auth.admission_charge(expires,charge_id);

-- API column grants limit assignments. Triggers additionally protect state
-- transitions and original deadlines even for callers issuing SQL directly.
-- +goose StatementBegin
CREATE FUNCTION session_auth.guard_attempt() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state = 'open' AND NEW.reserved IS NULL
           AND (NEW.flow <> 'discoverable' OR NEW.account IS NULL)
           AND NEW.opened <= clock_timestamp() AND NEW.deadline > clock_timestamp()
           AND NEW.deadline <= NEW.opened + interval '5 minutes'
           AND (NEW.flow <> 'password' OR NEW.deadline = NEW.opened + interval '5 minutes') THEN
            RETURN NEW;
        END IF;
    ELSIF NEW.account IS DISTINCT FROM OLD.account OR NEW.version IS DISTINCT FROM OLD.version THEN
        IF NOT (OLD.flow = 'discoverable' AND OLD.state = 'verifying'
            AND OLD.account IS NULL AND NEW.account IS NOT NULL AND NEW.state IN ('direct','pending')) THEN
            RAISE EXCEPTION 'invalid source binding' USING ERRCODE = '23514';
        END IF;
    END IF;
    IF TG_OP = 'UPDATE' AND (
        (OLD.state = 'open' AND NEW.state = 'verifying' AND NEW.reserved IS NOT NULL AND OLD.deadline > clock_timestamp()) OR
        (OLD.reserved = NEW.reserved AND (
            (OLD.state = 'verifying' AND (NEW.state = 'rejected' OR
                (NEW.state IN ('direct','pending') AND OLD.deadline > clock_timestamp()))) OR
            (OLD.state = 'pending' AND NEW.state = 'mfa_done')))) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'invalid source transition' USING ERRCODE = '23514';
END $$;
-- +goose StatementEnd
CREATE TRIGGER attempt_transition BEFORE INSERT OR UPDATE ON session_auth.attempt
FOR EACH ROW EXECUTE FUNCTION session_auth.guard_attempt();

-- +goose StatementBegin
CREATE FUNCTION session_auth.guard_preauth() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state = 'ready' AND NEW.attempts = 0 AND NEW.claim IS NULL AND NEW.ended IS NULL
           AND NEW.issued <= clock_timestamp() AND clock_timestamp() < NEW.expires THEN RETURN NEW; END IF;
    ELSIF clock_timestamp() < OLD.expires AND (NEW.ended IS NULL OR NEW.ended <= clock_timestamp()) THEN
        IF OLD.state = 'ready' AND NEW.state = 'claimed' AND NEW.attempts = OLD.attempts + 1 THEN RETURN NEW; END IF;
        IF OLD.state = 'claimed' AND NEW.attempts = OLD.attempts THEN
            IF NEW.state = 'spent' THEN
                NEW.spent_claim := OLD.claim;
                RETURN NEW;
            END IF;
            IF (NEW.state = 'ready' AND NEW.attempts < 3)
                OR (NEW.state = 'exhausted' AND NEW.attempts = 3) THEN RETURN NEW; END IF;
        END IF;
        IF OLD.state IN ('claimed','ready') AND NEW.state = 'revoked' AND NEW.attempts = OLD.attempts THEN RETURN NEW; END IF;
    END IF;
    RAISE EXCEPTION 'invalid preauthentication transition' USING ERRCODE = '23514';
END $$;
-- +goose StatementEnd
CREATE TRIGGER preauth_transition BEFORE INSERT OR UPDATE ON session_auth.preauth
FOR EACH ROW EXECUTE FUNCTION session_auth.guard_preauth();

-- +goose StatementBegin
CREATE FUNCTION session_auth.guard_session() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE t timestamptz := clock_timestamp();
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.revoked IS NULL AND NEW.last_seen = NEW.issued AND NEW.issued <= t
           AND t < NEW.idle_until AND NEW.idle_until = least(NEW.issued + interval '2 hours',NEW.absolute_until)
            THEN RETURN NEW; END IF;
    ELSIF OLD.revoked IS NULL THEN
        IF NEW.revoked IS NOT NULL AND NEW.revoked <= t
            AND NEW.last_seen = OLD.last_seen AND NEW.idle_until = OLD.idle_until THEN RETURN NEW; END IF;
        IF NEW.revoked IS NULL AND t < OLD.idle_until AND NEW.last_seen BETWEEN OLD.last_seen AND t
            AND NEW.idle_until = least(NEW.last_seen + interval '2 hours',NEW.absolute_until)
            AND NEW.idle_until >= OLD.idle_until THEN RETURN NEW; END IF;
    END IF;
    RAISE EXCEPTION 'invalid browser session transition' USING ERRCODE = '23514';
END $$;
-- +goose StatementEnd
CREATE TRIGGER session_transition BEFORE INSERT OR UPDATE ON session_auth.browser_session
FOR EACH ROW EXECUTE FUNCTION session_auth.guard_session();

-- +goose StatementBegin
CREATE FUNCTION session_auth.guard_nonce() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'INSERT' AND NEW.spent IS NULL AND clock_timestamp() < NEW.expires AND NEW.expires <= clock_timestamp()+interval '5 min' THEN RETURN NEW; END IF;
    IF TG_OP = 'UPDATE' AND OLD.spent IS NULL AND NEW.spent IS NOT NULL
       AND NEW.spent <= clock_timestamp() AND clock_timestamp() < OLD.expires THEN RETURN NEW; END IF;
    RAISE EXCEPTION 'invalid nonce transition' USING ERRCODE = '23514';
END $$;
-- +goose StatementEnd
CREATE TRIGGER nonce_transition BEFORE INSERT OR UPDATE ON session_auth.nonce
FOR EACH ROW EXECUTE FUNCTION session_auth.guard_nonce();

-- +goose StatementBegin
CREATE FUNCTION session_auth.guard_burn() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.charged <= clock_timestamp() AND NEW.protected_until > clock_timestamp() AND
        (TG_OP = 'INSERT' OR OLD.protected_until <= NEW.charged) THEN RETURN NEW; END IF;
    RAISE EXCEPTION 'invalid code protection window' USING ERRCODE = '23514';
END $$;
-- +goose StatementEnd
CREATE TRIGGER burn_transition BEFORE INSERT OR UPDATE ON session_auth.code_burn
FOR EACH ROW EXECUTE FUNCTION session_auth.guard_burn();

-- +goose StatementBegin
CREATE FUNCTION session_auth.guard_primary() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (
        SELECT FROM session_auth.attempt a
        JOIN session_auth.policy p ON p.singleton=1 AND p.revision=a.policy_revision
        JOIN public.users u ON u.id=NEW.account
        WHERE a.attempt_id=NEW.attempt_id AND a.state='verifying' AND a.reserved IS NOT NULL
          AND a.key=NEW.key AND a.policy_revision=NEW.policy_revision
          AND ((a.account=u.id AND a.version=NEW.version)
               OR (a.flow='discoverable' AND a.account IS NULL AND u.auth_epoch<a.begin_epoch))
          AND ((NEW.method='password' AND a.flow='password') OR
               (NEW.method='passkey' AND a.flow IN ('named','discoverable')))
          AND u.status='active' AND u.deleted_at IS NULL AND u.auth_version=NEW.version
          AND u.is_mfa_enabled=NEW.requires_mfa
          AND NOT EXISTS (SELECT FROM public.user_roles r WHERE r.user_id=u.id)
          AND NEW.verified>=a.opened AND NEW.verified<=clock_timestamp() AND clock_timestamp()<a.deadline
    ) THEN RETURN NEW; END IF;
    RAISE EXCEPTION 'ineligible primary' USING ERRCODE = '23514';
END $$;
-- +goose StatementEnd
CREATE TRIGGER primary_admission BEFORE INSERT ON session_auth.primary_evidence
FOR EACH ROW EXECUTE FUNCTION session_auth.guard_primary();

-- +goose StatementBegin
CREATE FUNCTION session_auth.guard_policy() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(5400001);
    IF NEW.revision = OLD.revision + 1 AND NEW.rules_hash <> OLD.rules_hash THEN RETURN NEW; END IF;
    RAISE EXCEPTION 'invalid policy revision' USING ERRCODE = '23514';
END $$;
-- +goose StatementEnd
CREATE TRIGGER policy_revision BEFORE UPDATE ON session_auth.policy
FOR EACH ROW EXECUTE FUNCTION session_auth.guard_policy();

-- These are read-only checks of the graph serialized by the deciding source
-- and account locks. The deferred events see the final state of the graph.
-- +goose StatementBegin
CREATE FUNCTION session_auth.check_graph() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    id uuid := coalesce(NEW.attempt_id, OLD.attempt_id);
    a session_auth.attempt%ROWTYPE;
    p session_auth.primary_evidence%ROWTYPE;
    h session_auth.preauth%ROWTYPE;
    c session_auth.completion%ROWTYPE;
    s session_auth.browser_session%ROWTYPE;
BEGIN
    SELECT * INTO a FROM session_auth.attempt WHERE attempt_id = id;
    IF a.attempt_id IS NULL AND TG_OP = 'DELETE' AND current_user = 'identity_session_expirer' THEN RETURN NULL; END IF;
    IF a.attempt_id IS NULL THEN RAISE EXCEPTION 'missing source' USING ERRCODE = '23514'; END IF;
    SELECT * INTO p FROM session_auth.primary_evidence WHERE attempt_id = id;
    IF a.state IN ('open','verifying','rejected') AND p.attempt_id IS NULL THEN RETURN NULL; END IF;
    IF p.attempt_id IS NULL OR a.account IS DISTINCT FROM p.account OR a.version IS DISTINCT FROM p.version
        OR a.key <> p.key OR a.policy_revision <> p.policy_revision
        OR NOT (p.verified >= a.opened AND p.verified < a.deadline)
        OR NOT ((a.flow = 'password' AND p.method = 'password') OR
                (a.flow IN ('named','discoverable') AND p.method = 'passkey')) THEN
        RAISE EXCEPTION 'invalid primary lineage' USING ERRCODE = '23514';
    END IF;
    SELECT * INTO h FROM session_auth.preauth WHERE attempt_id = id;
    SELECT * INTO c FROM session_auth.completion WHERE attempt_id = id;
    SELECT * INTO s FROM session_auth.browser_session WHERE attempt_id = id;
    IF p.requires_mfa THEN
        IF h.attempt_id IS NULL OR h.issued < p.verified OR h.issued >= a.deadline
           OR h.expires > least(h.issued + interval '5 min',p.verified + interval '24 hours') THEN
            RAISE EXCEPTION 'invalid pending lineage' USING ERRCODE = '23514';
        END IF;
        IF a.state = 'pending' AND h.state <> 'spent' AND c.attempt_id IS NULL AND s.sid IS NULL THEN RETURN NULL; END IF;
        IF a.state <> 'mfa_done' OR h.state <> 'spent' OR c.mechanism IS DISTINCT FROM 'totp'
            OR c.claim IS DISTINCT FROM h.spent_claim
            OR c.completed <> h.ended OR c.completed >= h.expires OR c.factor_at < p.verified
            OR NOT EXISTS (SELECT FROM session_auth.accepted_step f
                WHERE f.account = p.account AND f.generation = c.factor_generation AND f.step = c.step
                  AND f.purpose = 'login' AND f.source_id = id AND f.accepted = c.factor_at AND c.completed < f.valid_through
                  AND (TG_TABLE_NAME <> 'completion' OR TG_OP <> 'INSERT' OR f.xmin = pg_current_xact_id()::xid))
            THEN RAISE EXCEPTION 'invalid MFA completion' USING ERRCODE = '23514'; END IF;
    ELSIF a.state <> 'direct' OR h.attempt_id IS NOT NULL OR c.mechanism IS DISTINCT FROM 'none'
        OR c.completed >= a.deadline THEN RAISE EXCEPTION 'invalid direct completion' USING ERRCODE = '23514';
    END IF;
    IF s.sid IS NULL OR c.completed < p.verified OR s.issued < c.completed
       OR s.absolute_until <> p.verified + interval '24 hours' THEN
        RAISE EXCEPTION 'invalid normal lineage' USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE CONSTRAINT TRIGGER session_graph AFTER INSERT OR UPDATE OR DELETE ON session_auth.attempt
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION session_auth.check_graph();
CREATE CONSTRAINT TRIGGER session_graph AFTER INSERT OR UPDATE OR DELETE ON session_auth.primary_evidence
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION session_auth.check_graph();
CREATE CONSTRAINT TRIGGER session_graph AFTER INSERT OR UPDATE OR DELETE ON session_auth.preauth
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION session_auth.check_graph();
CREATE CONSTRAINT TRIGGER session_graph AFTER INSERT OR UPDATE OR DELETE ON session_auth.completion
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION session_auth.check_graph();
CREATE CONSTRAINT TRIGGER session_graph AFTER INSERT OR UPDATE OR DELETE ON session_auth.browser_session
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION session_auth.check_graph();
RESET ROLE;
-- Only this non-login definer may erase session data. Neither routine grants a
-- DELETE privilege on the tables to the maintenance or account purge login.
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='identity_session_expirer') THEN
        IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
            RAISE EXCEPTION 'bootstrap identity_session_expirer before migration 14';
        END IF;
        BEGIN
            CREATE ROLE identity_session_expirer NOLOGIN NOINHERIT;
        EXCEPTION WHEN duplicate_object OR unique_violation THEN
            NULL; -- Concurrent migration of another database in the same cluster.
        END;
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname='identity_session_expirer' AND
        (rolcanlogin OR rolinherit OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
        OR EXISTS (SELECT FROM pg_auth_members WHERE member = pg_roles.oid))) THEN
        RAISE EXCEPTION 'unsafe session retention definer';
    END IF;
END $$;
-- +goose StatementEnd
GRANT USAGE ON SCHEMA public TO identity_session_expirer;
GRANT SELECT(account_ref,is_active) ON public.legal_holds TO identity_session_expirer;
GRANT SELECT(id,status,deleted_at) ON public.users TO identity_session_expirer;
GRANT USAGE,CREATE ON SCHEMA session_auth TO identity_session_expirer;
GRANT SELECT,DELETE ON session_auth.attempt, session_auth.primary_evidence, session_auth.preauth,
 session_auth.completion, session_auth.browser_session, session_auth.accepted_step, session_auth.code_burn,
 session_auth.factor_generation, session_auth.proof_use, session_auth.nonce, session_auth.admission_charge TO identity_session_expirer;
SET LOCAL ROLE identity_session_expirer;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- Retention and legal holds are rechecked after acquiring the same per-account
-- advisory key as pglock.LockAccount. All consumers of a future longer-lived
-- grant must register their dependency before that capability can be enabled.
-- +goose StatementBegin
CREATE FUNCTION session_auth.purge_subject(subject uuid, batch_size integer) RETURNS integer
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    graph record;
    removed integer := 0;
    n integer;
    fence bigint;
    checked_at timestamptz;
BEGIN
    IF batch_size IS NULL OR batch_size NOT BETWEEN 1 AND 200 THEN RAISE EXCEPTION 'invalid purge batch'; END IF;
    IF subject IS NOT NULL THEN
        fence := -(('x'||substr(encode(sha256(convert_to('identity:account-lock:v1:', 'UTF8')||uuid_send(subject)), 'hex'),1,16))::bit(64)::bigint & 9223372036854775807)-1;
        IF NOT pg_try_advisory_xact_lock(fence) THEN RETURN 0; END IF;
        IF EXISTS(SELECT FROM public.legal_holds WHERE account_ref=subject AND is_active) THEN RETURN 0; END IF;
    END IF;
    checked_at := clock_timestamp();
    SET CONSTRAINTS session_auth.session_graph DEFERRED;
    FOR graph IN
        SELECT a.attempt_id, 1 + (p.attempt_id IS NOT NULL)::int + (h.attempt_id IS NOT NULL)::int
                 + (c.attempt_id IS NOT NULL)::int + (s.sid IS NOT NULL)::int AS size
          FROM session_auth.attempt a
          LEFT JOIN session_auth.primary_evidence p USING(attempt_id)
          LEFT JOIN session_auth.preauth h USING(attempt_id)
          LEFT JOIN session_auth.completion c USING(attempt_id)
          LEFT JOIN session_auth.browser_session s USING(attempt_id)
         WHERE (a.account=subject OR (a.account IS NULL AND subject IS NULL))
           AND a.deadline <= checked_at - interval '24 hours'
           AND greatest(a.deadline,h.expires,s.absolute_until) <= checked_at - interval '24 hours'
         ORDER BY a.deadline,a.attempt_id LIMIT batch_size
    LOOP
        EXIT WHEN removed + graph.size > batch_size;
        DELETE FROM session_auth.browser_session WHERE attempt_id=graph.attempt_id;
        DELETE FROM session_auth.completion WHERE attempt_id=graph.attempt_id;
        DELETE FROM session_auth.preauth WHERE attempt_id=graph.attempt_id;
        DELETE FROM session_auth.primary_evidence WHERE attempt_id=graph.attempt_id;
        DELETE FROM session_auth.attempt WHERE attempt_id=graph.attempt_id;
        removed:=removed+graph.size;
    END LOOP;
    SET CONSTRAINTS session_auth.session_graph IMMEDIATE;
    IF subject IS NOT NULL THEN
        DELETE FROM session_auth.code_burn b WHERE b.ctid IN
          (SELECT ctid FROM session_auth.code_burn WHERE account=subject AND protected_until<checked_at-interval '5 min'
           ORDER BY protected_until LIMIT batch_size-removed);
        GET DIAGNOSTICS n=ROW_COUNT;
        removed:=removed+n;
        DELETE FROM session_auth.accepted_step f WHERE f.ctid IN
          (SELECT x.ctid FROM session_auth.accepted_step x WHERE x.account=subject AND x.valid_through<checked_at-interval '5 min'
           AND NOT EXISTS (SELECT FROM session_auth.completion c WHERE c.account=x.account AND c.factor_generation=x.generation AND c.step=x.step)
           ORDER BY x.valid_through LIMIT batch_size-removed);
        GET DIAGNOSTICS n=ROW_COUNT;
        removed:=removed+n;
    END IF;
    RETURN removed;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION session_auth.purge_expired(batch_size integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    removed integer := 0;
    n integer;
    candidate record;
    graph_cutoff timestamptz;
    replay_cutoff timestamptz;
    subject_limit integer;
    remaining integer;
BEGIN
    IF batch_size IS NULL OR batch_size NOT BETWEEN 1 AND 200 THEN RAISE EXCEPTION 'invalid purge batch'; END IF;
    IF NOT pg_try_advisory_xact_lock(5400004::bigint) THEN RETURN 0; END IF;
    graph_cutoff := clock_timestamp() - interval '24 hours';
    replay_cutoff := clock_timestamp() - interval '5 min';
    -- Reserve a subject slice, allowing for a complete five-row graph if it fits.
    subject_limit := least(batch_size,greatest(5,batch_size/4));
    FOR candidate IN
        SELECT account FROM (
            SELECT a.account,greatest(a.deadline,h.expires,s.absolute_until)+interval '24 hours' AS due
            FROM session_auth.attempt a LEFT JOIN session_auth.preauth h USING(attempt_id)
            LEFT JOIN session_auth.browser_session s USING(attempt_id)
            WHERE a.deadline<=graph_cutoff AND greatest(a.deadline,h.expires,s.absolute_until)<=graph_cutoff
            UNION ALL SELECT account,protected_until+interval '5 min' FROM session_auth.code_burn WHERE protected_until<replay_cutoff
            UNION ALL SELECT f.account,f.valid_through+interval '5 min' FROM session_auth.accepted_step f
            WHERE f.valid_through<replay_cutoff
              AND NOT EXISTS(SELECT FROM session_auth.completion c WHERE c.account=f.account AND c.factor_generation=f.generation AND c.step=f.step)
        ) eligible WHERE NOT EXISTS
            (SELECT FROM public.legal_holds WHERE account_ref=eligible.account AND is_active)
        GROUP BY account ORDER BY min(due), account LIMIT 200
    LOOP
        removed := session_auth.purge_subject(candidate.account,subject_limit);
        EXIT WHEN removed>0;
    END LOOP;
    remaining := batch_size - removed;
    -- Interleave oldest entries by class and reuse slots from empty classes.
    WITH chosen AS MATERIALIZED (
        SELECT kind, row_id FROM (
            (SELECT 1 AS kind, ctid AS row_id, expires AS expiry,
                    row_number() OVER (ORDER BY expires,nonce_hash) AS slot
             FROM session_auth.nonce WHERE expires<replay_cutoff ORDER BY expires,nonce_hash LIMIT remaining)
            UNION ALL
            (SELECT 2, ctid, valid_through, row_number() OVER (ORDER BY valid_through,realm,key,jti_hash)
             FROM session_auth.proof_use WHERE valid_through<replay_cutoff ORDER BY valid_through,realm,key,jti_hash LIMIT remaining)
            UNION ALL
            (SELECT 3, ctid, expires, row_number() OVER (ORDER BY expires,charge_id)
             FROM session_auth.admission_charge WHERE expires<replay_cutoff ORDER BY expires,charge_id LIMIT remaining)
        ) ranked ORDER BY slot,expiry,kind LIMIT remaining
    ), deleted_nonces AS (
        DELETE FROM session_auth.nonce t USING chosen c WHERE c.kind=1 AND t.ctid=c.row_id RETURNING 1
    ), deleted_proofs AS (
        DELETE FROM session_auth.proof_use t USING chosen c WHERE c.kind=2 AND t.ctid=c.row_id RETURNING 1
    ), deleted_charges AS (
        DELETE FROM session_auth.admission_charge t USING chosen c WHERE c.kind=3 AND t.ctid=c.row_id RETURNING 1
    )
    SELECT ((SELECT count(*) FROM deleted_nonces) + (SELECT count(*) FROM deleted_proofs)
         + (SELECT count(*) FROM deleted_charges))::integer INTO n;
    RETURN removed+n;
END $$;
-- +goose StatementEnd

-- Runs only inside the existing physical DELETE, after the account purge
-- worker's grace, hold, and version checks. Unexpired references veto deletion.
-- +goose StatementBegin
CREATE FUNCTION session_auth.before_account_erasure() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM session_auth.attempt WHERE account=OLD.id)
       OR EXISTS (SELECT FROM session_auth.code_burn WHERE account=OLD.id)
       OR EXISTS (SELECT FROM session_auth.accepted_step WHERE account=OLD.id)
       OR EXISTS (SELECT FROM session_auth.factor_generation WHERE account=OLD.id) THEN
        IF OLD.status<>'pending_deletion' OR OLD.deleted_at IS NULL OR OLD.deleted_at>clock_timestamp()
           OR EXISTS (SELECT FROM public.legal_holds WHERE account_ref=OLD.id AND is_active)
        THEN RAISE EXCEPTION 'session retention fence' USING ERRCODE = '55000'; END IF;
        PERFORM session_auth.purge_subject(OLD.id,199);
        IF EXISTS (SELECT FROM session_auth.attempt WHERE account=OLD.id)
            OR EXISTS (SELECT FROM session_auth.code_burn WHERE account=OLD.id)
            OR EXISTS (SELECT FROM session_auth.accepted_step WHERE account=OLD.id) THEN
            RAISE EXCEPTION 'session retention deferred' USING ERRCODE = '55000', CONSTRAINT = 'session_authority_account_purge';
        END IF;
        DELETE FROM session_auth.factor_generation WHERE account=OLD.id;
    END IF;
    RETURN OLD;
END $$;
-- +goose StatementEnd
RESET ROLE;
REVOKE CREATE ON SCHEMA session_auth FROM identity_session_expirer;
CREATE TRIGGER session_authority_account_purge BEFORE DELETE ON public.users
FOR EACH ROW EXECUTE FUNCTION session_auth.before_account_erasure();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'session authority migration is forward-only';
END $$;
-- +goose StatementEnd
