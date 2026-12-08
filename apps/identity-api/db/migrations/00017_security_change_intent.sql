-- +goose Up
-- Ordinary security intent is a separate capability lane, not Class B membership.
ALTER TABLE public.event_outbox ADD COLUMN security_change boolean NOT NULL DEFAULT false;
ALTER TABLE public.event_outbox ADD CONSTRAINT event_outbox_security_lane CHECK
 (NOT security_change OR (NOT admin_action AND lifecycle_user_id IS NULL AND lifecycle_revision IS NULL
 AND octet_length(payload) BETWEEN 1 AND 4096));
CREATE INDEX event_outbox_security_due ON public.event_outbox(subject,next_attempt_at,created_at,id) WHERE security_change;

-- Workload routing configuration contains no human/account identifiers. No runtime
-- can alter it; deployment provisioning binds exact subjects and capabilities.
CREATE TABLE public.security_intent_access (
 role_name name NOT NULL, subject text NOT NULL, capability text NOT NULL,
 PRIMARY KEY(role_name,subject,capability),
 CHECK(capability IN ('enqueue','publish','cleanup','sign')),
 CHECK(length(subject)<=100 AND subject ~ '^identity[.]audit[.][A-Za-z0-9_-]+([.][A-Za-z0-9_-]+)*$')
);
REVOKE ALL ON public.security_intent_access FROM PUBLIC;
-- +goose StatementBegin
CREATE FUNCTION public.security_intent_accessible(destination text,needed text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog, pg_temp AS $$
DECLARE caller_name name; owner_name name;
BEGIN
 caller_name:=CASE WHEN current_setting('role')='none' THEN session_user ELSE current_setting('role') END;
 SELECT pg_get_userbyid(proowner) INTO STRICT owner_name FROM pg_proc
 WHERE oid='public.enqueue_security_change(uuid,text,text,timestamptz)'::regprocedure;
 IF caller_name=owner_name THEN RETURN true; END IF;
 RETURN EXISTS(SELECT 1 FROM public.security_intent_access a JOIN pg_roles r ON r.rolname=a.role_name
 WHERE a.subject=destination AND a.capability=needed AND pg_has_role(to_regrole(caller_name)::oid,r.oid,'USAGE'));
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.security_intent_accessible(text,text) FROM PUBLIC;

-- Temporary signer-observed wire evidence, erased with its delivery copy.
ALTER TABLE public.event_outbox ADD COLUMN security_signed_hash bytea;
ALTER TABLE public.event_outbox ADD COLUMN security_signed_seq bigint;
ALTER TABLE public.event_outbox ADD CONSTRAINT event_outbox_security_receipt CHECK
 ((security_signed_hash IS NULL AND security_signed_seq IS NULL) OR
  (security_change AND octet_length(security_signed_hash)=32 AND security_signed_seq>0));

-- The SQL admission boundary independently validates the same reserved v2 fields.
-- It does not serialize or modify canonical signed content.
-- +goose StatementBegin
CREATE FUNCTION public.valid_security_change_intent(eid uuid, destination text, raw text, at_time timestamptz)
RETURNS boolean LANGUAGE plpgsql SET search_path=pg_catalog, pg_temp AS $$
DECLARE e json; p json; k text; v json; n integer; distinct_n integer; op text; kind text; rev text; gen text;
BEGIN
 IF eid IS NULL OR eid='00000000-0000-0000-0000-000000000000'::uuid OR destination IS NULL
 OR length(destination)>100 OR destination !~ '^identity[.]audit[.][A-Za-z0-9_-]+([.][A-Za-z0-9_-]+)*$'
 OR raw IS NULL OR octet_length(raw)>4096 OR at_time IS NULL OR NOT isfinite(at_time) OR extract(year FROM at_time) NOT BETWEEN 1 AND 9999 THEN RETURN false; END IF;
 e:=raw::json;
 IF json_typeof(e)<>'object' THEN RETURN false; END IF;
 SELECT count(*),count(DISTINCT key) INTO n,distinct_n FROM json_each(e);
 IF n<>11 OR distinct_n<>11 THEN RETURN false; END IF;
 FOR k,v IN SELECT key,value FROM json_each(e) LOOP
  IF k NOT IN ('event_id','schema_version','occurred_at','event_type','action_status','actor_id','actor_spiffe_id','subject_id','client_ip','user_agent','payload')
  OR (k<>'schema_version' AND json_typeof(v)<>'string') OR (k='schema_version' AND (json_typeof(v)<>'number' OR v::text<>'2')) THEN RETURN false; END IF;
 END LOOP;
 IF e->>'event_id'<>eid::text OR (e->>'actor_id')::uuid::text<>e->>'actor_id'
 OR (e->>'subject_id')::uuid::text<>e->>'subject_id'
 OR e->>'actor_id'='00000000-0000-0000-0000-000000000000'
 OR e->>'subject_id'='00000000-0000-0000-0000-000000000000'
 OR e->>'actor_spiffe_id'<>'system://identity/identity-api' OR e->>'action_status'<>'success'
 OR e->>'client_ip'<>'' OR e->>'user_agent'<>'' OR (e->>'occurred_at')::timestamptz<>at_time
 OR at_time<>date_trunc('microseconds',at_time) OR octet_length(e->>'payload')>512 THEN RETURN false; END IF;
 p:=(e->>'payload')::json;
 IF json_typeof(p)<>'object' THEN RETURN false; END IF;
 SELECT count(*),count(DISTINCT key) INTO n,distinct_n FROM json_each(p);
 IF n<>distinct_n THEN RETURN false; END IF;
 FOR k,v IN SELECT key,value FROM json_each(p) LOOP
  IF json_typeof(v)<>'string' OR k NOT IN ('operation','revision','family','factor','family_generation','channel') THEN RETURN false; END IF;
 END LOOP;
 rev:=p->>'revision'; op:=p->>'operation'; kind:=e->>'event_type'; gen:=p->>'family_generation';
 IF rev IS NULL OR rev !~ '^(0|[1-9][0-9]*)$' OR rev::bigint<0 THEN RETURN false; END IF;
 IF kind='security.change.password' THEN RETURN n=2 AND op IN ('added','changed','removed');
 ELSIF kind='security.change.passkey' THEN RETURN n=2 AND op IN ('added','removed');
 ELSIF kind='security.change.totp' THEN RETURN n=2 AND op IN ('enabled','replaced','disabled');
 ELSIF kind='security.change.contact' THEN RETURN n=3 AND p->>'channel' IN ('email','mobile') AND op IN ('added','replaced','removed','verified','cooldown_started','cooldown_cleared');
 ELSIF kind='security.change.role' THEN RETURN n=2 AND op IN ('granted','revoked');
 ELSIF kind='security.change.authority' THEN RETURN n=2 AND op IN ('issued','revoked');
 ELSIF kind='security.change.code_family' THEN RETURN n=3 AND rev::bigint>0 AND p->>'family' IN ('mfa_backup','arc') AND (op IN ('issued','regenerated','revoked') OR (op='used' AND p->>'family'='mfa_backup'));
 ELSIF kind='security.change.arc' AND op='granted' THEN RETURN n=2 AND rev::bigint>0;
 ELSIF kind='security.change.arc' AND op='repaired' THEN RETURN n=4 AND gen ~ '^[1-9][0-9]*$' AND gen::bigint>0 AND p->>'factor' IN ('password','passkey','totp');
 END IF;
 RETURN false;
EXCEPTION WHEN OTHERS THEN RETURN false;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.valid_security_change_intent(uuid,text,text,timestamptz) FROM PUBLIC;

-- Caller owns the business transaction. No network or nested transaction here.
-- +goose StatementBegin
CREATE FUNCTION public.enqueue_security_change(eid uuid,destination text,raw text,at_time timestamptz)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog, pg_temp AS $$
BEGIN
 IF NOT public.security_intent_accessible(destination,'enqueue') THEN RAISE EXCEPTION 'security enqueue capability required' USING ERRCODE='42501'; END IF;
 IF NOT COALESCE(public.valid_security_change_intent(eid,destination,raw,at_time),false) THEN
  RAISE EXCEPTION 'invalid security intent' USING ERRCODE='22023';
 END IF;
 -- This is a live originating decision, not replay of queued historical work.
 -- Presence is not authentication: the business caller still owns authority checks.
 IF NOT EXISTS(SELECT 1 FROM public.users WHERE id=((raw::json)->>'subject_id')::uuid)
 OR NOT EXISTS(SELECT 1 FROM public.users WHERE id=((raw::json)->>'actor_id')::uuid) THEN
  RAISE EXCEPTION 'security intent requires authoritative live account' USING ERRCODE='22023';
 END IF;
 INSERT INTO public.event_outbox(id,subject,payload,created_at,next_attempt_at,security_change)
 VALUES(eid,destination,raw,at_time,at_time,true);
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.enqueue_security_change(uuid,text,text,timestamptz) FROM PUBLIC;

-- A pre-existing table INSERT grant cannot bypass the narrow enqueue boundary.
-- Immutable fields also cannot be changed by a publisher with inherited grants.
-- +goose StatementBegin
CREATE FUNCTION public.security_change_outbox_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog, pg_temp AS $$
DECLARE owner_name name;
BEGIN
 SELECT pg_get_userbyid(proowner) INTO STRICT owner_name FROM pg_proc
 WHERE oid='public.enqueue_security_change(uuid,text,text,timestamptz)'::regprocedure;
 IF TG_OP='INSERT' THEN
  IF NEW.security_change AND current_user<>owner_name THEN RAISE EXCEPTION 'security intent requires enqueue capability' USING ERRCODE='42501'; END IF;
  RETURN NEW;
 ELSIF TG_OP='DELETE' THEN
  IF OLD.security_change AND current_user<>owner_name THEN RAISE EXCEPTION 'security intent requires guarded cleanup' USING ERRCODE='42501'; END IF;
  RETURN OLD;
 END IF;
 IF OLD.security_change AND current_user<>owner_name THEN RAISE EXCEPTION 'guarded security delivery' USING ERRCODE='42501'; END IF;
 IF NEW.security_change IS DISTINCT FROM OLD.security_change OR
 (OLD.security_change AND ROW(NEW.id,NEW.subject,NEW.payload,NEW.created_at,NEW.admin_action,NEW.lifecycle_user_id,NEW.lifecycle_revision)
 IS DISTINCT FROM ROW(OLD.id,OLD.subject,OLD.payload,OLD.created_at,OLD.admin_action,OLD.lifecycle_user_id,OLD.lifecycle_revision)) THEN
  RAISE EXCEPTION 'immutable security intent' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.security_change_outbox_guard() FROM PUBLIC;
CREATE TRIGGER security_change_outbox_guard BEFORE INSERT OR UPDATE OR DELETE ON public.event_outbox
 FOR EACH ROW EXECUTE FUNCTION public.security_change_outbox_guard();

-- Scoped capabilities avoid enabling table-wide RLS on existing unrelated lanes.
-- No ordinary runtime receives table UPDATE or DELETE through this migration.
-- +goose StatementBegin
CREATE FUNCTION public.claim_security_changes(destination text,batch_size integer)
RETURNS SETOF public.event_outbox LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog, pg_temp AS $$
BEGIN
 IF NOT public.security_intent_accessible(destination,'publish') THEN RAISE EXCEPTION 'security publisher capability required' USING ERRCODE='42501'; END IF;
 IF batch_size IS NULL OR batch_size NOT BETWEEN 1 AND 200 OR destination !~ '^identity[.]audit[.][A-Za-z0-9_-]+([.][A-Za-z0-9_-]+)*$' THEN
  RAISE EXCEPTION 'invalid bounded security claim' USING ERRCODE='22023'; END IF;
 -- After signer observation, cleanup owns scheduling. A publisher must not
 -- repeatedly postpone proof/hold processing via the shared due timestamp.
 -- A held unsigned copy remains eligible for publication reconciliation.
 RETURN QUERY SELECT o.* FROM public.event_outbox o WHERE o.security_change AND o.subject=destination
 AND NOT (o.security_signed_hash IS NOT NULL AND COALESCE(o.last_error IN
 ('signer_included','held','proof_pending','proof_unavailable','content_conflict','inclusion_unproven'),false))
 AND o.next_attempt_at<=clock_timestamp() ORDER BY o.next_attempt_at,o.created_at,o.id LIMIT batch_size FOR UPDATE SKIP LOCKED;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.claim_security_changes(text,integer) FROM PUBLIC;
-- +goose StatementBegin
CREATE FUNCTION public.update_security_delivery(eid uuid,destination text,accepted boolean,retry_at timestamptz,reason text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog, pg_temp AS $$
DECLARE n integer;
BEGIN
 IF NOT public.security_intent_accessible(destination,'publish') THEN RAISE EXCEPTION 'security publisher capability required' USING ERRCODE='42501'; END IF;
 IF accepted IS NULL OR retry_at IS NULL OR NOT isfinite(retry_at) OR retry_at<clock_timestamp()-interval '1 second'
 OR retry_at>clock_timestamp()+interval '1 hour' OR reason IS NULL OR reason NOT IN ('accepted','publish_unacknowledged','inclusion_pending','invalid_envelope','content_conflict','proof_unavailable','signer_included','inclusion_unproven') THEN
  RAISE EXCEPTION 'invalid security delivery update' USING ERRCODE='22023'; END IF;
 UPDATE public.event_outbox SET published_at=CASE WHEN accepted THEN COALESCE(published_at,clock_timestamp()) ELSE published_at END,
 attempts=LEAST(attempts::bigint+1,2147483647)::integer,next_attempt_at=retry_at,last_error=reason
 WHERE id=eid AND subject=destination AND security_change;
 GET DIAGNOSTICS n=ROW_COUNT; RETURN n=1;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.update_security_delivery(uuid,text,boolean,timestamptz,text) FROM PUBLIC;

-- Bounded proof progress belongs only to the guarded reconciliation capability.
ALTER TABLE public.event_outbox ADD COLUMN security_proof_seq bigint NOT NULL DEFAULT 0;
ALTER TABLE public.event_outbox ADD COLUMN security_proof_hash bytea;
ALTER TABLE public.event_outbox ADD COLUMN security_proof_through bigint;
ALTER TABLE public.event_outbox ADD COLUMN security_proof_terminal bytea;
ALTER TABLE public.event_outbox ADD CONSTRAINT event_outbox_security_proof CHECK
 (security_proof_seq>=0 AND (security_proof_hash IS NULL OR octet_length(security_proof_hash)=32)
 AND (security_proof_terminal IS NULL OR octet_length(security_proof_terminal)=32)
 AND (security_proof_through IS NULL OR security_proof_through>=security_proof_seq));

-- Fixed aggregate signal for conflicting duplicate wire content. Never returns
-- identifiers or payloads and never blesses an existing node by UUID alone.
-- +goose StatementBegin
CREATE FUNCTION public.security_wire_conflict(eid uuid,wire_hash bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog, pg_temp AS $$
DECLARE o public.event_outbox;
BEGIN
 SELECT * INTO o FROM public.event_outbox WHERE id=eid AND security_change;
 IF NOT FOUND THEN RETURN false; END IF;
 IF NOT public.security_intent_accessible(o.subject,'sign') THEN RAISE EXCEPTION 'security signer capability required' USING ERRCODE='42501'; END IF;
 RETURN wire_hash IS NULL OR wire_hash<>sha256(convert_to(o.payload,'UTF8'));
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.security_wire_conflict(uuid,bytea) FROM PUBLIC;

-- The signer calls this only for newly inserted chain nodes, atomically in the
-- same batch. A later duplicate never initializes or replaces original evidence.
-- +goose StatementBegin
CREATE FUNCTION public.record_security_inclusion(eid uuid,signed_seq bigint,wire_hash bytea)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog, pg_temp AS $$
DECLARE destination text;
BEGIN
 SELECT subject INTO destination FROM public.event_outbox WHERE id=eid AND security_change;
 IF NOT FOUND THEN RETURN; END IF;
 IF NOT public.security_intent_accessible(destination,'sign') THEN RAISE EXCEPTION 'security signer capability required' USING ERRCODE='42501'; END IF;
 IF wire_hash IS NULL OR octet_length(wire_hash)<>32 OR signed_seq IS NULL OR signed_seq<=0
 OR NOT EXISTS(SELECT 1 FROM public.audit_log_chain WHERE seq=signed_seq AND event_id=eid) THEN
  RAISE EXCEPTION 'invalid security inclusion observation' USING ERRCODE='22023'; END IF;
 UPDATE public.event_outbox SET security_signed_hash=wire_hash,security_signed_seq=signed_seq
 WHERE id=eid AND security_change AND security_signed_hash IS NULL;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.record_security_inclusion(uuid,bigint,bytea) FROM PUBLIC;

-- Only minimal inclusion status escapes this capability. No audit payload is exposed.
-- +goose StatementBegin
CREATE FUNCTION public.inspect_security_change(eid uuid,destination text,expected_leaf bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog, pg_temp AS $$
DECLARE o public.event_outbox; e json; a public.mvp_audit_logs; c public.audit_log_chain;
BEGIN
 IF NOT(public.security_intent_accessible(destination,'publish') OR public.security_intent_accessible(destination,'cleanup')) THEN RAISE EXCEPTION 'security observer capability required' USING ERRCODE='42501'; END IF;
 SELECT * INTO o FROM public.event_outbox WHERE id=eid AND subject=destination AND security_change;
 IF NOT FOUND THEN RETURN 'unavailable'; END IF;
 IF NOT COALESCE(public.valid_security_change_intent(o.id,o.subject,o.payload,o.created_at),false) THEN RETURN 'invalid_envelope'; END IF;
 SELECT * INTO c FROM public.audit_log_chain WHERE event_id=eid;
 IF NOT FOUND THEN RETURN 'inclusion_pending'; END IF;
 SELECT * INTO a FROM public.mvp_audit_logs WHERE seq=c.seq;
 IF NOT FOUND THEN RETURN 'content_conflict'; END IF;
 e:=o.payload::json;
 IF o.security_signed_hash IS NULL THEN RETURN 'inclusion_unproven'; END IF;
 IF o.security_signed_hash<>sha256(convert_to(o.payload,'UTF8')) OR o.security_signed_seq IS DISTINCT FROM c.seq THEN RETURN 'content_conflict'; END IF;
 IF expected_leaf IS NULL OR octet_length(expected_leaf)<>32 OR c.leaf_hash<>expected_leaf
 OR a.actor_id::text IS DISTINCT FROM e->>'actor_id' OR a.actor_spiffe_id IS DISTINCT FROM e->>'actor_spiffe_id'
 OR a.event_type IS DISTINCT FROM e->>'event_type' OR a.action_status IS DISTINCT FROM e->>'action_status'
 OR a.client_ip IS DISTINCT FROM e->>'client_ip' OR a.user_agent IS DISTINCT FROM e->>'user_agent'
 OR a.payload IS DISTINCT FROM e->>'payload' OR a.timestamp IS DISTINCT FROM o.created_at THEN RETURN 'content_conflict'; END IF;
 RETURN 'signer_included';
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.inspect_security_change(uuid,text,bytea) FROM PUBLIC;

-- Full linkage is proved in bounded pages. Each stored anchor is advanced only
-- by this function, never by a caller-provided hash/sequence. No signed row is edited.
-- Lock order: ledger coordination, sorted accounts, outbox row, audit coordination.
-- +goose StatementBegin
CREATE FUNCTION public.cleanup_security_change(eid uuid,destination text,expected_leaf bytea,proof_limit integer)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog, pg_temp SET lock_timeout='2s' SET statement_timeout='15s' AS $$
DECLARE o public.event_outbox; e json; affected uuid; actor uuid; account uuid; fence bigint;
 h public.audit_log_head; terminal bigint; previous bytea; node record; seen integer:=0; state text;
BEGIN
 IF NOT public.security_intent_accessible(destination,'cleanup') THEN RAISE EXCEPTION 'security cleanup capability required' USING ERRCODE='42501'; END IF;
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'security cleanup requires read committed' USING ERRCODE='22023'; END IF;
 IF proof_limit IS NULL OR proof_limit NOT BETWEEN 1 AND 1000 THEN RAISE EXCEPTION 'invalid security proof bound' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(5200002::bigint);
 SELECT * INTO o FROM public.event_outbox WHERE id=eid AND subject=destination AND security_change;
 IF NOT FOUND THEN RETURN 'unavailable'; END IF;
 IF NOT COALESCE(public.valid_security_change_intent(o.id,o.subject,o.payload,o.created_at),false) THEN RETURN 'invalid_envelope'; END IF;
 e:=o.payload::json; affected:=(e->>'subject_id')::uuid; actor:=(e->>'actor_id')::uuid;
 FOR account IN SELECT DISTINCT x FROM unnest(ARRAY[affected,actor]) x ORDER BY x LOOP
  fence := -(('x'||substr(encode(sha256(convert_to('identity:account-lock:v1:','UTF8')||uuid_send(account)),'hex'),1,16))::bit(64)::bigint & 9223372036854775807)-1;
  PERFORM pg_advisory_xact_lock(fence);
 END LOOP;
 -- Separate post-wait statement, shared with hold/purge decisions.
 IF EXISTS(SELECT 1 FROM public.legal_holds WHERE account_ref IN(affected,actor) AND is_active) THEN RETURN 'held'; END IF;
 SELECT * INTO o FROM public.event_outbox WHERE id=eid AND subject=destination AND security_change FOR UPDATE;
 IF NOT FOUND THEN RETURN 'unavailable'; END IF;
 PERFORM pg_advisory_xact_lock(5200004::bigint);
 state:=public.inspect_security_change(eid,destination,expected_leaf);
 IF state<>'signer_included' THEN RETURN state; END IF;
 SELECT * INTO STRICT h FROM public.audit_log_head WHERE singleton;
 SELECT COALESCE(max(seq),0) INTO terminal FROM public.audit_log_chain;
 IF h.seq<>terminal OR (h.seq>0 AND NOT EXISTS(SELECT 1 FROM public.audit_log_chain WHERE seq=h.seq AND chain_hash=h.chain_hash)) THEN RETURN 'proof_unavailable'; END IF;
 IF o.security_proof_through IS NULL THEN
  o.security_proof_through:=h.seq; o.security_proof_terminal:=h.chain_hash;
  o.security_proof_hash:=decode('5c358544585235f7ae29b4a8370d5541ddd6bd40c81321fc92bbb54b31887ebb','hex');
 END IF;
 IF h.seq<o.security_proof_through OR o.security_proof_hash IS NULL
 OR NOT EXISTS(SELECT 1 FROM public.audit_log_chain WHERE seq=o.security_proof_through AND chain_hash=o.security_proof_terminal) THEN RETURN 'proof_unavailable'; END IF;
 previous:=o.security_proof_hash;
 FOR node IN SELECT seq,leaf_hash,chain_hash FROM public.audit_log_chain
 WHERE seq>o.security_proof_seq AND seq<=o.security_proof_through ORDER BY seq LIMIT proof_limit LOOP
  IF node.chain_hash<>sha256(convert_to('hatef.audit.chain.v2','UTF8')||'\x00'::bytea||previous||node.leaf_hash) THEN RETURN 'proof_unavailable'; END IF;
  previous:=node.chain_hash; o.security_proof_seq:=node.seq; seen:=seen+1;
 END LOOP;
 IF o.security_proof_seq=o.security_proof_through THEN
  IF previous<>o.security_proof_terminal THEN RETURN 'proof_unavailable'; END IF;
  DELETE FROM public.event_outbox WHERE id=eid AND subject=destination AND security_change;
  RETURN 'verified_removed';
 END IF;
 IF seen=0 THEN RETURN 'proof_unavailable'; END IF;
 UPDATE public.event_outbox SET security_proof_seq=o.security_proof_seq,security_proof_hash=previous,
 security_proof_through=o.security_proof_through,security_proof_terminal=o.security_proof_terminal
 WHERE id=eid AND subject=destination AND security_change;
 RETURN 'proof_pending';
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.cleanup_security_change(uuid,text,bytea,integer) FROM PUBLIC;

-- Cleanup candidates are read without row locks: cleanup takes ledger/account
-- locks before locking a selected outbox row. Publisher claims need no account locks.
-- +goose StatementBegin
CREATE FUNCTION public.list_security_copies(destination text,batch_size integer)
RETURNS SETOF public.event_outbox LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog, pg_temp AS $$
BEGIN
 IF NOT public.security_intent_accessible(destination,'cleanup') THEN RAISE EXCEPTION 'security cleanup capability required' USING ERRCODE='42501'; END IF;
 IF batch_size IS NULL OR batch_size NOT BETWEEN 1 AND 200 THEN RAISE EXCEPTION 'invalid bounded security inventory' USING ERRCODE='22023'; END IF;
 RETURN QUERY SELECT o.* FROM public.event_outbox o WHERE o.security_change AND o.subject=destination
 AND (o.published_at IS NOT NULL OR o.last_error IN ('signer_included','held','proof_pending') OR o.security_proof_through IS NOT NULL) AND o.next_attempt_at<=clock_timestamp()
 ORDER BY o.next_attempt_at,o.created_at,o.id LIMIT batch_size;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.list_security_copies(text,integer) FROM PUBLIC;
-- +goose StatementBegin
CREATE FUNCTION public.defer_security_cleanup(eid uuid,destination text,state text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog, pg_temp AS $$
DECLARE n integer;
BEGIN
 IF NOT public.security_intent_accessible(destination,'cleanup') THEN RAISE EXCEPTION 'security cleanup capability required' USING ERRCODE='42501'; END IF;
 IF state IS NULL OR state NOT IN ('held','proof_pending','proof_unavailable','inclusion_pending','invalid_envelope','content_conflict','unavailable','inclusion_unproven') THEN RAISE EXCEPTION 'invalid security cleanup state' USING ERRCODE='22023'; END IF;
 UPDATE public.event_outbox SET next_attempt_at=clock_timestamp()+interval '30 seconds',last_error=state
 WHERE id=eid AND subject=destination AND security_change;
 GET DIAGNOSTICS n=ROW_COUNT; RETURN n=1;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.defer_security_cleanup(uuid,text,text) FROM PUBLIC;
-- +goose StatementBegin
CREATE FUNCTION public.security_change_backlog(destination text)
RETURNS TABLE(pending bigint,broker_accepted bigint,publication_failed bigint,reconciliation_failed bigint,observed_included bigint,poisoned bigint,conflicting bigint,observed_held bigint,
 proof_pending bigint,oldest_pending timestamptz,oldest_accepted timestamptz,table_bytes bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog, pg_temp SET statement_timeout='2s' AS $$
BEGIN
 IF NOT(public.security_intent_accessible(destination,'publish') OR public.security_intent_accessible(destination,'cleanup')) THEN RAISE EXCEPTION 'security observer capability required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT count(*),count(*) FILTER(WHERE o.published_at IS NOT NULL),
 count(*) FILTER(WHERE o.last_error='publish_unacknowledged'),count(*) FILTER(WHERE o.last_error IN ('content_conflict','inclusion_unproven','proof_unavailable')),
 count(*) FILTER(WHERE o.security_signed_hash=sha256(convert_to(o.payload,'UTF8'))),count(*) FILTER(WHERE o.last_error='invalid_envelope'),count(*) FILTER(WHERE o.last_error='content_conflict'),
 count(*) FILTER(WHERE o.last_error='held'),count(*) FILTER(WHERE o.last_error='proof_pending'),
 min(o.created_at) FILTER(WHERE o.published_at IS NULL),min(o.created_at) FILTER(WHERE o.published_at IS NOT NULL AND o.security_signed_hash IS DISTINCT FROM sha256(convert_to(o.payload,'UTF8'))),
 pg_total_relation_size('public.event_outbox'::regclass)
 FROM public.event_outbox o WHERE o.security_change AND o.subject=destination;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.security_change_backlog(text) FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION public.security_enqueue_ready(destination text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog, pg_temp AS $$
 SELECT public.security_intent_accessible(destination,'enqueue')
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.event_outbox'::regclass
 AND tgname='security_change_outbox_guard' AND tgenabled IN ('O','A') AND tgtype=31
 AND tgfoid='public.security_change_outbox_guard()'::regprocedure);
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION public.security_enqueue_ready(text) FROM PUBLIC;

-- No runtime capabilities are granted here. Provision separate API/publisher/
-- cleanup logins explicitly; probes reject ownership and inherited broad grants.
-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN RAISE EXCEPTION 'security intent migration is forward-only'; END $$;
-- +goose StatementEnd
