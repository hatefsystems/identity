-- Apply with psql as the deployment migrator after migration 29. Supply
-- api_role and cleanup_role as distinct, existing, restricted LOGIN roles.
BEGIN;
GRANT USAGE ON SCHEMA public, session_auth TO :"api_role";
GRANT USAGE ON SCHEMA session_auth TO :"cleanup_role";
GRANT EXECUTE ON FUNCTION session_auth.purge_expired(integer) TO :"cleanup_role";
GRANT EXECUTE ON FUNCTION session_auth.capture_discoverable_epoch(), session_auth.lock_active_repair_v1(uuid) TO :"api_role";
GRANT EXECUTE ON FUNCTION public.enqueue_security_change(uuid,text,text,timestamptz) TO :"api_role";
GRANT EXECUTE ON FUNCTION public.security_enqueue_ready(text) TO :"api_role";
-- Bind the exact ordinary audit subject separately using security_intent_enqueue.sql.
GRANT SELECT, UPDATE (id) ON public.users TO :"api_role";
GRANT SELECT, UPDATE (sign_count, last_used_at) ON public.webauthn_credentials TO :"api_role";
GRANT SELECT ON public.user_roles TO :"api_role";
GRANT SELECT ON public.contact_verification_evidence TO :"api_role";
GRANT SELECT ON public.username_policy_artifacts TO :"api_role";
GRANT SELECT ON public.username_lookup_keys TO :"api_role";
GRANT SELECT, UPDATE (guard) ON public.username_active_policy TO :"api_role";
GRANT SELECT ON session_auth.policy TO :"api_role";
GRANT SELECT ON session_auth.factor_generation TO :"api_role";
GRANT SELECT, UPDATE (reset_attempt, reset_sid) ON session_auth.repair_barrier TO :"api_role";
GRANT SELECT, INSERT (attempt_id, request_hash, challenge_hash, flow, account, version, begin_epoch, policy_revision, key, binding, opened, deadline), UPDATE (account, version, reserved, state) ON session_auth.attempt TO :"api_role";
GRANT SELECT, INSERT (attempt_id, account, version, policy_revision, category, key, method, credential_ref, credential_generation, uv, verified, requires_mfa) ON session_auth.primary_evidence TO :"api_role";
GRANT SELECT, INSERT (attempt_id, account, handle_hash, issued, expires), UPDATE (attempts, claim, state, ended) ON session_auth.preauth TO :"api_role";
GRANT SELECT, INSERT (attempt_id, account, mechanism, factor_generation, step, factor_at, completed, claim) ON session_auth.completion TO :"api_role";
GRANT SELECT, INSERT (sid, cookie_hash, attempt_id, account, issued, last_seen, idle_until, absolute_until, ip, user_agent), UPDATE (last_seen, idle_until, revoked) ON session_auth.browser_session TO :"api_role";
GRANT SELECT, INSERT (nonce_hash, realm, key, expires), UPDATE (spent) ON session_auth.nonce TO :"api_role";
GRANT SELECT, INSERT (realm, key, jti_hash, accepted, valid_through) ON session_auth.proof_use TO :"api_role";
GRANT SELECT, INSERT (account, key_version, code_tag, charged, protected_until), UPDATE (charged, protected_until) ON session_auth.code_burn TO :"api_role";
GRANT SELECT, INSERT (account, generation, step, accepted, valid_through, purpose, source_id) ON session_auth.accepted_step TO :"api_role";
GRANT SELECT, INSERT (charge_id, budget, scope_hash, charged, expires) ON session_auth.admission_charge TO :"api_role";
COMMIT;
