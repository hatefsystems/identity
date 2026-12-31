-- T22A disposable ordinary action login only, after session.sql. Do not
-- apply to the login-only, cleanup, privileged or administrative logins.
BEGIN;
GRANT SELECT ON public.contact_associations TO :"api_role";
GRANT EXECUTE ON FUNCTION public.record_maintenance_contact_v1(uuid,text,timestamptz) TO :"api_role";
GRANT UPDATE (password_hash, auth_version, updated_at, is_mfa_enabled, mfa_totp_secret_encrypted, webauthn_user_handle, email, phone_encrypted, phone_blind_index, lifecycle_revision) ON public.users TO :"api_role";
GRANT INSERT (id, user_id, public_key, attestation_type, sign_count, user_present, user_verified, backup_eligible, backup_state, aaguid, name),
    UPDATE (name), DELETE ON public.webauthn_credentials TO :"api_role";
GRANT INSERT (account, generation, enabled), UPDATE (generation, enabled) ON session_auth.factor_generation TO :"api_role";
GRANT SELECT, INSERT (user_id, session_id, purpose, secret_encrypted, expires_at, auth_version, jkt,
    authorization_method, channel, contact_binding, sql_authority), UPDATE (failed_attempts), DELETE ON public.mfa_totp_enrollments TO :"api_role";
GRANT INSERT (user_id, channel, evidence_encrypted), UPDATE (evidence_encrypted), DELETE ON public.contact_verification_evidence TO :"api_role";
GRANT SELECT, INSERT (domain, digest, binding, verifier, lock_tag, lockout_ms, deadline, max_attempts), UPDATE (state, attempts, claim) ON session_auth.contact_code TO :"api_role";
GRANT SELECT, INSERT (proof_digest, user_id, session_id, jkt, auth_version, action, channel, contact_binding, expires_at), DELETE
    ON public.account_deletion_action_proofs, public.password_change_action_proofs, public.first_passkey_enrollment_action_proofs, public.mfa_enrollment_action_proofs TO :"api_role";
GRANT SELECT, INSERT (digest, user_id, session_id, dpop_jkt, auth_version, action, target, channel, contact_mac, expires_at), DELETE ON public.contact_management_action_proofs TO :"api_role";
GRANT SELECT, INSERT (digest, user_id, session_id, dpop_jkt, auth_version, target, authorization_method, authorization_expires_at, channel, contact_mac, original_state_digest, destination_encrypted, expires_at, sql_authority), DELETE ON public.contact_change_attempts TO :"api_role";
GRANT INSERT (id, subject, payload, created_at, next_attempt_at, lifecycle_user_id, lifecycle_revision) ON public.event_outbox TO :"api_role";
GRANT USAGE ON SEQUENCE public.account_auth_epoch_seq TO :"api_role";
GRANT USAGE ON TYPE public.security_notice_channel TO :"api_role";
GRANT EXECUTE ON FUNCTION public.security_notice_policy_v1(integer), public.security_notice_routes_v1(integer),
    public.record_security_notice_v1(uuid,text,text,timestamptz,uuid,integer,text,public.security_notice_channel,uuid,text,bytea,bytea,text) TO :"api_role";
COMMIT;
