-- Apply only to the separate checked admin login on an owned test primary.
GRANT USAGE ON SCHEMA public, session_auth, privileged_auth TO :"admin_login";
GRANT SELECT ON public.users, public.user_roles, public.role_permissions,
    public.contact_verification_evidence, public.legal_governance_policies,
    public.legal_governance_baseline, session_auth.policy TO :"admin_login";
GRANT UPDATE (status, auth_version, updated_at, lifecycle_revision) ON public.users TO :"admin_login";
GRANT USAGE ON SEQUENCE public.account_auth_epoch_seq TO :"admin_login";
GRANT INSERT (id,subject,payload,created_at,next_attempt_at,admin_action,lifecycle_user_id,lifecycle_revision) ON public.event_outbox TO :"admin_login";
GRANT INSERT ON public.admin_action_contexts TO :"admin_login";
GRANT EXECUTE ON FUNCTION privileged_auth.fresh_parent_v1(uuid,uuid,bytea,bytea),
    privileged_auth.consume_action_assertion_v1(uuid,uuid,uuid,bytea,bytea,text,uuid) TO :"admin_login";
