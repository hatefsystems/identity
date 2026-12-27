-- Apply only to the separate checked admin login on an owned test primary.
GRANT USAGE ON SCHEMA public, session_auth, privileged_auth TO :"admin_login";
GRANT SELECT ON public.users, public.user_roles, public.role_permissions,
    public.contact_verification_evidence, public.legal_governance_policies,
    public.legal_governance_baseline, session_auth.policy,
    public.mvp_audit_logs, public.audit_log_chain, public.audit_log_head,
    public.security_event_ledger, public.security_ledger_chain,
    public.security_ledger_head, public.security_ledger_erasures TO :"admin_login";
GRANT UPDATE (status, auth_version, updated_at, lifecycle_revision) ON public.users TO :"admin_login";
GRANT USAGE ON SEQUENCE public.account_auth_epoch_seq TO :"admin_login";
GRANT INSERT (id,subject,payload,created_at,next_attempt_at,admin_action,lifecycle_user_id,lifecycle_revision) ON public.event_outbox TO :"admin_login";
GRANT INSERT ON public.admin_action_contexts TO :"admin_login";
GRANT SELECT,
    INSERT (id,account_ref,applied_by,review_at,request_kind,idempotency_key,details_encrypted),
    UPDATE (is_active,released_at,released_by) ON public.legal_holds TO :"admin_login";
GRANT SELECT, INSERT,
    UPDATE (status,version,content_revision,proposal_revision,decision,closed_at,next_review_at,expires_at,reviewed_revision,response_content_revision,approved_proposal_revision,content_event,response_event,preparer,preparer_auth_version,approver,approver_auth_version)
    ON public.legal_cases TO :"admin_login";
GRANT SELECT, INSERT, UPDATE (current) ON public.legal_case_subjects, public.legal_case_holds TO :"admin_login";
GRANT SELECT, INSERT, UPDATE (version,next_review_at) ON public.legal_hold_reviews TO :"admin_login";
GRANT SELECT, INSERT ON public.legal_workflow_events, public.legal_workflow_replays TO :"admin_login";
GRANT SELECT, INSERT ON public.legal_transparency_coverage, public.legal_transparency_replays TO :"admin_login";
GRANT SELECT, INSERT, UPDATE (data_version) ON public.legal_transparency_years TO :"admin_login";
GRANT SELECT, INSERT, UPDATE ON public.legal_transparency_months TO :"admin_login";
GRANT SELECT, INSERT,
    UPDATE (version,status,approved_by,approved_auth_version,approved_at,downloaded_at)
    ON public.legal_transparency_reports TO :"admin_login";
GRANT EXECUTE ON FUNCTION public.legal_transparency_lock_year(integer),
    public.legal_transparency_count(timestamptz,text) TO :"admin_login";
GRANT EXECUTE ON FUNCTION session_auth.lock_active_repair_v1(uuid) TO :"admin_login";
GRANT EXECUTE ON FUNCTION privileged_auth.fresh_parent_v1(uuid,uuid,bytea,bytea),
    privileged_auth.consume_action_assertion_v1(uuid,uuid,uuid,bytea,bytea,text,uuid) TO :"admin_login";
