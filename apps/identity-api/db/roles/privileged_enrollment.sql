-- Install only on owned disposable services. The launcher binds the
-- operator and independent witness through different physical role logins.
-- Variables are role identifiers, never values supplied by a request.
GRANT USAGE ON SCHEMA privileged_auth TO :"ceremony_login", :"operator_login", :"verifier_login";
GRANT EXECUTE ON FUNCTION privileged_auth.lock_enrollment_contact_v1(uuid,text,bigint),
    privileged_auth.authorize_enrollment_v1(uuid,uuid,text,bigint,text,bytea,bytea),
    privileged_auth.prepare_role_admission_v1(uuid,uuid,uuid,text) TO :"operator_login";
GRANT EXECUTE ON FUNCTION privileged_auth.approve_enrollment_v1(uuid,uuid,uuid,uuid,uuid,uuid[],uuid,uuid,uuid,uuid[])
    TO :"verifier_login";
GRANT EXECUTE ON FUNCTION privileged_auth.redeem_enrollment_v1(uuid,uuid,bytea,bytea),
    privileged_auth.begin_enrollment_attempt_v1(uuid,uuid,bytea,smallint,text,bytea),
    privileged_auth.reserve_enrollment_attempt_v1(uuid,uuid,bytea,bytea,text,uuid),
    privileged_auth.stage_enrollment_device_v1(uuid,uuid,bytea,uuid,timestamptz,uuid,bytea,bytea,
        bytea,uuid,uuid,text,bytea,bytea,numeric,bigint,bytea,timestamptz,bigint),
    privileged_auth.stage_enrollment_assertion_v1(uuid,uuid,bytea,uuid,timestamptz,bytea,bytea,bigint)
    TO :"ceremony_login";

-- Apply these only to the checked CP02 runtime login of the disposable
-- installation, in addition to its existing session capability contract.
GRANT USAGE ON SCHEMA privileged_auth TO :"session_login";
GRANT EXECUTE ON FUNCTION privileged_auth.begin_login_v1(uuid,uuid,uuid,bytea,bytea,bytea),
    privileged_auth.reserve_login_v1(uuid,uuid,bytea,bytea,uuid),
    privileged_auth.record_login_assertion_v1(uuid,uuid,uuid,bytea,bytea,timestamptz,bytea,bytea,bigint),
    privileged_auth.check_login_evidence_v1(uuid,uuid,timestamptz,bytea)
    TO :"session_login";

GRANT EXECUTE ON FUNCTION privileged_auth.approve_replacement_v1(uuid,uuid,uuid,uuid,uuid,uuid[]) TO :"verifier_login";
GRANT EXECUTE ON FUNCTION privileged_auth.begin_replacement_v1(uuid,uuid,uuid,bytea,bytea),
    privileged_auth.commit_replacement_v1(uuid,uuid,bytea), privileged_auth.confirm_replacement_v1(uuid,uuid,bytea)
    TO :"ceremony_login";
GRANT EXECUTE ON FUNCTION privileged_auth.begin_reauthentication_v1(uuid,uuid,uuid,bytea,bytea,bytea),
    privileged_auth.reserve_reauthentication_v1(uuid,uuid,uuid,bytea,bytea,bytea,uuid),
    privileged_auth.complete_reauthentication_v1(uuid,uuid,uuid,bytea,bytea,uuid,timestamptz,bytea,bytea,bigint),
    privileged_auth.fresh_parent_v1(uuid,uuid,bytea,bytea) TO :"session_login";

GRANT EXECUTE ON FUNCTION privileged_auth.begin_action_assertion_v1(uuid,uuid,uuid,bytea,bytea,bytea,text,uuid),
    privileged_auth.reserve_action_assertion_v1(uuid,uuid,uuid,bytea,bytea,bytea,uuid,text,uuid),
    privileged_auth.complete_action_assertion_v1(uuid,uuid,uuid,bytea,bytea,uuid,timestamptz,bytea,bytea,bigint,text,uuid) TO :"session_login";
