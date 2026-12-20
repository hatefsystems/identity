-- T22A disposable ordinary action login only, after session.sql. Do not
-- apply to the login-only, cleanup, privileged or administrative logins.
BEGIN;
GRANT UPDATE (password_hash, auth_version, updated_at) ON public.users TO :"api_role";
GRANT UPDATE (name), DELETE ON public.webauthn_credentials TO :"api_role";
GRANT USAGE ON SEQUENCE public.account_auth_epoch_seq TO :"api_role";
COMMIT;
