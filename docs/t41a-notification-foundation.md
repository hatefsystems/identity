# T41A Verified-Destination Notification Foundation

**Decision package `T41A-DP1` for [draft PR #23](https://github.com/hatefsystems/identity/pull/23).**
The owner approved the architecture direction only. All policy choices, template
bytes, schema definitions, credentials and external tests below remain proposals
unless explicitly approved by decision ID. This document does not authorize an
implementation, migration, processor, test send or production activation.

## Approved Direction

PostgreSQL owns committed intent and delivery state. Use the existing SQL polling
pattern and add no notification JetStream lane. Leave audit and lifecycle streams
unchanged. Write encrypted Class A intent in the deciding transaction; submit
outside it with scoped keys and database capabilities, an immutable snapshot and
a fenced marker. Distinguish `queued`, `submitting`, `accepted`, `delivered`,
`failed`, `unknown` and `suppressed`. Never automatically resubmit, reroute or
regenerate a token after uncertainty. Preserve deletion v1/v2 readers and queued
bytes. The [original assessment](https://github.com/hatefsystems/identity/blob/553b6d98929e2c4d579985e35b0517c4a1503680/docs/t41a-notification-foundation.md)
remains historical; it is not repeated here.

## Baseline and Dependencies

`origin/main` is `deff0fea1290960fb502e215d4952f6de6a609c1`. Its
[push run 48261650529](https://github.com/hatefsystems/identity/actions/runs/48261650529)
was cancelled. The check annotation attributes it to a user cancellation; it
does not establish a motive. Integration and race cells were cancelled before
the three `always()` downstream inventories failed their prerequisite checks
(`test 'cancelled' = success`) before running their validators. This is not
evidence of a failed security assertion. Publication did not run. The
[last green main push](https://github.com/hatefsystems/identity/actions/runs/48172707366) and the
[previous PR #23 run](https://github.com/hatefsystems/identity/actions/runs/48265588249)
covered the same runtime, schema, test and workflow files, but neither is a
passing run on this exact main SHA. One [validation-only `workflow_dispatch`](https://github.com/hatefsystems/identity/actions/runs/48272433041)
targets the exact SHA, with release publication disabled by the existing trigger
guard. The [PR](https://github.com/hatefsystems/identity/pull/23) records the
baseline result and the separate automatic run for the package; do not rerun the
cancelled push or duplicate the PR trigger.

[T40B](../.github/tasks/registration-single-contract-tasks.md#t40b), the technical
[T13](optional-email-readers.md) contract, [T14](data-architecture.md#current-contact-evidence-t14),
[T19A](security-testing-and-readiness.md#t19a-durable-contact-admission) and
[T41B](t41b-audit-attribution.md#t41b-c01-closeout-2026-12-09) retain their recorded
scope. This package preserves [SEC05/08/10/11/12/14/15](authentication-and-recovery-policy.md#stable-invariants)
and the [T41A dependency and acceptance contract](../.github/tasks/registration-single-contract-tasks.md#t41a).

## Event and Recipient Coverage

**Proposed rules (`DP-01`, `DP-02`).** Source tuples below are exact
[`security.change.*` event facts](api-design.md#security-event-obligations-t40b),
with the prefix omitted in the table. Use the committing event UUID and affected
human `subject_id`, never the actor, issuer, operator or a request-supplied address.
The [T41B producer inventory](t41b-audit-attribution.md#coverage-matrix) distinguishes
existing facts from reserved writers. There are 35 valid reserved source tuples;
29 map to draft templates subject to their operation gates. A broker copy cannot
invoke any writer.

| Rule       | Snapshot and Priority                                                                                                                                                                                                                                                        | Definitive No-Recipient Result                                                                                                                                                                          |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `P`        | From post-change state under the account lock: verified primary email, then verified primary mobile. Consider only routes admitted for that locale and destination class (including EAI or approved mobile coverage); never consult live provider health to change priority. | Commit one Class A `suppressed` intent with `subject_ineligible`, `no_verified_contact`, or `no_admitted_route`, in that precedence order. No contact, payload, locale or provider reference is stored. |
| `C-email`  | For primary email change, select only the primary mobile if its verified association is unchanged from before to after the change and its route is admitted.                                                                                                                 | Same as `P`, but use `no_unchanged_contact` in place of `no_verified_contact`. No fallback to the email being added, proved, replaced or removed.                                                       |
| `C-mobile` | For primary mobile change, select only the primary email if its verified association is unchanged from before to after the change and its route is admitted.                                                                                                                 | Same as `C-email`, with no fallback to the mobile being changed.                                                                                                                                        |
| `X`        | Not admitted. No selection, template, state row or send.                                                                                                                                                                                                                     | Not applicable. Existing out-of-scope behavior is unchanged.                                                                                                                                            |

For all admitted rows there is at most one recipient and no backup eligibility.
Require a live `active` subject without `deleted_at`, canonical primary bytes and
matching authenticated T14 evidence for the account, channel, destination,
accepted proof method and original timestamp. Exact supported T14 v1 may prove
ownership but not initial-registration origin or recovery eligibility. `NULL` is
absence, not a placeholder or an empty email digest. A configured backup, a
provider acknowledgement, or a proved but replaced association is not eligible.
Contact rules compare both pre- and post-change association/proof snapshots;
pre-change evidence is never itself a destination authorization. The proposal
sets no recovery cooldown, exception or last-eligible rule; T27/T27A still own
those decisions and protections.

An absent association/evidence row establishes no verified contact. A definitive
unsupported route under a fully configured approved policy can establish no
admitted route. A database, decryption, policy-read or encryption error, a
corrupted or mismatched evidence envelope, an unknown required route config,
or failure to store mandatory intent is **not** a no-recipient result: refuse
the notice and abort the deciding transaction. Never refund a separately durable
T19A charge or replay after unknown commit. A provider outage after a route was
admitted does not alter the original selection. Missing program-level approvals
or enabled-reader evidence keeps the writer gated, not enabled in suppression mode.

| Exact Source Tuple                                                                                                                                                        | Notice Kind              | Rule       | Admission Boundary                                                                                                                                                    |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------ | ---------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `password`, `added`                                                                                                                                                       | `password_added`         | `P`        | Real password mutation.                                                                                                                                               |
| `password`, `changed`                                                                                                                                                     | `password_changed`       | `P`        | Real password mutation, not verification or an equivalent no-op.                                                                                                      |
| `password`, `removed`                                                                                                                                                     | `password_removed`       | `P`        | Real removal.                                                                                                                                                         |
| `passkey`, `added`                                                                                                                                                        | `passkey_added`          | `P`        | Real addition to an existing account, not birth or ceremony start.                                                                                                    |
| `passkey`, `removed`                                                                                                                                                      | `passkey_removed`        | `P`        | Real removal.                                                                                                                                                         |
| `totp`, `enabled`                                                                                                                                                         | `totp_enabled`           | `P`        | Committed MFA activation.                                                                                                                                             |
| `totp`, `replaced`                                                                                                                                                        | `totp_replaced`          | `P`        | Reserved ordinary replacement; never a companion to `arc/repaired`.                                                                                                   |
| `totp`, `disabled`                                                                                                                                                        | `totp_disabled`          | `P`        | Committed deactivation.                                                                                                                                               |
| `contact`, `email`, `added`                                                                                                                                               | `email_added`            | `C-email`  | Association fact owns the alert.                                                                                                                                      |
| `contact`, `email`, `replaced`                                                                                                                                            | `email_replaced`         | `C-email`  | Association fact owns the alert.                                                                                                                                      |
| `contact`, `email`, `removed`                                                                                                                                             | `email_removed`          | `C-email`  | Only if independently authorized by existing rules; T27 stays enforced.                                                                                               |
| `contact`, `email`, `verified`                                                                                                                                            | `email_verified`         | `C-email`  | Newly established standalone verification on an existing association; exclude birth, co-produced verification and same-proof reverification.                          |
| `contact`, `mobile`, `added`                                                                                                                                              | `mobile_added`           | `C-mobile` | Association fact owns the alert.                                                                                                                                      |
| `contact`, `mobile`, `replaced`                                                                                                                                           | `mobile_replaced`        | `C-mobile` | Association fact owns the alert.                                                                                                                                      |
| `contact`, `mobile`, `removed`                                                                                                                                            | `mobile_removed`         | `C-mobile` | Only if independently authorized.                                                                                                                                     |
| `contact`, `mobile`, `verified`                                                                                                                                           | `mobile_verified`        | `C-mobile` | Same standalone verification rule as for email.                                                                                                                       |
| `contact`, `email` or `mobile`, `cooldown_started` or `cooldown_cleared`                                                                                                  | None                     | `X`        | Reserved T27A eligibility facts; no duplicate contact alert, no passive-expiry alert.                                                                                 |
| `role`, `granted`                                                                                                                                                         | `role_granted`           | `P`        | Effective membership grant in the T17 deciding operation, not legacy audit replay.                                                                                    |
| `role`, `revoked`                                                                                                                                                         | `role_revoked`           | `P`        | Effective membership revoke in the T17 deciding operation, not a no-op.                                                                                               |
| `authority`, `issued` or `revoked`                                                                                                                                        | None                     | `X`        | This tuple does not distinguish routine login/logout from targeted intervention. No alert for either operation by default.                                            |
| `code_family`, `mfa_backup`, `issued`                                                                                                                                     | `mfa_backup_issued`      | `P`        | Reserved T28 committed generation.                                                                                                                                    |
| `code_family`, `mfa_backup`, `regenerated`                                                                                                                                | `mfa_backup_regenerated` | `P`        | One notice for the replacement, not an extra retirement notice.                                                                                                       |
| `code_family`, `mfa_backup`, `revoked`                                                                                                                                    | `mfa_backup_revoked`     | `P`        | Standalone genuine revocation.                                                                                                                                        |
| `code_family`, `mfa_backup`, `used`                                                                                                                                       | `mfa_backup_used`        | `P`        | Committed one-use consumption, not routine successful sign-in.                                                                                                        |
| `code_family`, `arc`, `issued`                                                                                                                                            | `arc_issued`             | `P`        | Reserved T28 committed generation.                                                                                                                                    |
| `code_family`, `arc`, `regenerated`                                                                                                                                       | `arc_regenerated`        | `P`        | One notice for the replacement.                                                                                                                                       |
| `code_family`, `arc`, `revoked`                                                                                                                                           | `arc_revoked`            | `P`        | Standalone genuine revocation. `arc/used` is not a family operation.                                                                                                  |
| `arc`, `granted`                                                                                                                                                          | `repair_granted`         | `P`        | Reserved successful bounded repair grant fact, separate from actual repair. Never notify a denied attempt.                                                            |
| `arc`, `repaired`, `password`                                                                                                                                             | `repair_password`        | `P`        | Reserved T29 committed repair and barrier; no companion ordinary factor/retirement alert for the same repair.                                                         |
| `arc`, `repaired`, `passkey`                                                                                                                                              | `repair_passkey`         | `P`        | Same as above.                                                                                                                                                        |
| `arc`, `repaired`, `totp`                                                                                                                                                 | `repair_totp`            | `P`        | Same as above.                                                                                                                                                        |
| Birth `passkey/added` and `contact/{email,mobile}/{added,verified}`; companion verification or factor/role/family consequence of one canonical alert                      | None                     | `X`        | Keep audit events; the originating operation classifies the primary notice purpose. Independently committed genuine facts are distinct; no time-based deduplication.  |
| Lifecycle v1 `identity.user.updated` with `changed_fields=["status"]` and status `pending_deletion` or `active`; `identity.user.deleted` without status or changed fields | None                     | `X`        | Request keeps its existing mailbox-only v1/v2 notice and absence behavior. No new cancellation or purge notice. T30 owns mobile deletion/reclaim; no T41C activation. |
| Other `identity.user.*`, legacy `admin.role.*`/audit actions, refresh, passive expiry, cosmetic/no-op, rejects or unknown tuples                                          | None                     | `X`        | No new writer. A caller passing an invalid tuple to the new recorder fails closed.                                                                                    |

## Bilingual Template Catalog

**Exact draft bytes (`DP-03`), not reviewed translations or provider templates.**
Template ID is `security_notice.<kind>`, revision `1`, for both channels and
exact locales `en` and `fa-IR`. The table gives the complete event sentence;
the following literal composition rules specify the exact body for every row.
No substitution of names, roles, times, factors, addresses, URLs, codes, tokens,
grants, support contacts or instructions to disclose proof. Wording asserts only
the committed change, not a delivery, identity or authorization guarantee.

| Locale  | Email Subject                 | Email Guidance                                                                                             | SMS Prefix         |
| ------- | ----------------------------- | ---------------------------------------------------------------------------------------------------------- | ------------------ |
| `en`    | Hatef Identity security alert | If you did not expect this change, open Hatef Identity directly and review your account security.          | `Hatef Identity: ` |
| `fa-IR` | هشدار امنیتی هاتف آیدنتیتی    | اگر انتظار این تغییر را نداشتید، هاتف آیدنتیتی را مستقیماً باز کنید و وضعیت امنیتی حساب خود را بررسی کنید. | `هاتف: `           |

Email plain text is `sentence + CRLF + CRLF + guidance + CRLF`. The HTML
alternative is exactly `<!doctype html><html lang="LOCALE" dir="DIR"><body><p>SENTENCE</p><p>GUIDANCE</p></body></html>`:
use `ltr` for `en` and `rtl` for `fa-IR`, escaping the two text nodes with
`html/template`; no links, tracking, external assets or dynamic markup. Use
UTF-8 MIME-encoded subjects and quoted-printable alternatives. Freeze the complete
serialized RFC message, including From, Date, deterministic MIME boundary and
Message-ID, plus one canonical SMTP envelope destination, before storing intent.
The result is at most 16 KiB. SMS is `prefix + sentence` with the single ASCII
space shown, no newline, and a proposed engineering ceiling of 70 UTF-16 code
units for **both** locales. This is a local bound, not a carrier segment or price
guarantee. A provider-side template must yield those exact reviewed bytes; no
transliteration, automatic translation, truncation or OTP placeholders are allowed.

Use an already admitted self-service presentation locale only if the affected
subject is the same user and the route owns an explicitly approved locale input.
Otherwise use `en`, including operator/system-originated events. Never use an
operator's locale as the subject's preference. Do not add a header or preference
store here. Unknown values at origin fall back to English; an unsupported stored
locale fails closed. Isolated test fixtures may specify an admitted locale.

| Notice Kind              | `en` Sentence                                  | `fa-IR` Sentence                                |
| ------------------------ | ---------------------------------------------- | ----------------------------------------------- |
| `password_added`         | A password was added to your account.          | گذرواژه‌ای به حساب شما اضافه شد.                |
| `password_changed`       | Your account password was changed.             | گذرواژهٔ حساب شما تغییر کرد.                    |
| `password_removed`       | A password was removed from your account.      | گذرواژه‌ای از حساب شما حذف شد.                  |
| `passkey_added`          | A passkey was added to your account.           | کلید عبوری به حساب شما اضافه شد.                |
| `passkey_removed`        | A passkey was removed from your account.       | کلید عبوری از حساب شما حذف شد.                  |
| `totp_enabled`           | Authenticator app verification was enabled.    | تأیید با برنامهٔ رمزساز فعال شد.                |
| `totp_replaced`          | Your authenticator app was replaced.           | برنامهٔ رمزساز حساب شما جایگزین شد.             |
| `totp_disabled`          | Authenticator app verification was disabled.   | تأیید با برنامهٔ رمزساز غیرفعال شد.             |
| `email_added`            | A primary email was added to your account.     | ایمیل اصلی به حساب شما اضافه شد.                |
| `email_replaced`         | Your primary email was replaced.               | ایمیل اصلی حساب شما جایگزین شد.                 |
| `email_removed`          | Your primary email was removed.                | ایمیل اصلی از حساب شما حذف شد.                  |
| `email_verified`         | Your primary email was verified.               | ایمیل اصلی حساب شما تأیید شد.                   |
| `mobile_added`           | A primary mobile number was added.             | شمارهٔ همراه اصلی به حساب شما اضافه شد.         |
| `mobile_replaced`        | Your primary mobile number was replaced.       | شمارهٔ همراه اصلی حساب شما جایگزین شد.          |
| `mobile_removed`         | Your primary mobile number was removed.        | شمارهٔ همراه اصلی از حساب شما حذف شد.           |
| `mobile_verified`        | Your primary mobile number was verified.       | شمارهٔ همراه اصلی حساب شما تأیید شد.            |
| `role_granted`           | A role was granted on your account.            | نقشی به حساب شما اختصاص یافت.                   |
| `role_revoked`           | A role was revoked on your account.            | نقشی از حساب شما پس گرفته شد.                   |
| `mfa_backup_issued`      | MFA backup codes were issued for your account. | کدهای پشتیبان احراز هویت چندعاملی صادر شدند.    |
| `mfa_backup_regenerated` | Your MFA backup codes were replaced.           | کدهای پشتیبان احراز هویت چندعاملی جایگزین شدند. |
| `mfa_backup_revoked`     | Your MFA backup codes were revoked.            | کدهای پشتیبان احراز هویت چندعاملی لغو شدند.     |
| `mfa_backup_used`        | An MFA backup code was used on your account.   | یک کد پشتیبان احراز هویت چندعاملی استفاده شد.   |
| `arc_issued`             | Account recovery codes were issued.            | کدهای بازیابی حساب صادر شدند.                   |
| `arc_regenerated`        | Your account recovery codes were replaced.     | کدهای بازیابی حساب شما جایگزین شدند.            |
| `arc_revoked`            | Your account recovery codes were revoked.      | کدهای بازیابی حساب شما لغو شدند.                |
| `repair_granted`         | A request to repair your account was approved. | درخواست ترمیم حساب شما تأیید شد.                |
| `repair_password`        | Account repair replaced your password.         | گذرواژهٔ شما در فرایند ترمیم حساب جایگزین شد.   |
| `repair_passkey`         | Account repair updated a passkey.              | یک کلید عبور در فرایند ترمیم حساب تغییر کرد.    |
| `repair_totp`            | Account repair replaced an authenticator app.  | برنامهٔ رمزساز در فرایند ترمیم حساب جایگزین شد. |

No selected SMS route or delivery test is authorized by these texts. Independent
Persian security/legal review of text, mixed-direction rendering, screen preview
and message meaning is required before approval of the `fa-IR` catalog.

## Providers and Evidence

**Existing SMTP configuration only (`DP-04`).** This inventory is derived from
checked-in code, not deployed environment values. The approved relay, sender
domain, scope and processor terms are not known.

| Existing Configuration                                                                             | Checked-In Requirements and Defaults                                                                                                                                                                                                                                                               |
| -------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DELETION_SMTP_HOST`, `DELETION_SMTP_USERNAME`, `DELETION_SMTP_PASSWORD`, `DELETION_SMTP_FROM`     | Required in the deletion-notifier process. The API does not need the deletion relay secret for queue writes.                                                                                                                                                                                       |
| `DELETION_SMTP_TLS_MODE`, `DELETION_SMTP_PORT`, `DELETION_SMTP_TIMEOUT`, `DELETION_SMTP_CA_BUNDLE` | Mode defaults to `starttls` (587); verified implicit TLS is also supported (465). Port `1..65535`; timeout defaults to `15s` and is bounded `1ms..1m`. Optional private CA bundle replaces the system trust pool for the configured connection, maximum 1 MiB. No plaintext or certificate bypass. |
| `DELETION_SMTP_PUBLIC_ORIGIN`, `DELETION_NOTIFIER_DATABASE_URL`                                    | Canonical HTTPS origin for existing recovery links (must equal the configured/canonical `PORTAL_ORIGIN`) and a separate delivery DB connection with no `DATABASE_URL` fallback. Worker startup validates configuration and SQL connectivity, not provider or recipient receipt.                    |
| `REGISTRATION_SMTP_{HOST,PORT,TLS_MODE,USERNAME,PASSWORD,FROM,PUBLIC_ORIGIN,TIMEOUT,CA_BUNDLE}`    | Separate registration-link profile. Go requires explicit mode/port; registration Compose supplies its mode default. Defaults/bounds for the send timeout are 5s and `1ms..5s`. Not a deletion or alert configuration.                                                                              |
| `LOGIN_SMTP_{HOST,PORT,TLS_MODE,USERNAME,PASSWORD,FROM,CA_BUNDLE}`                                 | Separate purpose-bound contact-code profile with fixed 5s timeout and no public-origin input. Existing registration/proof checks can negotiate and authenticate without sending.                                                                                                                   |
| `DELETION_NOTIFIER_LEASE_DURATION`, `DELETION_NOTIFIER_RETRY_BASE`, `DELETION_NOTIFIER_RETRY_MAX`  | Legacy bounds: default `1m` (`1s..5m` and at least SMTP timeout plus 5s), `30s` (`1s..1h`), and `1h` (`1s..24h` and at least the base). These backoff settings do not authorize T41A retries after a submission marker.                                                                            |

Sources: [deletion configuration](../apps/identity-api/internal/config/deletion_notifier.go),
[deletion worker startup](../apps/identity-api/cmd/deletion-notifier/main.go),
[registration configuration](../apps/identity-api/internal/config/registration.go),
[proof configuration](../apps/identity-api/internal/config/action_proofs.go), and
[shared transport](../apps/identity-api/internal/smtptransport/transport.go).
The recommendation is a dedicated credential/profile on the **approved existing
relay**, bound only to its sender/route and SMTP worker. No copying secrets from
registration or deletion processes, no accessing current values, and no new
public origin for link-free alerts. Require verified TLS 1.2+, AUTH PLAIN only
inside TLS, and SMTPUTF8 after the post-TLS EHLO before AUTH or submission when
the mailbox requires it. Denial is preferable to rewriting an EAI address.
Use the existing host syntax (canonical IP or ASCII DNS), one bare ASCII sender
mailbox (at most 254 bytes), validated credential syntax and bounded PEM parsing.

**SMS.ir notice assessment (`DP-05`).** The checked-in
[VERIFY adapter](../apps/identity-api/internal/smsotp/smsir/sender.go) is not a
notice sender. It posts only to its verification endpoint, using an Iranian
mobile, one configured template and one named six-ASCII-digit parameter. It
does not support locale selection, approved notice text, free-text dispatch,
or receipt polling. The existing `ACCOUNT_DELETION_SMS_IR_TEMPLATE_ID` is for
a deletion **action proof**, not a deletion notice. Do not relax VERIFY or
manufacture a placeholder OTP to transmit these alerts.

The [SMS.ir publisher](https://api.github.com/users/IPeCompany)'s public PHP
SDK [README and source at `a9c1bf0`](https://github.com/IPeCompany/smsir-php/tree/a9c1bf0259541cc0f29317f36b868186ec5a03ba),
also identified by [release metadata](https://repo.packagist.org/p2/ipe/smsir-php.json),
show separate sender-line `send/bulk` and `send/likeTolike` text methods and
known-ID message/pack reports. The examples include Persian text. Those are
evidence of a **candidate separate contract**, not a non-OTP notice-template
guarantee, transactional line entitlement, status semantics or service approval.
Direct service docs were not available in this review. No provider endpoint,
credential, account configuration, or live receipt was exercised.

Keep SMS disabled unless the owner identifies a sanctioned non-OTP notice
template capability, or explicitly approves the separate generic text capability
for these transactional notices with exact UTF-8 bytes. Require provider-authored
contract and approved account/line scope, template `en`/`fa-IR` bindings or exact
text support, supported numbers/carrier rules, reply/ID semantics, Unicode
segments/cost and privacy terms. If the provider cannot supply them, retain the
blocker; email-only is not T41A selected-channel acceptance.

| Path                                    | Acceptance                                                                                                                                             | Delivered Evidence                                                                                  | Idempotency and Ambiguity                                                                                                                        | Bounds and Reconciliation                                                                                                                                                                                        |
| --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Existing SMTP transport                 | Valid final SMTP `250` after `DATA` proves relay acceptance. Definitive phase-specific rejection can prove failure; transport/bodies are never logged. | None implemented. No inbox or bounce guarantee.                                                     | RFC Message-ID identifies a submission, not external deduplication. Lost final flush/ACK or lost durable outcome can be unknown. No repeat send. | One exact canonical mailbox; 16 KiB outbound/128 KiB inbound relay traffic bound. No automated outcome lookup. A verified fact about the same frozen attempt, not a resend, is the only possible reconciliation. |
| Checked-in SMS.ir VERIFY (not admitted) | HTTP 200 **and** provider `status=1`, positive integral `messageId`, valid finite nonnegative cost. Adapter currently discards ID/cost.                | None. Sandbox can return success-shaped data without sending.                                       | No proved idempotency; malformed result, timeout, interrupted body or uncertain submit are not definitive failure.                               | Admitted Iranian mobile, ASCII OTP, 5s timeout/32 KiB response bound. No runtime reconciliation.                                                                                                                 |
| SMS.ir non-OTP candidate (disabled)     | Unknown until approved exact endpoint/response guarantees. HTTP success alone is not enough.                                                           | SDK shows known-ID report access; trustworthy terminal status and owner/account binding unverified. | No documented client idempotency or lost-ACK lookup by original reference. A known-ID report cannot fill a missing ID.                           | Exact sender/locale capability, limits, permitted segments, cost, privacy and authenticated receipt rules require `DP-05`. Keep `delivered` and provider reconciliation disabled until verified.                 |
| Disposable provider sinks               | Verify exact worker protocol and controlled replies, including a lost ACK.                                                                             | No actual mailbox or handset receipt.                                                               | Prove no resubmit after ambiguity, not exactly-once carrier behavior.                                                                            | Technical GATE01/GATE02 evidence only.                                                                                                                                                                           |

Provider errors become bounded classifications. No response text, raw receipt,
provider identifier, destination, credentials or sealed bytes go to diagnostics.
`accepted` is distinct from delivery and from broker acknowledgement. A manual
independent receipt test does not turn the production adapter into a receipt API.

## PostgreSQL Contract

**Exact proposed relation shape (`DP-07`, `DP-08`); no migration is authorized.**
No rows, policy clocks, routes, roles or grants are provisioned by this package.
All policy durations below are required operator inputs after approval, with no
defaults. `send_age_s` is an operational cutoff, never a credential or retention
deadline. `settle_s` bounds outcome uncertainty; `erase_age_s` governs the Class A
row subject to holds. No values are inherited from deletion or audit retention.

```sql
CREATE TYPE public.security_notice_channel AS ENUM ('email', 'sms');
CREATE TYPE public.security_notice_state AS ENUM (
  'queued', 'submitting', 'accepted', 'delivered', 'failed', 'unknown', 'suppressed'
);

CREATE TABLE public.security_notice_policies (
  revision integer PRIMARY KEY CHECK (revision > 0),
  admit_new boolean NOT NULL DEFAULT false,
  lease_s integer NOT NULL CHECK (lease_s > 0),
  send_age_s integer NOT NULL CHECK (send_age_s > 0 AND lease_s <= send_age_s),
  preflight_backoff_s integer NOT NULL CHECK (preflight_backoff_s > 0 AND preflight_backoff_s <= send_age_s),
  settle_s integer NOT NULL CHECK (settle_s > 0),
  erase_age_s integer NOT NULL CHECK (erase_age_s >= send_age_s::bigint + settle_s)
);
CREATE UNIQUE INDEX security_notice_one_active_policy
  ON public.security_notice_policies (admit_new) WHERE admit_new;

CREATE TABLE public.security_notice_routes (
  id uuid PRIMARY KEY,
  policy_revision integer NOT NULL REFERENCES public.security_notice_policies(revision),
  channel public.security_notice_channel NOT NULL,
  locale text NOT NULL CHECK (locale IN ('en', 'fa-IR')),
  profile text NOT NULL CHECK (profile ~ '^[a-z][a-z0-9_-]{0,63}$'),
  worker_role name NOT NULL,
  reconcile_role name,
  eai_allowed boolean NOT NULL DEFAULT false CHECK (channel = 'email' OR NOT eai_allowed),
  admit_new boolean NOT NULL DEFAULT false,
  revoked_at timestamptz CHECK (revoked_at IS NULL OR (isfinite(revoked_at) AND NOT admit_new)),
  reconcile_enabled boolean NOT NULL DEFAULT false,
  CHECK (reconcile_enabled = (reconcile_role IS NOT NULL)),
  UNIQUE (id, policy_revision, channel, locale),
  UNIQUE (policy_revision, channel, locale)
);

CREATE TABLE public.security_notices (
  id uuid PRIMARY KEY,
  source_event_id uuid NOT NULL UNIQUE,
  account_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  policy_revision integer NOT NULL REFERENCES public.security_notice_policies(revision),
  kind text NOT NULL CHECK (kind IN (
    'password_added', 'password_changed', 'password_removed',
    'passkey_added', 'passkey_removed', 'totp_enabled', 'totp_replaced', 'totp_disabled',
    'email_added', 'email_replaced', 'email_removed', 'email_verified',
    'mobile_added', 'mobile_replaced', 'mobile_removed', 'mobile_verified',
    'role_granted', 'role_revoked', 'mfa_backup_issued', 'mfa_backup_regenerated',
    'mfa_backup_revoked', 'mfa_backup_used', 'arc_issued', 'arc_regenerated',
    'arc_revoked', 'repair_granted', 'repair_password', 'repair_passkey', 'repair_totp'
  )),
  template_revision smallint NOT NULL CHECK (template_revision = 1),
  created_at timestamptz NOT NULL CHECK (isfinite(created_at)),
  erase_due_at timestamptz NOT NULL CHECK (isfinite(erase_due_at) AND erase_due_at > created_at),
  channel public.security_notice_channel,
  route_id uuid,
  locale text CHECK (locale IN ('en', 'fa-IR')),
  send_until timestamptz CHECK (send_until > created_at AND send_until < erase_due_at),
  evidence_sha256 bytea CHECK (octet_length(evidence_sha256) = 32),
  payload_encrypted bytea CHECK (octet_length(payload_encrypted) BETWEEN 90 AND 32768),
  payload_scrubbed_at timestamptz CHECK (isfinite(payload_scrubbed_at) AND payload_scrubbed_at >= created_at),
  state public.security_notice_state NOT NULL,
  state_at timestamptz NOT NULL CHECK (isfinite(state_at) AND state_at >= created_at),
  reason text,
  next_at timestamptz CHECK (next_at >= created_at AND next_at <= send_until),
  lease_id uuid,
  lease_until timestamptz CHECK (lease_until > created_at AND lease_until <= send_until),
  attempt_id uuid UNIQUE,
  attempt_marked_at timestamptz CHECK (attempt_marked_at >= created_at AND attempt_marked_at <= state_at
    AND attempt_marked_at < send_until),
  outcome_due_at timestamptz CHECK (outcome_due_at > attempt_marked_at AND outcome_due_at <= erase_due_at),
  accepted_at timestamptz CHECK (accepted_at >= attempt_marked_at AND accepted_at <= state_at),
  receipt_encrypted bytea CHECK (octet_length(receipt_encrypted) BETWEEN 90 AND 2048),
  FOREIGN KEY (route_id, policy_revision, channel, locale)
    REFERENCES public.security_notice_routes(id, policy_revision, channel, locale),
  CHECK ((channel IS NULL AND route_id IS NULL AND locale IS NULL AND send_until IS NULL
          AND evidence_sha256 IS NULL AND payload_encrypted IS NULL AND payload_scrubbed_at IS NULL
          AND state = 'suppressed' AND reason IN (
            'subject_ineligible', 'no_verified_contact', 'no_unchanged_contact', 'no_admitted_route'))
      OR (channel IS NOT NULL AND route_id IS NOT NULL AND locale IS NOT NULL AND send_until IS NOT NULL
          AND (reason IS NULL OR reason NOT IN (
            'subject_ineligible', 'no_verified_contact', 'no_unchanged_contact', 'no_admitted_route'))
          AND ((payload_scrubbed_at IS NULL AND evidence_sha256 IS NOT NULL AND payload_encrypted IS NOT NULL)
               OR (payload_scrubbed_at IS NOT NULL AND evidence_sha256 IS NULL AND payload_encrypted IS NULL
                   AND state NOT IN ('queued', 'submitting'))))),
  CHECK ((state = 'queued') = (next_at IS NOT NULL)),
  CHECK ((lease_id IS NULL) = (lease_until IS NULL) AND (lease_id IS NULL OR state = 'queued')),
  CHECK ((attempt_id IS NULL) = (attempt_marked_at IS NULL)),
  CHECK ((attempt_id IS NULL) = (outcome_due_at IS NULL)),
  CHECK ((attempt_id IS NOT NULL) = (state IN ('submitting', 'accepted', 'delivered', 'failed', 'unknown'))),
  CHECK (state <> 'accepted' OR accepted_at IS NOT NULL),
  CHECK (accepted_at IS NULL OR state IN ('accepted', 'delivered', 'failed')),
  CHECK (receipt_encrypted IS NULL OR state IN ('accepted', 'delivered', 'failed', 'unknown')),
  CHECK ((state IN ('queued', 'submitting', 'accepted', 'delivered')) = (reason IS NULL)),
  CHECK (state <> 'failed' OR reason IN ('provider_rejected', 'proved_not_submitted', 'confirmed_non_delivery')),
  CHECK (state <> 'unknown' OR reason IN ('submission_unconfirmed', 'outcome_not_recorded')),
  CHECK (state <> 'suppressed' OR reason IN (
    'subject_ineligible', 'no_verified_contact', 'no_unchanged_contact', 'no_admitted_route',
    'association_changed', 'subject_no_longer_eligible', 'route_withdrawn', 'send_window_elapsed', 'invalid_snapshot'
  ))
);
CREATE INDEX security_notice_due ON public.security_notices (channel, next_at, id)
  WHERE state = 'queued';
CREATE INDEX security_notice_unsettled ON public.security_notices (outcome_due_at, id)
  WHERE state = 'submitting';
CREATE INDEX security_notice_account ON public.security_notices (account_id);
CREATE INDEX security_notice_erase ON public.security_notices (erase_due_at, id);
```

`source_event_id` is unique across notices, not the revision or timestamp. There
is no FK to `event_outbox`: audit delivery copies can be erased on a different
schedule, and cannot cascade into live notification work. The subject FK is to
the affected account only. A suppressed no-recipient row is still a Class A
decision record, never proof of a provider attempt. No recipient identifier,
unused slot or raw address is stored. Do not create any token column for ordinary
notices. If another task needs a new token-bearing notice, that requires its own
approval, exact token/deadline schema and reader contract; no generic fallback.

### Snapshot and Transactions

Use the existing AES-256-GCM envelope format with a per-record DEK and scoped
KEK versions. The existing AEAD interface has no row AAD input. Instead, the
strict UTF-8 plaintext envelope includes `format=security_notice.v1`, notice ID,
source UUID, subject, kind, template revision, policy revision, locale, channel,
route UUID, creation and send cutoff (canonical UTC microseconds), and the
SHA-256 of authenticated T14 ciphertext for the chosen association. Validate
each against the SQL row after AEAD open, including exact key/field grammar,
types and size. The channel variant includes the exact canonical destination,
plus SMTP envelope sender and final RFC bytes, or approved SMS sender/template
binding and exact UTF-8 text. Reject unknown format/fields, duplicates, mixed
variant values, mismatched row bindings, decoding errors and over-limit messages.
Validate frozen bytes against the exact supported renderer and route for that
revision, without substituting regenerated bytes. Only the already stored bytes
can be submitted.
No decryption or result parsing errors are allowed to expose private bytes.

1. **Decide:** Existing service owns a `READ COMMITTED` transaction, checks
   purpose/authority/real change and uses the common ledger/account/operation
   lock order. Read exact pre/post proof snapshots under
   [the shared subject lock](../apps/identity-api/internal/pglock/account.go),
   using a fresh statement after waits and the documented contact proof channel
   (`email` or `phone`, not audit `mobile`). Freeze actual bytes and policy in
   app memory using local envelope keys. `created_at` is the event's DB-sourced
   occurrence time. Add exactly `send_age_s` elapsed seconds for `send_until`
   and `erase_age_s` for `erase_due_at`. No broker, remote key call, provider
   I/O, nested transaction, or uncommitted dispatch.
2. **Commit:** The new origin capability validates the exact admitted source
   tuple and kind against the T40B envelope, derives the subject and event ID
   from that fact, then invokes the unchanged migration 17 audit enqueue
   contract and inserts the notice in the same transaction. Use it in place of
   the ordinary audit call for that fact, not alongside a second audit enqueue.
   No changes to unrelated audit facts or grants. Recheck locked subject,
   route/locale and current proof ciphertext digest independently in SQL. A
   trusted originating service, not the worker or an address passed by a caller,
   authenticates T14 and constructs the sealed bytes. The SQL check fences
   substitution of stored association evidence; it does not decrypt ciphertext
   or claim to defend against a compromised, authorized producer. Notice ID or
   source UUID conflicts raise rather than silently dropping/updating work. Any helper
   failure rolls back the business decision and both intents. Reconcile an
   uncertain commit read-only by the original identity; no replay writer.
3. **Poll and preflight:** A short SQL claim picks due rows for the exact
   configured channel/route, `ORDER BY next_at,id FOR UPDATE SKIP LOCKED`, up to
   50 per batch. Generate a fresh lease UUID; the lease ends at the earlier of
   `clock_timestamp() + lease_s` elapsed seconds and `send_until`. Do not hold
   claim locks while decrypting or reacquire an earlier lock in that transaction.
   Before egress acquire the shared subject
   lock, then in a fresh statement read current account status, current evidence
   digest; lock the notice row/fence last. Admission and revocation at enqueue
   and preflight use the policy/route shared configuration guard, not provider
   health. Config writers take its exclusive counterpart and never acquire the
   account lock. Known changed proof/suppression never reselects.
4. **Submit:** Only a known committed marker with the exact live lease and
   DB-checked cutoff authorizes one egress call with a timeout bounded by the
   remaining monotonic budget. Anchor the DB-reported remaining interval to the
   start of the preflight call, so network/commit delay can only reduce it. The
   marker is the authorization point, not an external atomic send: it cannot
   recall work just admitted or already in flight.
   A delayed worker must not begin egress after cutoff. A lost marker commit
   acknowledgement authorizes no call even if marker existence is later found.
   Record outcomes by exact route and attempt ID in a separate short transaction.
   An uncertain result commit permits read-back of the same fact, never egress.
5. **Preserve:** Immutable fields cannot be updated; an owner trigger permits
   clearing only the payload and evidence fingerprint through approved scrub.
   Non-runtime policy/route versions never change their clocks/profiles; close
   admission without changing older snapshots. Explicitly revoked routes never
   reopen. No ordered state transition can reattach a replaced association,
   restart a deadline, resurrect a purged row or grant authority.

### State and Permissions

| From                                | To                                | Required SQL Guard or Evidence                                                                                                                                                                                                                                        |
| ----------------------------------- | --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Originating transaction             | `queued`, `suppressed`            | Exact routed intent, or one authenticated no-recipient result per the event policy.                                                                                                                                                                                   |
| `queued`                            | `queued`                          | Claim/reclaim after expired lease only if unmarked; for a deferred preflight, set `next_at = min(clock_timestamp() + preflight_backoff_s, send_until)` without changing work.                                                                                         |
| `queued`                            | `suppressed`                      | Known eligibility loss, changed proof, expired send window, explicit route revocation, or deterministically invalid immutable snapshot while definitely unsubmitted. Unavailable SQL/key/config evidence is not proof of revocation or corruption.                    |
| `queued`                            | `submitting`                      | Under the final locks: exact live lease, route/profile and matching verified evidence, clock strictly before cutoff. Atomically create the only `attempt_id`, set `attempt_marked_at` and `outcome_due_at = attempt_marked_at + settle_s`, clear lease and `next_at`. |
| `submitting`                        | `accepted`, `failed`, `unknown`   | Exact attempt CAS, acknowledged provider acceptance, definitive rejection/proved no submit, or unconfirmed outcome. Expired outcome timer can mark only `unknown`. `attempt_marked_at` is not egress or delivery time.                                                |
| `unknown`                           | `accepted`, `failed`, `delivered` | Exact authenticated original-attempt evidence under separately approved reconciliation, without a new submit. Leave `accepted_at` absent if only terminal delivery is independently proved.                                                                           |
| `accepted`                          | `delivered`, `failed`             | Only matching authenticated terminal delivery or explicit conclusive non-delivery. Keep the original observed `accepted_at`. A conflict does not overwrite an established outcome.                                                                                    |
| `suppressed`, `delivered`, `failed` | None                              | No send or conversion to another outcome. Approved scrub/erasure does not rewrite the decision.                                                                                                                                                                       |

There is **one** submission marker per notice even for proved non-submission
after the marker. This is the proposed initial limit, not a claim of exactly-once
external delivery. `queued` preflight can retry while no marker exists.
`unknown` never becomes `queued` or `suppressed`; expiry, absence of an ID, and
operator convenience do not make it failed. Provider-side reconciliation is
default-off; a role cannot enable it by providing an arbitrary status string.

| Proposed NOLOGIN Capability                                       | EXECUTE Only Boundary (public-schema functions)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Not Granted                                                                                                                              |
| ----------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `identity_security_notice_producer`                               | `security_notice_policy_v1(integer)` returns approved route coordinates and clocks, not secrets. `record_security_notice_v1(uuid, text, text, timestamptz, uuid, integer, text, security_notice_channel, uuid, text, bytea, bytea, text)` takes event ID, audit subject, audit envelope, occurrence, notice ID, policy, kind, channel, route, locale, proof digest, sealed snapshot and no-recipient reason in that order; returns the committed-decision candidate ID/state in the caller's transaction. Must also satisfy the existing audit enqueue admission.                                                                                                                                                                                               | Direct DML, decrypt/lookup of queued work, worker bookkeeping, route/policy edits.                                                       |
| `identity_security_notice_email` / `identity_security_notice_sms` | `claim_security_notices(uuid, integer)` takes exact approved route/batch and returns claim metadata and sealed snapshot for that route only. `defer_security_notice(uuid, uuid)` relinquishes the exact unmarked lease; `suppress_invalid_security_notice(uuid, uuid)` closes it only for a conclusively invalid snapshot. `begin_security_notice(uuid, uuid)` returns admitted attempt/cutoff or known suppression after the final lock/read. `finish_security_notice(uuid, uuid, text, bytea)` takes notice ID, attempt ID, allowlisted result and approved optional sealed receipt. `read_security_notice_attempt(uuid, uuid)` returns only exact attempt state and observation times for result commit read-back. All also check the route's `worker_role`. | Other channel, arbitrary address, identity mutation, audit/lifecycle, provider approval, hold access, or direct table reads and updates. |
| `identity_security_notice_reconcile` (not granted by default)     | `read_security_notice_receipt(uuid, uuid)` returns only an approved sealed reference for a known `accepted`/`unknown` attempt and the exact enabled route's `reconcile_role`. `reconcile_security_notice(uuid, uuid, text, bytea)` records only the authenticated original outcome. No caller-supplied receipt shape serves as truth.                                                                                                                                                                                                                                                                                                                                                                                                                           | Send, message decryption, access across routes or unbounded lookups.                                                                     |
| `identity_security_notice_maintenance`                            | `maintain_security_notices(integer)` takes bounded batch `1..50`, returns coarse counts; lists candidates without row locks, acquires subject locks in UUID order before child locks, closes expired queues and unresolved markers, checks holds, then scrubs/erases.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | Recipient/receipt decryption, SMTP/SMS roles or keys, identity/hold mutation.                                                            |
| Non-login object owner and separately approved provisioner        | Own functions/tables; provision only approved policy/route versions and role memberships out-of-band. Guard immutable attributes and use an insert/transition-only owner path.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | Runtime login, service membership or `SET ROLE` to owner.                                                                                |

Use fixed `search_path=pg_catalog,pg_temp`, qualified names, no dynamic SQL,
revoked `PUBLIC` invocation and no runtime table privileges. Bind capabilities
to the authenticated database role and configured routes, never to parameters
alone; an effective-role probe must deny other-lane inherited access and owner
membership. Owner-side reads are only account status/deletion fields, T14
ciphertext for digest checking, and hold facts under the shared lock. Read-only
reconciliation of a missing business response uses its original operation's
authorized result path; no new public lookup or arbitrary ID enumeration. The
new owner may execute only the necessary unchanged audit helper; access is still
checked for the admitted originating caller. SQL roles do not certify the truth
of a provider report; credentials and exact protocol validation are separate
requirements at the corresponding trusted adapter.

## Class A Processing

**Governance proposal (`DP-06`), not a legal-basis determination.** Purpose is
to notify the affected person of a specifically admitted security change and
operate that attempt without false claims or unauthorized retry. Prohibit
marketing, analytics attribution, contact enrichment, location tracking,
administrative lookup and non-notification reuse. The approved processor, legal
basis, geography/transfer terms, notices to users and access owners must be
recorded in the [governance inventory](compliance-and-data-governance.md#15-vendor--sub-processor-management)
before implementation. Do not reuse the security ledger's legal basis or lifetime.

| Copy or Asset                      | Proposed Handling                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Intent metadata                    | Account/source/notice/attempt identifiers, kind, channel/locale flags, status, cutoff and approved route revision remain linkable Class A, even with no recipient. No dedicated permanent attribution or provider ledger. Do not export direct IDs to metrics, dashboards or test artifacts.                                                                                                                                                                                                                                                                                                                                                                                |
| Frozen message and destination     | One AEAD envelope per recipient; store only an encrypted canonical destination, approved bytes, and authorized bindings. No session ID, caller IP, name, device, role label or saved secret. SQL holds a temporary digest of authenticated proof ciphertext only, never a recipient digest.                                                                                                                                                                                                                                                                                                                                                                                 |
| Provider receipt reference         | Default `NULL`; if specifically approved, store a bounded separately sealed original provider reference and protocol classification only. Never raw replies, full callbacks, vendor receipts as identity proof, or addresses in receipt payloads. Hold and clean it with the same subject controls.                                                                                                                                                                                                                                                                                                                                                                         |
| DEK, KEK and provider credential   | Fresh DEK for each envelope; independent KEK/version namespaces per channel and receipt purpose. Only the trusted origin service and selected channel worker have the channel KEK. The existing local symmetric wrapper does not make a holder cryptographically wrap-only; deny originating runtimes queue reads, and require a separate design and approval if cryptographic wrap-only custody is mandatory. Provider credentials belong only to the corresponding worker. A permitted reconciler gets at most the receipt key and status-only provider access. No shared account/T14/deletion KEK, provider secrets in API/SQL, or remote KMS call under deciding locks. |
| Logs, caches and backups           | Fixed reason codes, coarse channel/state totals and bounded ages only. Turn off request/body logging, sensitive tracing, raw queue dumps and content-bearing dead letters. Special-purpose copies, backup access and restore lifetimes follow approved Class A controls and may not replay old work; confirm key custody and sanctioned destruction with hold owners.                                                                                                                                                                                                                                                                                                       |
| Relay/carrier and recipient copies | Send only selected recipient, configured sender and approved bytes. Approve written processor restrictions, sub-processors/transfers, access and incident notices, message/tracking policies, report and copy retention, lawful hold and deletion support. Do not promise remote erasure from an inbox or handset. Reject routes that cannot meet approved obligations.                                                                                                                                                                                                                                                                                                     |

`erase_age_s` requires a signed Class A retention decision, including the
provider-side schedule and whether evidence may be retained for unresolved work.
The proposal is to scrub payload and evidence digest as soon as no authorized
send remains (`accepted`, `delivered`, `failed`, `unknown` or `suppressed`) and no
applicable hold blocks it; no dependent reconciliation may rely on erased content.
Keep minimal outcome metadata and a specifically approved sealed receipt reference
only until `erase_due_at`. Then remove the row when the subject is not held. An
`unknown` case never gets a retention extension or delivery retry by default;
retain only approved metadata for restricted exact-attempt escalation. Hashing
or clearing content does not make remaining identifiers anonymous.

Use the same authoritative subject advisory lock and a separate fresh successful
hold check before scrub or erase. An active or unreadable hold preserves data;
it never restarts a clock or grants delivery/authentication authority. Expire
unsent work truthfully and settle unresolved markers even under a hold. After
hold release, use the original dates. The existing hold-guarded account purge
cascades this Class A row; review all account-delete privileges and test both
concurrent hold orders. No appeal to an asynchronous downstream purge, transfer
to Class B/C, new exemption, or change to the 720-hour deletion/reclaim window.
Do not destroy retired keys until approved live/held/backup copies no longer
depend on them. A restore does not reopen writes or replay external work; the
independent T42D procedure remains required.

## Controlled Receipt Tests

**Unrun external plan (`DP-10`).** First prove immutable submission, rollback,
deadlines, scopes, false-positive and unknown outcomes with disposable provider
sinks. Only approved operators may run external tests on named non-production
provider profiles after `DP-03` through `DP-06` and the owned-service tests pass.
The owner supplies opt-in destination allowlist and access references privately,
not actual addresses, telephone numbers or credentials in the PR. The proposed
cells are fixture labels, not invented verified contacts:

| Case      | Approved Owned Destination                                                                       | Exact Expected Alert                                                            |
| --------- | ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------- |
| `MAIL-EN` | Owner-controlled test mailbox, ASCII local part                                                  | `password_changed` revision 1, `en`, email subject/text/HTML.                   |
| `MAIL-FA` | Owner-controlled test mailbox, EAI only if that selected capability is approved; otherwise ASCII | Same event, `fa-IR`, correct RTL and complete UTF-8.                            |
| `SMS-EN`  | Opted-in owner-controlled handset on the approved Iranian line/coverage                          | Same event, `en`, exact text within approved segments.                          |
| `SMS-FA`  | Opted-in owner-controlled handset on the approved Iranian line/coverage                          | Same event, `fa-IR`, exact received text without truncation or transliteration. |

1. Confirm separate approval of route, line, message purpose, observer, locale,
   destination, access, provider limits, time window, setup proof budget and hard
   currency cap before acquiring a credential or sending. No real user account.
   Establish exact T14 evidence on the isolated account by the approved proof
   path; do not import production data or fabricate verification. Use email-only
   and mobile-only notice fixtures for selection (not public mobile-only birth).
2. Permit at most one alert per approved cell, maximum four alerts in the initial
   plan, no retries/fallback. Account-ownership proof sends, additional distinct
   provider template/route variants, operator probes and charges need separately
   listed caps. Verify sender-bound destination allowlists, effective queue and
   provider quota, billed segment and cost bounds before live egress. Stop on
   unknown, wrong route, price, unexpected recipient or exceeded budget/time;
   do not use a second message to diagnose a lost ACK.
3. Record the release/fixture ID, selected template revision and channel, UTC
   queue and exact protocol acceptance or uncertainty, and independent inbox
   or handset observation with time, locale, completeness and region/layout as
   applicable. The observer verifies exact expected content without exporting
   a screenshot, raw destination, raw reply, token or provider identifier.
   Receipt remains separate from a runtime `delivered` state; a sink, dashboard
   status, queued row or provider acknowledgement is not the observer.
4. Revoke temporary authorization, close test routes, erase controlled accounts,
   test copies and credentials according to their approved handling, and record
   teardown plus provider-copy exceptions. Unexpected or missing receipt remains
   open rather than inferring failure or success from elapsed time.

## Readers, Rollout and Rollback

1. After `DP-08`/`DP-09`, use the next unused forward-only migration (proposed
   `00018_security_notices.sql` after 17 on this lineage). Check the canonical
   [migration inventory](../apps/identity-api/internal/migrate/genesis_parity_test.go)
   and fresh/upgrade schemas, CAS/constraints, lock order, and failed grant
   provisioning. No migration 17 rewrite, T14 backfill, key reuse, drop-table
   downgrade, deploy grants or seed routes. Roll back through compatible binaries
   or forward recovery, not by resurrecting work from a backup.
2. Preserve deletion v1 English/template 1, v2 frozen locale, both readers and
   the original recipient/token/deadline/bytes. New `security_notice.v1` is a
   separate reader/queue and cannot be interpreted as a deletion token. Verify
   exact role and compatible reader inventory, UTF-8, RTL, sizes, immutable
   content and denied mismatches before enabling any dependent writer. Fixture
   out-of-order version, parser, hold, wrong-scope and EAI-denial tests must
   fail closed without an address or secret in artifacts.
3. Prove commit faults and rollback, concurrent same-event admission, two-worker
   fencing, lease expiry before and after marker, provider reject/timeout/lost ACK,
   account contact re-addition, approved cutoffs and service restarts. Inspect
   real SQL, restricted roles and provider-sink bytes using owned services; keep
   the [verification inventory](../.agents/skills/task-verification/SKILL.md)
   and NATS audit/lifecycle regressions. No new notification broker, callback or
   consumer. No activation from green documentation CI or accepted-provider counts.
4. On rollback, stop new writes first, keep old and new matching readers, routes,
   keys and live work until safely handled. Quarantine incompatible workers and
   uncertain submissions without reopening egress, rewriting work, or clearing
   worker grants/keys needed for approved preservation. Maintain holds, existing
   reclaim, and exact deadlines. Do not authorize production by rolling out readers.

## Owner Decisions Before Implementation

Each ID starts **pending**. Choose `approve as written`, `amend`, or `defer`
independently. Include approval references and parameter values where requested;
credentials, addresses and legal agreements remain in their authorized systems.
Approval of one row does not approve another row, C01, or production.

| ID      | Recommended Decision                                                                                                                                                                          | Alternative or Required Input                                                                                                                                                                                                                                        |
| ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DP-01` | Approve the 29-kind event allowlist and source/companion suppression above. Exclude birth, cooldown and broad authority facts.                                                                | Specify exact tuples to omit or a separate approval for a narrowly distinguished additional event; no activation of reserved producers.                                                                                                                              |
| `DP-02` | Approve post-change primary email then mobile, unchanged other contact for contact warnings, no backup/removed contact, durable no-recipient suppression and abort on decision/storage error. | Name an event requiring refusal on known absence, or propose a different permitted order. New backup/old-contact rules require a separate provenance/legal review; caller addresses are prohibited.                                                                  |
| `DP-03` | Approve exact revision-1 `en` and `fa-IR` texts, link-free layouts, local size ceiling and locale input rules after independent Persian review.                                               | Supply exact revised wording/channel exclusions and review references. A review or locale that remains unapproved gates that lane and C01.                                                                                                                           |
| `DP-04` | Authorize the named existing SMTP relay/sender profile for this purpose, with the TLS, scope, limits and EAI decision recorded. No receipt-based transitions by default.                      | Identify approved relay/profile and processor review references or defer. Specify whether EAI is allowed; never downgrade an address.                                                                                                                                |
| `DP-05` | Keep VERIFY unchanged. Admit SMS only with an approved non-OTP notice-template contract and exact payload/limits; no reconciliation by default.                                               | Identify sanctioned account/line capability and contract, or explicitly select reviewed generic text on the same provider. If neither is supported, leave mobile and C01 blocked. Optional authenticated status use requires separate guarantees and explicit scope. |
| `DP-06` | Approve the Class A purpose, inventory, scoped key custody, processor obligations, earliest permitted scrub, hold/erasure policy and unknown handling.                                        | Supply legal/processor approval and exact retention parameters/copy handling, including `erase_age_s`, approved report data and provider copies. No provision without them; no new exemption by implication.                                                         |
| `DP-07` | Approve the exact schema, responsibilities, fencing, one-marker policy and scoped database roles with initial reconciliation off.                                                             | Supply approved operational `lease_s`, `send_age_s`, `settle_s`, `preflight_backoff_s` and quotas within `DP-06`; require verified non-acceptance/idempotency and separately reviewed design for any future post-marker retry. Never retry unknown.                  |
| `DP-08` | After `DP-01` through `DP-07` and exact baseline validation, authorize implementation and disposable technical verification on `t41a` only.                                                   | Defer or scope the authorization explicitly. A documentation or architectural approval does not start implementation.                                                                                                                                                |
| `DP-09` | Separately authorize authoring the additive migration and applying it for restricted-role tests only in owned disposable services, reader-first.                                              | Specify environment and scope for any later shared deployment separately; no production DDL, provisioning or writer activation now.                                                                                                                                  |
| `DP-10` | After technical proof, authorize controlled receipt testing with the approved cells, observer(s) and four-alert ceiling.                                                                      | Provide private allowlist, scope-specific accounts, proof budget, caps and expiry. Defer if actual access, valid route or billing evidence is absent.                                                                                                                |
| `DP-11` | Defer any production rollout and dependent writer activation until T41A-C01 and separate operational approval.                                                                                | Supply a subsequent authorized rollout/rollback decision only after its gates. This is not CP05, does not activate T41C, and cannot waive other tasks' acceptance.                                                                                                   |

For example: `T41A-DP1 / DP-02: approve as written`; `DP-05: defer`;
`DP-06: amend, approved retention/processor reference <reference>`. Bulk
architecture agreement alone does not select a value or provide missing evidence.

## Acceptance and Handoff

T41A-D01 has a reviewable design, not an approved operational contract. F01,
S01, U01, I01 and X01 need verified implementation evidence; no T41A runtime,
schema, restricted-role, provider or delivery test was run for this package.
B01 remains N/A for the worker, not for independent Persian security/legal review
and actual selected-channel receipt. **T41A-C01 stays open** for the approved
policies, GATE01/GATE02, independent review and receipt. T17's direct T41A
dependency is not satisfied. T27 stays enforced, T41C stays blocked, and no
production activation, merge, or change to other acceptance boundaries is authorized.
