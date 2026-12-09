# T41A Verified-Destination Notification Foundation

**Decision package `T41A-DP1` for [draft PR #23](https://github.com/hatefsystems/identity/pull/23).**
The [owner decision register](#owner-decisions-before-implementation) records
decisions against [reviewed revision `dbadc0ec`](https://github.com/hatefsystems/identity/blob/dbadc0ec4a803428a6999d43220c78213af3b2bf/docs/t41a-notification-foundation.md).
The event and recipient policies are approved; approval of a policy or design
does not authorize implementation, a migration, processing, a test send, or
production activation. Conditional and proposed decisions remain gated.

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
passing run on this exact main SHA. The [validation-only run](https://github.com/hatefsystems/identity/actions/runs/48272433041)
passed all 33 applicable jobs on the exact main SHA; publication was the expected
skip. See the [source-bound evidence](https://github.com/hatefsystems/identity/pull/23#issuecomment-7547561612).
Do not rerun the cancelled push, the unchanged baseline, or the automatic PR trigger.

[T40B](../.github/tasks/registration-single-contract-tasks.md#t40b), the technical
[T13](optional-email-readers.md) contract, [T14](data-architecture.md#current-contact-evidence-t14),
[T19A](security-testing-and-readiness.md#t19a-durable-contact-admission) and
[T41B](t41b-audit-attribution.md#t41b-c01-closeout-2026-12-09) retain their recorded
scope. This package preserves [SEC05/08/10/11/12/14/15](authentication-and-recovery-policy.md#stable-invariants)
and the [T41A dependency and acceptance contract](../.github/tasks/registration-single-contract-tasks.md#t41a).

## Event and Recipient Coverage

**Owner-approved rules (`DP-01`, `DP-02`); no writer activation.** Source tuples below are exact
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

**Conditional (`DP-03`): internal AI editorial review, not independent approval.**
The owner accepted the direction, not the exact bytes. The updated candidate below
aligns the brand with the [Persian portal catalog](../apps/web/messages/auth.ts),
distinguishes an address from a mailbox, and separates changes in account-side
authenticator setup and passkey registration from changes to an app/device or an
existing key. Paired English wording follows the same event semantics. Repair
permission is for one factor, not a completed repair or sign-in. The original
candidate remains at the reviewed DP1 commit; no revision
has been issued or queued work changed. Template ID is `security_notice.<kind>`,
candidate revision `1`, for both channels and
exact locales `en` and `fa-IR`. The table gives the complete event sentence;
the following literal composition rules specify the exact body for every row.
No substitution of names, roles, times, factors, addresses, URLs, codes, tokens,
grants, support contacts or instructions to disclose proof. Wording asserts only
the committed change, not a delivery, identity or authorization guarantee.

| Locale  | Email Subject                 | Email Guidance                                                                                                                      | SMS Prefix         |
| ------- | ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ------------------ |
| `en`    | Hatef Identity security alert | If you did not expect this change, open Hatef Identity using an address you already know and review your account security.          | `Hatef Identity: ` |
| `fa-IR` | هشدار امنیتی هویت هاتف        | اگر انتظار این تغییر را نداشتید، سامانهٔ هویت هاتف را از طریق نشانی‌ای که از قبل می‌شناسید باز کنید و امنیت حساب خود را بررسی کنید. | `هویت هاتف: `      |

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

| Notice Kind              | `en` Sentence                                        | `fa-IR` Sentence                                            |
| ------------------------ | ---------------------------------------------------- | ----------------------------------------------------------- |
| `password_added`         | A password was added to your account.                | گذرواژه‌ای به حساب شما اضافه شد.                            |
| `password_changed`       | Your account password was changed.                   | گذرواژهٔ حساب شما تغییر کرد.                                |
| `password_removed`       | A password was removed from your account.            | گذرواژه‌ای از حساب شما حذف شد.                              |
| `passkey_added`          | A passkey was added to your account.                 | کلید عبوری به حساب شما اضافه شد.                            |
| `passkey_removed`        | A passkey was removed from your account.             | کلید عبوری از حساب شما حذف شد.                              |
| `totp_enabled`           | Authenticator verification was enabled.              | تأیید با رمزساز در حساب شما فعال شد.                        |
| `totp_replaced`          | Your authenticator verification setup was replaced.  | تنظیمات تأیید با رمزساز در حساب شما جایگزین شد.             |
| `totp_disabled`          | Authenticator verification was disabled.             | تأیید با رمزساز در حساب شما غیرفعال شد.                     |
| `email_added`            | A primary email address was added to your account.   | نشانی ایمیل اصلی به حساب شما اضافه شد.                      |
| `email_replaced`         | Your primary email address was replaced.             | نشانی ایمیل اصلی حساب شما جایگزین شد.                       |
| `email_removed`          | Your account's primary email address was removed.    | نشانی ایمیل اصلی از حساب شما حذف شد.                        |
| `email_verified`         | Your primary email address was verified.             | نشانی ایمیل اصلی حساب شما تأیید شد.                         |
| `mobile_added`           | A primary mobile number was added.                   | شمارهٔ همراه اصلی به حساب شما اضافه شد.                     |
| `mobile_replaced`        | Your primary mobile number was replaced.             | شمارهٔ همراه اصلی حساب شما جایگزین شد.                      |
| `mobile_removed`         | Your primary mobile number was removed.              | شمارهٔ همراه اصلی از حساب شما حذف شد.                       |
| `mobile_verified`        | Your primary mobile number was verified.             | شمارهٔ همراه اصلی حساب شما تأیید شد.                        |
| `role_granted`           | A role was granted on your account.                  | نقشی به حساب شما اختصاص یافت.                               |
| `role_revoked`           | A role was removed from your account.                | نقشی از حساب شما حذف شد.                                    |
| `mfa_backup_issued`      | MFA backup codes were issued for your account.       | کدهای پشتیبان احراز هویت چندعاملی صادر شدند.                |
| `mfa_backup_regenerated` | Your MFA backup codes were replaced.                 | کدهای پشتیبان احراز هویت چندعاملی جایگزین شدند.             |
| `mfa_backup_revoked`     | Your MFA backup codes were revoked.                  | کدهای پشتیبان احراز هویت چندعاملی شما باطل شدند.            |
| `mfa_backup_used`        | One of your MFA backup codes was used.               | از یکی از کدهای پشتیبان احراز هویت چندعاملی شما استفاده شد. |
| `arc_issued`             | Account recovery codes were issued.                  | کدهای بازیابی حساب صادر شدند.                               |
| `arc_regenerated`        | Your account recovery codes were replaced.           | کدهای بازیابی حساب شما جایگزین شدند.                        |
| `arc_revoked`            | Your account recovery codes were revoked.            | کدهای بازیابی حساب شما باطل شدند.                           |
| `repair_granted`         | Permission was granted to repair one sign-in factor. | برای ترمیم فقط یک عامل احراز هویت حساب شما مجوز صادر شد.    |
| `repair_password`        | Account repair replaced your password.               | گذرواژهٔ شما در فرایند ترمیم حساب جایگزین شد.               |
| `repair_passkey`         | A new passkey was registered during account repair.  | در فرایند ترمیم حساب، یک کلید عبور جدید ثبت شد.             |
| `repair_totp`            | Account repair replaced your authenticator setup.    | در فرایند ترمیم حساب، تنظیمات تأیید با رمزساز جایگزین شد.   |

Keep unapproved locale/channel lanes gated. Independent qualified Persian
security and legal reviewers must record sign-off against the exact candidate
revision and lane. Back-translate against the committed events: distinguish
account recovery codes, MFA backup codes, contact OTPs and deletion reclaim;
no wording should imply proof of identity, a completed repair or confer access.
Review email subject, plain text and RTL HTML and SMS previews for script/joiner
preservation, mixed direction, lock-screen disclosure, and phishing resistance.
This editorial pass is not qualified approval or actual receipt, and no SMS
route or delivery test is authorized by it.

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

**DP-04 owner inputs, non-secret only:** relay/service and dedicated profile IDs;
exact hostname, egress scope, port, TLS mode, verification hostname and system or
private trust profile; authorized ASCII envelope `MAIL FROM`, visible `From` and
stable Message-ID domain. Supply a documented capability reference for verified
TLS/AUTH, actual permitted sender/recipient domains, post-TLS `SMTPUTF8` with
downstream EAI support or an explicit ASCII-only decision, and message/connection/
rate/concurrency/timeout limits with reservations for existing traffic. Confirm
bounce/report handling and the [DP-06](#class-a-processing) processor approval.
Do not publish or access credential values. A future authorized relay negotiation
can verify capability; neither that nor final `DATA 250` proves inbox receipt.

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
show a **candidate separate contract**, not a non-OTP notice-template guarantee
or approved entitlement. Their JSON POST wrapper uses `X-API-KEY` and the
following documented SDK fields for the `v1` API:

| SDK Route             | Documented Fields                                                                                         |
| --------------------- | --------------------------------------------------------------------------------------------------------- |
| `/v1/send/bulk`       | `lineNumber`, one `messageText`, `mobiles` array, `sendDateTime` (`null` for immediate, or Unix seconds). |
| `/v1/send/likeTolike` | Same, except positional `messageTexts` array replaces `messageText`.                                      |

The examples show Persian text and `09...` mobile strings. They do not prove
preserved Unicode, segmentation or a one-recipient entitlement on the selected
line. The wrapper returns `{status,message,data}` for both HTTP 200 and 400;
it does not specify generic acceptance, per-recipient outcomes, IDs or billing
fields. VERIFY-specific success rules do not carry over. `GET /v1/send/{messageId}`
and `GET /v1/send/pack/{packId}` describe reports by **known** IDs, not guaranteed
receipt semantics, status finality or lookup after a lost ACK without an ID. No
provider endpoint, credential, account configuration or receipt was exercised.

Keep SMS disabled unless the owner identifies a sanctioned non-OTP notice
template capability, or explicitly approves the separate generic text capability
for these transactional notices with exact text. **DP-05 owner inputs:** named
account/plan and sender-line ID, written entitlement for this non-OTP purpose,
and exact provider contract/version and allowed submit payload for one recipient.
Record exact template IDs/allowed parameters and revision binding for `en` and
`fa-IR`, or approved generic text; canonical number format, permitted carrier/
opt-out coverage, measured or documented Unicode/joiner handling and segments,
payload/rate/concurrency/timeout limits and reserved OTP capacity. Supply billing
unit/currency, failure/unknown charges, enforceable spend/credit cap, authenticated
report schema and finality/correlation/retention (or leave receipts and
reconciliation disabled), and DP-06 approval. Absence of a verified contract or
processor scope keeps mobile disabled; email-only does not close T41A.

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
| `queued`                            | `queued`                          | Claim/reclaim after expired lease only if unmarked; use the bounded DP-07 preflight deferral without changing work.                                                                                                                                                   |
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

**Owner engineering proposal (`DP-06`), not legal or processor approval.** Purpose is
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

Scrub the encrypted destination, message and proof digest at the earliest
permitted hold-aware opportunity once authorized submission is no longer possible
(`accepted`, `delivered`, `failed`, `unknown` or `suppressed`). Reconciliation
cannot rely on scrubbed contents. The proposed maximum ordinary outcome lifetime
is `erase_age_s = 604800` seconds from **original creation** (seven days), including
any separately approved sealed receipt reference. No automatic extension for
`unknown`; no raw replies or permanent attribution index. Clearing content does
not anonymize remaining metadata. No live retention policy is approved yet.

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

**Exact approvals still needed.** Record the controller's purpose and lawful-basis
decision, notices/rights handling, processing assessment and owners; approve the
seven-day ceiling, hold/error handling and any earlier cleanup target; confirm
backup/restore access and expiry, scoped channel/receipt key custody, and the
allowed minimum data for exact-attempt escalation (default: no provider reference).
Any short-lived shared quota accounting needs approval without an account, recipient
or provider-message attribution index. For **each** selected service, obtain the
DPA/processor scope, regions, transfers and sub-processors, and the actual handling
of queued/bounced messages, copies, reports, logs, backups and their retention.
Require tracking/secondary-use exclusion, authorized access, incident reporting,
preservation/deletion procedures and how to verify them. Separate controlled
provider copies from recipient copies outside our control. An unsupported hold,
erasure or processor obligation blocks that route; no unilateral legal exception.

## Operational Parameters

**`DP-07` design direction approved; exact values and quotas below are proposed.**
This is a consistency and initial workload assessment, not a measured throughput
claim or permission to enable the worker. Legacy notifier bounds are a comparison,
not authority to change that worker, T14, T19A, T27 or T27A.

| Parameter                                           | Candidate                                                           | Reason and Limit                                                                                                                                                                                                                                              |
| --------------------------------------------------- | ------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `lease_s`, `preflight_backoff_s`                    | `60`, `10`                                                          | Pre-marker only. Claim at most the number of free send slots; do not lease 50 rows into a local buffer. On deferral wait at least 10s or until the later known quota opening, clamped to `send_until`.                                                        |
| `send_age_s`, `settle_s`                            | `3600`, `120`                                                       | Send cutoff from original creation, not renewal on retry. The marker's outcome deadline may follow the send cutoff; at 120s without evidence it becomes eligible for `unknown` in the bounded reaper, never `failed` or a new attempt.                        |
| `erase_age_s`                                       | `604800`                                                            | Subject to DP-06. `604800 >= 3600 + 120`, so even the latest marker can settle before the ordinary retention ceiling. Holds do not extend submission authority.                                                                                               |
| SMTP, SMS timeout                                   | `15s`, `5s`                                                         | The SMTP candidate matches the legacy default. SMS is conditional on the actual notice contract, not the OTP timeout. Use the smaller of the approved adapter timeout and the remaining committed send budget. Provider I/O never occupies a SQL transaction. |
| Claim batch, markers, automatic post-marker retries | `50`, `1`, `0`                                                      | SQL batch ceiling only; effective dispatch claim is limited to free slots. Never refund or reissue a marker after an uncertain commit or outcome.                                                                                                             |
| Worker SQL budgets                                  | `2s` per lock wait, `5s` total per SQL transaction including commit | Applies only to new worker claim/preflight/result/maintenance. Preserve existing deciding transaction budgets and admission controls. Lock waits can only shrink remaining time; use the shared account lock, fresh read and then the notice row.             |

| Egress Scope                     | Candidate Hard Ceilings (All Replicas and Locales Combined)                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Per account across channels      | One `submitting` notice at a time; 3 markers per rolling minute, 12 per rolling hour. `unknown` continues to consume rate budget for its original window, but does not lock a distinct event out forever.                                                                                                                                                                                                                                                                                    |
| Email channel                    | 4 submitting slots; 6 markers/minute, 120/hour, 600/24 hours, all rolling.                                                                                                                                                                                                                                                                                                                                                                                                                   |
| SMS channel                      | 2 submitting slots; 3 markers/minute, 30/hour, 60/24 hours, all rolling. Maximum one billed segment only if verified for the selected encoding and line; no truncation to fit.                                                                                                                                                                                                                                                                                                               |
| Worker                           | 4 email and 2 SMS send slots deployment-wide, with at most 7 worker DB connections including maintenance, from a separate capped pool and subject to verified PostgreSQL headroom. Actual claim size is at most `min(50, free slots)`; no early batch buffering.                                                                                                                                                                                                                             |
| Provider account, sender or line | Enforce the lower of the applicable ceiling above and the provider's verified window/concurrency limits after reserving the required capacity for existing OTP, registration and deletion traffic. Require an approved hard spend/credit ceiling for chargeable submission; unknown service or cost limits mean no egress. Reserve worst-case approved cost at the marker and do not refund uncertain charges. Counter scope includes every locale/profile sharing the same upstream budget. |

Enforce rate and concurrency admission with the marker, not in the originating
security mutation. Repeat no provider call because a budget check timed out.
Charge every committed marker, including unknown, rejection or known no-send;
scrub or account erasure must not refund a shared limit. Keep shared accounting
non-attributing, under the approved shortest window (at most 24 hours for this
proposal). Take any quota guards in a fixed order after the subject/policy guard
and before the notice row; never acquire a subject lock while holding them.
On quota delay the committed exact work stays `queued` before its cutoff; if
the cutoff expires, record `suppressed`/`send_window_elapsed` and surface the
aggregate reason. Do not silently drop, reroute, exempt the mutation or present
expiry as delivery. Failure to persist mandatory intent still rolls back.

Allowing three worker SQL transactions of 5s plus network budget per attempt
gives up to 30s SMTP / 20s SMS service budgets before poll or scheduling overhead;
4/2 slots correspond to 8/6 attempts per minute **in that simplified model**.
The proposed 6/3 marker caps leave headroom, not a throughput guarantee. No
workload forecast, provider quote or notification load measurement is on record.
Use an initial sizing target below 80% of the proposed hourly and daily caps
(96 email/24 SMS per hour; 480 email/48 SMS per day), or lower if the selected
provider requires it. Obtain expected eligible and suppressed arrival rates,
burst sizes and storage limits. In owned services, test normal traffic and 2x
the approved arrival envelope, timeouts/quota saturation and contact/hold lock
contention; verify exact intent, bounded SQL time, fair progress and visible
expiry without changing the existing security path.

Start with one maintenance worker, up to 50 candidates every 10s (at most 5
candidates/s before contention, not measured capacity). Bound each transaction,
reducing the batch on contention; do not accumulate lock waits for 50 subjects.
Keep held/unreadable candidates from monopolizing batches. Measure scrub/erase lag at the same write
envelope, including suppressed intents that never use egress quota. Recommend a
15m oldest-queued warning, 45m page, and scheduling ordinary erasure one hour
before its seven-day ceiling **if approved under DP-06**. Report holds, outages,
remaining copies and actual misses separately; neither restored clocks nor an
unavailable store justify an extension or a claim that physical erasure occurred.
Explicit owner approval needs provider limits and workload forecasts. Timed
capacity/hold evidence follows authorized owned tests and precedes enablement.
Material limits or budget changes need a new decision.

## Controlled Receipt Tests

**Owner-deferred external plan (`DP-10`); no sends authorized.** First prove immutable submission, rollback,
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

Owner decisions apply to `dbadc0ec4a803428a6999d43220c78213af3b2bf`. Record
subsequent exact approvals by decision ID and referenced evidence, not credentials,
addresses or copies of agreements. No row grants C01 or production authority.

| ID      | Owner Status                                       | Binding Decision or Remaining Evidence                                                                                                                                                                                                                                                                                      |
| ------- | -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DP-01` | **Approved as written**                            | 29-kind allowlist and documented exclusions, including birth, companion, broad authority, passive expiry and no-ops. Reserved downstream producers remain inactive.                                                                                                                                                         |
| `DP-02` | **Approved as written**                            | One verified current primary (email then mobile), unchanged verified alternate for contact warnings, no unverified backup/removed contact or health-based substitution. Durably suppress known absence; rollback on determination or mandatory write failure. Preserve T14, T19A, T27 and T27A.                             |
| `DP-03` | **Conditional**                                    | Direction, link-free content, immutable revision binding, UTF-8 and bilingual structure accepted. Exact catalog and lane approval await independent Persian security/legal review; internal editing is not qualified approval.                                                                                              |
| `DP-04` | **Existing relay preferred; route pending**        | No new provider. Supply named approved relay and dedicated sender/profile, SMTPUTF8 decision and evidence, limits and processor approvals. No credentials accessed or provisioned.                                                                                                                                          |
| `DP-05` | **VERIFY unchanged; notice route pending**         | Prefer separately approved SMS.ir non-OTP capability. Supply exact contract, authorized account/line, Unicode, limits, pricing and status semantics. Mobile remains disabled; no OTP placeholders.                                                                                                                          |
| `DP-06` | **Engineering proposal only**                      | Earliest hold-aware scrubbing, ordinary maximum seven days from creation, no unknown extension, raw replies, attribution index or secondary use. Signed governance/processor terms, provider-copy handling and key custody remain open.                                                                                     |
| `DP-07` | **Design direction approved; parameters proposed** | Scoped PostgreSQL functions, immutable work, one fenced marker, default-off reconciliation. Owner's timers and the proposed quotas, budgets and cleanup targets need exact approval; obtain provider limits and expected workload and then verify with owned services before enablement.                                    |
| `DP-08` | **Authorization pending**                          | `DP-01`/`DP-02` and exact-main validation are recorded. Record independent catalog/lane review, selected provider/processing evidence (`DP-03` through `DP-06`), and exact operational approval (`DP-07`), then explicit authority to implement and verify on `t41a` using owned environments only. No runtime changes now. |
| `DP-09` | **Authorization pending**                          | With applicable DP-08 prerequisites met, record separate permission to author the additive migration and apply it only in the named disposable environment. Confirm owned fresh/upgrade fixtures, restricted roles, reader-first and forward-only checks, and teardown scope. No shared/production DDL.                     |
| `DP-10` | **Deferred**                                       | No external sends. The four-alert receipt plan still needs a separate future decision, destinations/observers and budget. Receipt is an acceptance gate, not a prerequisite to requesting permission for owned sink tests.                                                                                                  |
| `DP-11` | **Deferral approved**                              | No production deployment, credentials, production migration or dependent-writer enablement. T41A-C01 open, T27 enforced, T41C blocked. Not CP05 or T17 authorization.                                                                                                                                                       |

## Acceptance and Handoff

T41A-D01 has a reviewable design, not an approved operational contract. F01,
S01, U01, I01 and X01 need verified implementation evidence; no T41A runtime,
schema, restricted-role, provider or delivery test was run for this package.
B01 remains N/A for the worker, not for independent Persian security/legal review
and actual selected-channel receipt. **T41A-C01 stays open** for the approved
policies, GATE01/GATE02, independent review and receipt. T17's direct T41A
dependency is not satisfied. T27 stays enforced, T41C stays blocked, and no
production activation, merge, or change to other acceptance boundaries is authorized.
