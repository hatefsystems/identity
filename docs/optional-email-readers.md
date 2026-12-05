# Optional email reader inventory (T13)

The contracts below apply to already-admitted accounts. Public registration
currently requires email, mobile, username and a resident UV passkey. The
synthetic mobile-only fixtures use disposable services. Production activation and
retirement of the T27 present-email removal gate remain blocked on [T41C](../.github/tasks/registration-single-contract-tasks.md#t41c).

| Reader or writer                                       | Present email                                                                                                                                                                                                                         | Absent email                                                                                                                                                                                                                                                         | Invalid supplied value                                                                                                                                                                       |
| ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| PostgreSQL and generated sqlc models                   | `users.email` retains stored bytes. The partial unique index reserves exact addresses across live and pending-deletion accounts. Create/read, snapshot and ledger projections carry `*string`.                                        | Migration 6 permits SQL NULL and multiple such rows. `CreateUser` accepts a nil pointer. Equality lookup selects an explicit address.                                                                                                                                | Migration 6 rejects empty and ASCII-space-only values. Migration 13 also rejects other Unicode whitespace-only values on insert and update. Application writers own full mailbox validation. |
| Registration and lifecycle writer                      | `registration.Service` canonicalizes the required submitted address and writes exact email-link evidence. `lifecycle.CreateUser` validates a supplied mailbox.                                                                        | `lifecycle.CreateUser` accepts a nil address internally. The current public registration flow requires email.                                                                                                                                                        | Blank or invalid input fails validation before a mailbox, proof, account or lifecycle event can be created.                                                                                  |
| HTTP bootstrap and profile                             | `profile.Service` reads a minimal snapshot. It reports verification only with evidence for the same account and exact mailbox, using the original verification time.                                                                  | `GET /api/v1/users/me` emits `email: null`, `email_verified: false`, and `email_verified_at: null` for an admitted account.                                                                                                                                          | A corrupt noncanonical snapshot fails the profile read. The browser response adapter rejects missing or blank email.                                                                         |
| gRPC and workload consumers                            | `GetInternalUserInfo` discloses validated present bytes through optional `email = 2` for active and pending-verification accounts.                                                                                                    | `NULL` omits the field. Suspended/banned accounts retain status with both profile values withheld. Missing, pending-deletion and deleted accounts return `NotFound`. Token `user_id` belongs only to explicit USER principals, even for UUID-shaped CLIENT subjects. | A blank or noncanonical email on a disclosable row fails closed. The profile-read audit records sanitized disclosure flags and a workload actor.                                             |
| English/Persian browser                                | Dashboard, profile and admin render present mailboxes LTR. Names use automatic direction. Admin UUID/revision stays LTR.                                                                                                              | Dashboard and profile use the localized email absence message, generic profile heading and saved-name absence text. Admin distinguishes explicit NULL from an omitted PII field.                                                                                     | Portal and admin DTO adapters reject whitespace-only addresses while preserving valid bytes.                                                                                                 |
| Named passkey login and anonymous email-based recovery | Exact canonical SQL lookup plus protected current primary-email evidence. One-use ceremonies bind that evidence and recheck it under the account lock.                                                                                | Unknown, absent or unverified selection gets the existing decoy behavior. Empty body or omission selects discoverable passkey login. Password login uses admitted username. Contact codes are not a login method.                                                     | An explicitly supplied blank or null email is a bad request. Invalid email never starts discoverable login, generates an email digest or selects a real recovery subject.                    |
| Contact and factor maintenance                         | Protected evidence binds the account, purpose, channel, method and canonical destination. Email changes revoke old authority and invalidate prior proof. Named authenticator metadata and TOTP labels may use an existing mailbox.    | Contact snapshots keep absence; existing WebAuthn RP-scoped handle and TOTP account reference are technical labels. They grant no new identity. A missing email destination cannot authorize proof delivery. T27 still gates present-email removal.                  | Supplied invalid destinations fail at canonicalization. No empty email blind index.                                                                                                          |
| Audit capture, signer and legal lookup                 | The recorder captures the shared email blind index at event time. A queued captured value remains stable across contact changes. Existing signer fallback is used for older records without captured attribution.                     | The recorder marks known absence and the signer retains the account reference with a NULL blind index even if email is later added. Signed ledger bytes, event types and versions are retained.                                                                      | `ComputeEmail` validates the mailbox before hashing. Invalid data cannot create an empty-email digest or successful disclosure.                                                              |
| Lifecycle outbox and consumers                         | Events carry account UUID, revision, status where applicable and changed field names. Email changes report metadata only.                                                                                                             | Same envelope and account attribution. No fabricated address, identity inference or row backfill.                                                                                                                                                                    | Existing validators reject unknown fields and versions. Keep v1/v2 and legacy deletion adaptation readable.                                                                                  |
| Deletion notifications and SMTP                        | Initiation freezes the validated primary recipient and separately stored backup recipient. Worker decrypts and validates the bound recipient/role, token and deadline; v1 reads as English and v2 retains its stored locale/template. | An explicitly stored valid backup retains its backup role. With no available destination, initiation fails before the deletion mutation. The worker uses the frozen recipient, without retrying on a different mailbox or silently switching to SMS.                 | Invalid primary/backup addresses or malformed queued payloads fail closed. Queued bytes and absolute deadlines are kept through retry and rollback.                                          |

[API contracts](api-design.md) · [Rollout and rollback](devops-operations.md#optional-email-reader-rollout-t13) · [Localization](localization.md#absent-email-and-display-name)

## Verification

The checkout was clean at `ce09793384e13408f1e710db759bae77b8129e5d`.
The local runtime checks used Node 24.18.0, npm 11.21.0, Go 1.26.5,
golangci-lint 2.12.2, GCC 14.2.0, and Playwright 1.64.1. Disposable database
checks used PostgreSQL 16 with Redis 7 and NATS JetStream 2.10. The restore
drill used matching PostgreSQL 16.16 clients from the local PostgreSQL image.

| Criterion | Observed evidence                                                                                                                                                                                                                                                                                                                                        |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| T13-F01   | Real PostgreSQL/sqlc nullable rows, live HTTP bootstrap and mTLS gRPC. Field 2 retains optional presence. Active/pending-verification profiles preserve stored bytes, suspended/banned profiles withhold contact and name, and deleting/deleted profiles return NotFound.                                                                                |
| T13-S01   | Named passkey and recovery reject absent, unverified and replaced associations as authority. Blank input fails and produces no empty-email blind index. A UUID-shaped CLIENT remains a workload principal. Audit capture and signing preserve account references and captured absence.                                                                   |
| T13-U01   | Go and web unit vectors cover present values, NULL/explicit presence, malformed and whitespace-only inputs, redaction and disclosure metadata.                                                                                                                                                                                                           |
| T13-I01   | Portal and security suites exercise disposable database-backed registration, profile/contact/HTTP, mTLS, audit, notification, and lifecycle readers. The browser checks use an admitted synthetic mobile-only row.                                                                                                                                       |
| T13-X01   | Migration 13 refuses an existing blank without altering the row or advancing lineage. The same nullable SQL projection reads the fixture before and after installation. Rejected Down leaves lineage and stored/queued bytes intact. Existing signed audit, lifecycle v1/v2, and notification v1/v2 checks cover stable attribution and frozen delivery. |
| T13-B01   | Real Chromium in `en` and `fa-IR` checked the localized absent mailbox and absent display name, explicit accessible names, exact present mailbox text and LTR direction, keyboard focus, responsive light/dark layouts, structural masking, and no-JavaScript shell privacy.                                                                             |

The commands below ran from the workspace root with the CI toolchain
versions and uncached Nx targets.

```bash
npm exec -- nx run identity-api:lint --skipNxCache
npm exec -- nx run identity-api:lint --skipNxCache --args='--build-tags=integration'
npm exec -- nx run identity-api:test --skipNxCache
npm exec -- nx run identity-api:test-race --skipNxCache
npm exec -- nx run identity-api:vet --skipNxCache
GOFLAGS=-tags=integration npm exec -- nx run identity-api:vet --skipNxCache
npm exec -- nx run identity-api:test-portal-fixture --skipNxCache
npm exec -- nx run identity-api:sqlc-vet --skipNxCache
npm exec -- nx run schemas:lint --skipNxCache
npm exec -- nx exec -p schemas -- node --test "$PWD"/.github/scripts/*.test.mjs
npm exec -- nx run-many -t lint -p web,ui --skipNxCache --args='--max-warnings=0'
npm exec -- nx run web:test --skipNxCache --ci --runInBand --coverage
npm exec -- nx exec -p web -- tsc --project "$PWD/apps/web/tsconfig.spec.json" --noEmit
npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/portal-harness.mjs" --integration-target=test-retention-integration
npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/portal-harness.mjs" --integration-target=test-security-db
npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/portal-harness.mjs" --integration-target=test-portal-integration
npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/portal-harness.mjs" --integration-race-package=./internal/recovery
npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/portal-harness.mjs" --integration-race-package=./internal/webauthn
npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/portal-harness.mjs" --integration-race-package=./internal/audit/signer
npm exec -- nx run web:test-portal-browser --skipNxCache
npm exec -- nx run web:test-admin-browser --skipNxCache
npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/check-documentation.mjs" --references-only
git diff --check
```

Ran `npm exec -- nx run schemas:generate --skipNxCache` and
`npm exec -- nx run identity-api:sqlc-generate --skipNxCache` twice, following the
workflow's `diff -ru` check against copies of `apps/identity-api/internal/db`,
`libs/schemas/gen/go`, and `libs/schemas/gen/ts`. All three generated trees
matched. Workspace verification used the resolved `identity-api`, `schemas`,
`web`, and `ui` project targets.

- Go lint and vet passed with and without integration tags. Go unit and race
  targets passed, along with the fixture test, SQL vet, protobuf lint,
  code generation, and API/web builds used by browser acceptance.
  Database-dependent checks skip in the plain Go unit environment and run in
  the allowlisted integration targets.
- Release/container policy tests passed 524 tests with zero skips. Web/UI
  lint and web type checking passed. The web suite passed 1,331 tests across
  41 suites with zero skips.
- Owned-service integration passed `test-retention-integration` (355 tests across 3 packages), `test-security-db` (3,536 tests across 22 packages), and `test-portal-integration` (4,624 tests across 21 packages), each with zero skips and confirmed teardown. The recovery,
  WebAuthn and signer race runs passed 83, 343 and 59 tests respectively, each
  with zero skips and confirmed teardown.
- Both Chromium Nx targets passed in English and Persian with zero automated skips and confirmed teardown. Portal evidence reported 18 and 18 checks and 40 and 40 viewport/theme observations respectively. Admin recorded 70 and 70 layout observations and confirmed unchanged browser source in both locales.
- Runtime verification source fingerprint was `574dc32c5e67228ea56c46b7fc6053293df3014cbedac7f7885ba8ef5cde6587`. Portal integration and the race runs used `2d76dfcf12a209fde7887f30d133c56294133e1e1d6bd0e60f3a90572a66cf62` before a migration test-only sentinel count correction. The security database run verified the updated lineage. The final portal run used `e17d9476336576005de0e6e07c7fb7868de22f3bdea13497371334fc7445b848` with a distinct private-name test marker. Production source and generated outputs were identical across these runs. This evidence and the backlog update were recorded after browser teardown.
- The retries corrected migration fixture lineage/counts and a test's escaped
  Unicode input. Initial timing failures in web and Go unit checks passed on
  retry. The first English portal run completed and tore down before Persian
  startup hit a rootless Docker port collision. Local retries used checked,
  explicit loopback ports for the disposable containers. An admin retry
  stopped during a legal layout screenshot and confirmed teardown. The Persian portal retry used a unique private-name fixture after the previous marker matched public catalog text on an anonymous shell. Final Docker checks confirmed removal of run-owned containers and networks.
- Independent assistive-technology, native zoom and platform evidence and
  production provider/deployed-reader acceptance were outside these automated
  runs. The T27 gate remains enforced. T41C remains blocked on independent
  lifecycle verification, receipt and owner approval.

### Native Linux desktop observations

On 2026-11-29, a disposable Linux Xorg/Xfce session ran headful Chromium
156.0.8078.4 against the production-built portal and real disposable API
services. The source fingerprint at both ends was `86a652ff099bf3f43f8906995e7b01664cd153cb2f841aebfb4d3cf92d78cc4c`
and the web build ID was `V7_Jh8XV3oXVrGm6-to8A`. Both English and Persian passed the
scoped observations below. The commands and sanitized measurement records
are in the local workspace.

```bash
bash /workspace/work/t13-native.ViXJYb/run.sh
bash /workspace/work/t13-text-scale.IvJP10/run.sh
```

- Actual browser zoom shortcuts reached 200% and 400%. Dashboard overview
  and profile retained the truthful absent states without horizontal overflow
  at effective widths of 660 and 330 CSS pixels respectively. The present
  mailbox kept its exact text and LTR direction during the zoom check.
- Xfce's native 144 DPI font setting produced a Chromium device pixel ratio
  of 1.5 in both locales. The overview and profile retained the absent states
  and fit their viewports at that setting.
- An actual background-tab transition cleared the private portal view.
  Returning to the tab restored the authorized view with no stale mailbox.
- Native Back navigation reopened the truthful profile. Chromium did not
  restore it from the back/forward cache and reported `no-store` and a
  network request as reasons. The follow-up below tested a cacheable control
  and history return after session expiry.

Both harness runs exited 0 and confirmed teardown. A Docker inventory check
found zero test-owned containers or networks.

### Native history after contact change and session expiry

A follow-up used headful Chromium 156.0.8078.4 on a disposable Linux
Xorg/Xfce session with a fresh browser and disposable API services for each
locale. Chrome's native history was driven through its DevTools navigation
API. The probe recorded trusted `pageshow` events and the browser's navigation
timing reasons. It passed in English and Persian.

- Two cacheable loopback control pages restored on Back and Forward with
  `pageshow.persisted=true` in the same browser and tab.
- The private profile sent `Cache-Control: private, no-store`. On Back after
  removing the fixture mailbox while away, Chromium made a fresh history
  navigation with `pageshow.persisted=false`. It reported
  `response-cache-control-no-store` and
  `response-cache-control-no-store-with-js-network-request`. Bootstrap returned
  `email: null`, `email_verified: false` and `email_verified_at: null`.
  The profile showed the localized absent-email message and an empty
  display-name input. The old mailbox stayed absent.
- A separate history entry for a fixture with a mailbox was revisited after its
  Redis session expired. Bootstrap returned 401, the localized passkey sign-in
  prompt appeared, and the private view and old mailbox stayed absent.

This records the observed cache exclusion and privacy behavior for the private
route. A cached private-profile restore was outside the observed path. The
cache policy remained in force for the entire test.

```bash
bash /workspace/work/t13-history.Wzmm75/run.sh
docker ps -a --filter label=ldp.run --format '{{.Names}}'
docker network ls --filter label=ldp.run --format '{{.Name}}'
```

The run exited 0 with both locale journeys complete and no skips, against
commit `45f00b08240df43907d74fa865b1e0b6316dc5b3`, source fingerprint
`9a80187796c96f440b0df250871310939a52926e9ade0c67e9c1c2d24b891775` and web build
`V7_Jh8XV3oXVrGm6-to8A`. Both locale reports confirmed teardown. The Docker
inventory returned no run-owned containers or networks, and the harness
removed both browser profiles. Earlier attempts corrected the probe's history
driver and put session expiry before fixture email removal so the expiry
helper retained its ownership guard.

### Native screen-reader and keyboard observations

The optional Debian 13 [native review installer](../tools/localization/install-native-desktop-deps.sh)
downloads packages verified against signed Debian repository metadata into a
workspace-local directory. The workspace install script invokes it for this
environment. The installer was checked with a fresh destination, a repeat
install and these version checks.

```bash
bash -n tools/localization/install-native-desktop-deps.sh
bash tools/localization/install-native-desktop-deps.sh /workspace/identity-tooling/native-a11y
source /workspace/identity-tooling/native-a11y/activate
orca --version
speech-dispatcher --version
espeak-ng --voices=fa
bash /workspace/work/t13-orca.doCoIx/run.sh
bash /workspace/work/t13-orca.SXUq8o/run.sh
```

The disposable Xorg/Xfce review paired Chromium 156.0.8078.4 with Orca 48.1,
AT-SPI 2.56.2 and Speech Dispatcher 0.12.0. The latter ran with the eSpeak NG
module and an isolated null audio output. Native Tab and Enter opened Profile,
and native Tab reached its empty display-name field. Orca generated speech for
the field label, the saved name's absent state and the absent-email explanation
in English and Persian. The portal showed no stale mailbox after fixture email
removal. The test checked Orca's speech text before audio output.

Package-path and audio setup retries preceded the measured run. The combined
run passed the English journey and exited 1 during Persian verification.
A fresh Persian-only run passed and exited 0. Both successful journeys used
web build `V7_Jh8XV3oXVrGm6-to8A` and source fingerprint
`15ef628668e177be278b1444b4c3ea88f12a8b243f6f4da2db357b5572b5a5df` before
this evidence and installer were added. Both confirmed fixture teardown.
No run-owned containers or networks remained, and the desktop sessions and
temporary browser profiles were removed.

### Independent accessibility review

T13-C01 remains open for pre-launch release acceptance. On 2026-11-29, the
project owner deferred the independent human review to that phase. No reviewer
is currently assigned. Before release, the assigned reviewer needs to record
the assessment required by [the UX audit release gates](localization.md#ux-audit-release-gates).
Use a disposable fixture with absent email and display name in both locales.
Use native Tab, Shift+Tab and Enter to reach Profile and navigate the form.
Record the focus order and visible focus, the screen reader's announcements
for the absent-email message, saved-name state and display-name input, and
whether the controls remain usable at native zoom and supported system text
scaling. With the present-email fixture, record whether the mailbox reads in
LTR order and retains its exact text. Include the reviewer, platform, browser
and assistive-technology versions and both locale outcomes.

The history test records the private route's observed Chromium cache exclusion.
A cached private-profile restore remains unobserved. Preserve the private
route's `Cache-Control: private, no-store` policy during release verification.
[The backlog](../.github/tasks/registration-single-contract-tasks.md#t14) allows
T14 development to proceed on the verified T13 contract while release acceptance
is pending. T41C owns production activation and the T27 present-email removal
gate remains in effect.
