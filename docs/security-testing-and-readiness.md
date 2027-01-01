# Security Testing and Readiness

## Evidence Boundary

Documented 2026-11-24 against source HEAD
`85abb13a27196c229efa7f59d7ef5beebb1d7e49`, initially clean. The planning source
object `f9d2119ff15927d382d860b7f62584682c5b5f31` is unavailable, so findings were
re-inspected rather than carried forward as an unchanged-source claim. Dated
acceptance in existing guides and local backlog retains its original date,
source/toolchain/count/teardown meaning; it is not this delivery's runtime evidence.

This delivery changes documentation and backlog only. Application, test source,
runtime configuration, migrations, manifests/Nx targets, database operations,
deployment and Git mutations are out of scope. No application task is completed
by this review. Target controls are Planned/Blocked pending separately authorized
implementation and independent evidence. [Policy](authentication-and-recovery-policy.md)
owns SEC01-SEC16; [assessment](security-architecture-assessment.md) owns F01-F12;
[backlog](../.github/tasks/registration-single-contract-tasks.md) owns execution;
[alignment](documentation-alignment-report.md) records this documentation pass.

## Required Test Matrix

These are mandatory **future implementation/release evidence**, not tests executed
in this documentation work. Each case needs source-bound inputs, observed results,
zero mandatory skips and completed owned-service teardown. Mocks model errors;
real primary SQL/HTTP and browser boundaries remain separately required.

| ID     | Control / Observable Required Cases                                                                                                                                                                                                                                                                                   | Evidence and Owners                                                                                                                                                                                    |
| ------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| TEST01 | Mandatory immutable username on every production-human birth/admission; explicit current verified unique primary-email selection; absent email remains NULL; mobile never silently selects login; surviving reservations hold through suspend/deletion.                                                               | Unit Unicode, NFC length and fingerprint checks. Exercise the approved 4-letter minimum and 40-code-point cap at HTTP and restricted SQL assignment boundaries. SEC01, T01/T03/T04A/T04B/T18A/T31/T32. |
| TEST02 | Zero/one/many real-key accounts and absent accounts expose no named credential inventory by count/length/transports/response size; timing distributions measured without claiming universal constant time. Discoverable login preserved.                                                                              | Unit decoys/options; real HTTP content/length and statistical probes; SEC01/SEC02, T18A, F03.                                                                                                          |
| TEST03 | Password/passkey primary required. UP without actual UV, enrollment inventory, new-device UV as old ownership and contact-code-only normal login all denied. Actual primary/UV evidence is server-earned.                                                                                                             | Unit WebAuthn vectors/PHC bounds; real HTTP UV false/true, current-policy admission and password non-owner cases; SEC02, T16A/T18/T20.                                                                 |
| TEST04 | Required independent MFA after both password and UV-passkey primary; preauth cannot open portal/OAuth/admin. TOTP and backup completions record distinct evidence, no `TOTP=true` for backup, unchanged original `auth_time`.                                                                                         | Unit policy matrix; SQL one-winner preauth/backup/TOTP consumption and HTTP session issuance; SEC03, T21A/T28B.                                                                                        |
| TEST05 | Privileged admission checks actual approved hardware provenance and independent backup, at role assignment and each use boundary. Reject unknown attestation, unsupported/revoked device evidence, UV/AAGUID/BE-only claims, consumer ARC/contact recovery, backup downgrade and support/admin override.              | Unit policy/evidence denial; real role/login/token/gRPC fences; physical provenance/independence review; SEC04, T17A/T42C.                                                                             |
| TEST06 | Negative account, purpose, factor, family/generation, JKT, session, destination-association and policy/security-version substitution at every earning and consuming endpoint. Invalid probes cannot burn another account's authority.                                                                                 | Unit bindings/vectors plus real SQL/HTTP cross-account tests; SEC05/SEC06/SEC10, T22A/T28/T29.                                                                                                         |
| TEST07 | At least 128 random bits, distinct HMAC family domains/account/generation, unknown key/version denial, no low-entropy password-KDF reinterpretation. ARC never appears in email/SMS/logs/cache/browser storage. Existing untyped artifacts are inventoried and approved handling observed.                            | Unit CSPRNG/domain vectors; SQL unique one-use/gen revocation; transient viewer/browser artifact inspection; SEC05/SEC14/SEC15, T28A/T38.                                                              |
| TEST08 | Fresh password-and-eligible-old-contact ARC issuance purpose for password-only account; required full MFA preserved elsewhere. Stale session, generic deletion/enrollment proof, repair grant, result receipt and contact-only issuance denied. Regeneration invalidates derived grants without clearing barrier.     | Real SQL/HTTP issuance/uncertainty/regeneration races and one-use viewer; SEC05/SEC07, T28A.                                                                                                           |
| TEST09 | ARC plus fresh eligible old-current contact earns one factor-bound repair only. ARC alone/OTP alone/expired-spent-revoked-cancelled-unknown evidence fails. No normal/OAuth/admin/legal/contact/deletion/general-Step-up authority.                                                                                   | Unit complete admission matrix; real SQL grant consume and HTTP all forbidden routes; SEC06, T28C/T29.                                                                                                 |
| TEST10 | Password and one-passkey repair preserve unrelated uncompromised credentials; new passkey UV mandatory. TOTP repair also requires pre-existing primary; old TOTP remains until verified atomic replacement, including cancelled/expired/failed/lost-result staging.                                                   | SQL/HTTP per-factor success/deny, rollback and current-factor login; SEC06/SEC10, T29A-T29C.                                                                                                           |
| TEST11 | Repair commits barrier durably; new ARC/challenge/pool/time/contact/refresh/pre-repair session cannot clear it. All alternate password/passkey/MFA endpoints reject factor-changing bypass across replicas/restarts. Repaired password-only fresh login clears; MFA-required repaired password only preauth does not. | Real multi-session/replica restart integration, property state machine and conflicting management races; SEC07, T16A/T21A/T23A/T24-T26/T29A-T29C.                                                      |
| TEST12 | Contact cooldown boundary immediately before/at/after 24h, trusted initial exemption, unknown provenance denial, replacement/re-add/reverification without bypass, last eligible contact protection and in-flight association fencing. Display zone/locale never changes UTC eligibility.                             | Unit trusted clocks/history properties; real SQL/HTTP concurrent contact/repair and bilingual boundary display; SEC08/SEC15, T27A/T28C/T41C.                                                           |
| TEST13 | Redis forged session/preauth/factor/replay records grant nothing; loss/flush/failover cannot make TOTP unseen or reset critical budgets. SQL errors deny authority; caches cannot provide fallback earning.                                                                                                           | Fault-injected real SQL/Redis/HTTP cross-replica tests, durable budget/replay inventories; SEC09, T16A/T19A/T21A/T42A.                                                                                 |
| TEST14 | After slow hash/native verification/lock waits, exact live session/proof/grant/JKT/status/versions/deadline/policy are finally checked in the deciding transaction. Expiry/revocation/role/contact changes win safely against repair/deletion/enrollment.                                                             | Deterministic SQL barriers/locks, Linux CGO races, one-winner consume/conflicting mutation; global lock-order/deadlock tests; SEC10, T22A/T28-T33, F02/F08.                                            |
| TEST15 | Unknown commit/provider send produces bounded uncertainty, never automatic retry/new session/proof refund/new account. Read-only reconciliation reports committed/absent/unknown without secret or authority. Known noncommit does not relax new evidence requirements.                                               | SQL commit/network loss and provider ambiguity injection; same-key HTTP receipts/browser interruptions; SEC11/SEC13, T19A/T28-T33/T41A.                                                                |
| TEST16 | Deletion's existing stronger authorization joins exact grant/session/deadline to transaction; grace remains 30 days; holds/reservations/retained factors persist. Password/mobile reclaim has independent verified notifications and factor proof, no ARC/backup/repair reuse or normal session.                      | Real SQL/HTTP hold/purge/reclaim conflicts, exact deadlines and absent-email/password/mobile lifecycle; SEC12, T30/T41C.                                                                               |
| TEST17 | One registration service and atomic birth: required names/birthday/gender/username/contact/credential choice/location/legal evidence; no code-only account or automatic `both` downgrade. Known fresh birth alone issues expected subject/same-key session; receipt/replay/lookup never authenticates.                | Unit final validators/keyed password fingerprints; SQL duplicate/constraint/uncertain commit; HTTP/browser once-only bootstrap and failed-delivery ordinary login; SEC13/SEC15, T31-T37.               |
| TEST18 | Exact same-snapshot private revisions, decimal-string precision, authorized grants/no-ops/statuses and encryption bindings. Current optional email presence, nullable account attribution, signed formats and metadata-only readers remain compatible.                                                                | Protobuf generation/wire tests; real SQL/gRPC/RBAC snapshot/conflict tests; event privacy assertions; SEC14, T15/T40/T41B.                                                                             |
| TEST19 | Notification contracts/readers precede writers; exact recipient/token/locale/template/deadline survive retries/rollback; queued/accepted/delivered/unknown distinct. Absent-email/mobile support never uses empty digest or fabricated email.                                                                         | Unit v1/v2 readers; real SQL/worker/provider failure; observed independent receipt and redaction; SEC11/SEC12/SEC14, T40B/T41A.                                                                        |
| TEST20 | En/fa-IR desktop/tablet/mobile light/dark login/preauth/backup/lost-factor/repair/viewer/management/deletion journeys preserve stable key/provider/ceremony and absolute deadlines. Native operations explicit; preference changes replay no API work; screenshots structurally mask secrets/private fields.          | Fresh production real-API browsers, keyboard/accessible-name/focus/reflow/contrast assertions, manual AT/native device gates; SEC15, T34-T39.                                                          |
| TEST21 | Durable OAuth grant/code/refresh/client-assertion/replay and original auth evidence; confidential clients authenticate on applicable exchanges; complete interactive authorization/consent with exact redirect/PKCE/issuer/nonce/scope. Recovery/preauth/CLIENT cannot become normal user authority.                  | Real SQL/HTTP token/consent/client cases; external consumer `(iss, sub)` and privileged evidence fences; SEC16, T42A-T42C.                                                                             |
| TEST22 | Stale replicas, acknowledged-write loss, failover split-brain and restored snapshots never resurrect credentials/spent codes/replay/barriers/policy. Primary-only authority reads/fencing and independent rollback evidence or safe affected-authority invalidation observed before quarantine opens.                 | Controlled failover/backup-restore tests with post-backup security mutations and independent witness; security ops review; SEC09/SEC16, T42D.                                                          |
| TEST23 | Stuffing/spraying/enumeration, phishing, mailbox/SIM/code theft and correlated vault compromise, browser-key/session theft, substitution/replay/stale evidence, concurrent roles/repairs/MFA downgrade, SQL/Redis insider/rollback, privacy/audit and recovery DoS addressed.                                         | Threat-linked abuse/property/fuzz campaigns, SAST/DAST/dependency/secret/supply-chain/container scans and penetration testing; all SEC IDs, T42, threat model.                                         |

## Release Gates

G01 records the owner's design approval of 2026-11-26. The remaining gates
retain their individual implementation and evidence requirements. T04A verifies
the approved username policy against isolated PostgreSQL. Its results support
development. G14 requires separate actual-target evidence under T04B before
public launch. Local historical passes retain their original source and scope.

| Gate                          | Required Decision / Observation                                                                                                                                                                                                                                                                                                                                                                                               | Status and Owner Boundary                                                              |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| G01 Policy/ADR                | Owner approves delivered policy, full architecture, documents and revised backlog; separately authorizes bounded implementation.                                                                                                                                                                                                                                                                                              | Approved under [CP01](../.github/tasks/registration-single-contract-tasks.md#t01).     |
| G02 SQL ownership             | Persisted evidence/consumption/replay/limit inventory, common final-check protocol/global lock order, custody and rollback design accepted.                                                                                                                                                                                                                                                                                   | Planned/Blocked, security and database owners.                                         |
| G03 MFA/privileged/recovery   | TEST03-TEST11 complete with truthful evidence, hardware/backup admission, restricted authority and deliberate total-loss denial.                                                                                                                                                                                                                                                                                              | Planned/Blocked, authentication/security owners plus physical-device reviewer.         |
| G04 Contact/barrier           | TEST11-TEST14 prove durable alternate-endpoint barrier, 24h provenance/cooldown and last eligible destination under conflicting mutations.                                                                                                                                                                                                                                                                                    | Planned/Blocked, authentication/contact owners.                                        |
| G05 Password/mobile lifecycle | Independent recovery, verified-destination readers/notifications, exact deletion/reclaim, receipt and audit coverage; only then T27 email-removal retirement/mobile-only activation.                                                                                                                                                                                                                                          | Planned/Blocked; keep current safety gate and defaults disabled.                       |
| G06 Registration/consumer     | Single atomic birth/fresh-only session, complete validators/legal versions and durable IdP/client/consumer admission; no receipt login.                                                                                                                                                                                                                                                                                       | Planned/Blocked, registration/IdP/consumer owners.                                     |
| G07 Security restore          | Primary reads/replication/failover fencing and post-backup security-state rollback prevention or safe invalidation, not session flush alone.                                                                                                                                                                                                                                                                                  | Planned/Blocked, database/security operator and independent reviewer.                  |
| G08 Independent review        | Independent architecture and authentication/authorization/recovery abuse penetration review; privileged categories explicitly tested; no unresolved critical/high authority findings.                                                                                                                                                                                                                                         | Not Run; reviewer independent of implementation, not assigned by test execution.       |
| G09 Scanning                  | SAST/DAST, dependencies/secrets/supply-chain/container/image provenance; triaged results bound to final source/image.                                                                                                                                                                                                                                                                                                         | Not Run in this scope; CI/security/release owner.                                      |
| G10 Catalog/legal readiness   | Verified T07 provenance and coverage for the catalog used at launch. Approved legal versions/links, retention/basis/vendor/transfer inventory and sign-off.                                                                                                                                                                                                                                                                   | Not established by repository inspection; governance/data/legal owners.                |
| G11 Provider/platform         | Real email/SMS independently received, correct selected-provider failure behavior; physical Windows Hello/security keys/USB/hybrid/native prompts verified.                                                                                                                                                                                                                                                                   | Not Run; provider/device owners. Virtual authenticators/accepted sends do not pass it. |
| G12 Persian/accessibility     | Independent professional Persian security/legal wording and native AT/keyboard/browser zoom/platform interruption review.                                                                                                                                                                                                                                                                                                     | Not Run; qualified reviewers. CSS/headless approximations are not native evidence.     |
| G13 Deployed ingress          | HTTPS nonce/SSR/CSP/Server Actions/strict cookies/font/Origin/proxy/redaction and every-replica rollout/compatible queued-reader rollback.                                                                                                                                                                                                                                                                                    | Not Run; deployment/security operators. Local containers are not deployed evidence.    |
| G14 Username namespace launch | [T04B](../.github/tasks/registration-single-contract-tasks.md#t04b) verifies the approved artifact fingerprint, both length limits, the exact six reservations and key provenance, complete authorized read-only inventory of the actual target, no-split and protected evidence. Verify a newly provisioned zero-account baseline on the actual database. Installation, activation and deployment require separate approval. | Blocked. Production access, observed inventory and activation evidence pending.        |

Exceptional risk acceptance must name the finding/threat/invariant, exact source
and exposure, severity and affected populations, compensating controls, accountable
owner, expiration/review date and explicit owner approval. It cannot be implied by
a task checkbox or green CI. Unresolved critical/high authentication, recovery,
authorization, credential or session findings block normal launch; exceptional
handling requires the explicit recorded process, never silent acceptance. No
support override or higher-assurance recovery procedure is approved by that text.

## CI execution authority

`.github/workflows/identity-api.yml` and the resolved Nx projects remain the
command and toolchain authority. Node is `.nvmrc` `24.18.0` and workflow
`node-version: '24'`. Go is `1.26.5` in `apps/identity-api/go.mod` and workflow
`1.26.x`. golangci-lint is workflow `v2.12.2`. Nx is `23.1.0`. Node `24.18.0`
currently provides npm `11.21.0`. The workflow selects Node 24 and does not pin
the npm patch separately.

Every independent agent command must use its verified installed environment
prefix. Do not install workspace tools or change global or startup files to
repair PATH.

The required real-service inventory remains eight integration suites and
thirteen race packages, enumerated in
[operations](devops-operations.md#automated-portal-acceptance) and
[automated validation](admin-operations.md#current-bundle-requirements).
Assertions, expected inventories, zero-skip rules, source and generated
artifact identity, teardown, and release authority are unchanged.

Repository execution policy is the CI-driven development section of `AGENTS.md`.
The focused local pass, the workflow job for each hosted gate, and the commit,
push, dispatch, and watch loop are defined only in
`.agents/skills/task-verification/SKILL.md`. Load that skill for code,
configuration, and test work. Historical command logs and acceptance tables
below keep their original dates, sources, and results.

T42 adds missing property, fuzz, abuse, failover, and security-review evidence.
That evidence is not implied by a green workflow, and this policy does not
implement those prerequisites or weaken CI. G02–G14 and the localization UX
audit gates remain explicit until their owners record them.

## T19 Contact Code Purpose Isolation

**T19-C01 completed, 2026-12-03.** The verified implementation is
`8dccd22ff386bc4f35a83ae36161699a09a3e1c7`. Both [exact-head dispatch 47203547306](https://github.com/hatefsystems/identity/actions/runs/47203547306)
and [PR run 47203570700](https://github.com/hatefsystems/identity/actions/runs/47203570700)
passed all 33 applicable jobs. Image publication was the sole skip and is not
applicable to either event. This evidence revision changes only documentation;
the artifact fingerprint below identifies the tested implementation tree.
The baseline is T14 merge
`5d716a55fcf1b7849ed9c3fab666860f3eebca4c` ([PR #13](https://github.com/hatefsystems/identity/pull/13));
its [post-merge workflow](https://github.com/hatefsystems/identity/actions/runs/47193058883)
passed all 34 jobs, independently of T19.

| Criterion | Result | Observed evidence |
| --- | --- | --- |
| T19-F01 | Verified | Signup resend committed a new generation without renewing the attempt or changing earned email evidence. Maintenance change, removal and ownership stayed distinct. ARC and issuance consumers remain unmounted. |
| T19-S01 | Verified | Exact signup attempt/JKT/phone and maintenance account/version/session/channel/destination/purpose, stale generations, oversized/expired codes and replay were checked. The one-minute destination quota and shared attempt/lockout limits remained enforced. |
| T19-U01 | Verified | `TestSignupVerifierEncodingBindsGenerationAndDeadline`, strict HTTP grammar including leading zeros, provider selection matrices and closed-purpose rejection passed. |
| T19-I01 | Verified | `TestRegistrationHTTPResendFencesPreviousGenerationIntegration`, `TestRegistrationHTTPNoAuthorityFromUncertainSendIntegration` and `TestRegistrationHTTPCodeExpiryBeforeCeremonyExpiryIntegration` ran against disposable SQL and real HTTP handlers. Existing T14 SQL/HTTP tests confirmed original verification times and provenance. |
| T19-X01 | Verified | With resend paused during dispatch, the committed SQL row contained only the new generation while verification of the old one failed. Definitive provider rejection, uncertain provider submission, and SQL lost acknowledgement and rollback returned no tentative proof or unsafe retry. |
| T19-B01 | Not applicable | T36/T38B own explicit delivery gestures, paste and preference behavior. The shared real browser regressions still passed. |
| T19-D01 | Verified | The [API contract](api-design.md#contact-code-purpose-boundaries-t19) distinguishes each purpose and deadline, transport outcomes, current email-link readers and planned code writers. |
| T19-C01 | Completed | GATE01/GATE02 passed on the exact implementation source. T19A retains durable critical admission; no Redis-loss or production-provider certification is inferred. |

**Focused local results, 2026-12-03.** Node 24.18.0, npm 11.21.0, Nx 23.1.0,
Go 1.26.5, golangci-lint 2.12.2 and Linux GCC 15.2.0. Go lint and vet passed
with and without `integration` tags. The focused unit race run passed six
packages and 1,702 test/subtest events, zero failed or skipped. CI policy tests
passed 531 of 531 with certificate checking enabled after an inherited
`NODE_TLS_REJECT_UNAUTHORIZED=0` caused two TLS assertions to fail.

```sh
npm exec -- nx run identity-api:lint --skipNxCache
npm exec -- nx run identity-api:lint --skipNxCache --args='--build-tags=integration'
npm exec -- nx run identity-api:vet --skipNxCache
GOFLAGS=-tags=integration npm exec -- nx run identity-api:vet --skipNxCache
CGO_ENABLED=1 npm exec -- nx exec -p schemas -- go -C "$PWD/apps/identity-api" test -json -race -count=1 ./internal/smsotp ./internal/registration ./internal/contactcode ./internal/contactmanager ./internal/smtptransport ./internal/server
env -u NODE_TLS_REJECT_UNAUTHORIZED npm exec -- nx exec -p schemas -- node --test "$PWD"/.github/scripts/*.test.mjs
npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/portal-harness.mjs" --integration-target=test-retention-integration
npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/portal-harness.mjs" --integration-target=test-portal-integration
npm exec -- nx run web:test-admin-browser --skipNxCache
```

The focused HTTP/SQL race run used the repository's owned-service provisioning
and teardown with eight named `internal/server` test selectors. It passed all
16 test/subtest events with zero failures, zero skips and verified teardown.
The local focused HTTP race report captured Go arguments, selectors, test
inventory and teardown. It binds to source fingerprint
`b7063e9c5182f03736b66776943472605cbb79f192e4ceb2f617a22785d74dac`
on the T14 baseline plus the T19 implementation and tests, before this evidence
text. Generated SQL/Go/TS inventories were 33/4/3 files respectively. This
evidence is focused, not a replacement for the hosted integration inventory.

The retention run passed three packages and 355 tests with zero skips and
confirmed teardown (`integration-test-retention-integration.json`). A parallel
portal attempt could not acquire the fixed-name disposable integration broker.
The serial portal run reported 18 passing packages, 4,714 passing tests, five
failure events and zero skips, with confirmed teardown. The changed registration
expectation for a spent generation was corrected and passed in the focused run.
First-passkey, username and account-deletion integration failures from that run
did not recur in the complete hosted inventory. The local admin browser command
failed at its build prerequisite (native Linux SWC absent); both hosted locale
jobs ran browser assertions and verified teardown.

**Hosted commands and results.** Node 24.22.3, npm 11.21.0, Nx 23.1.0,
Go 1.26.11, golangci-lint 2.12.2 and GCC 13.3.0 (`linux/amd64`, CGO enabled
for race). The [quality job](https://github.com/hatefsystems/identity/actions/runs/47203547306/job/144601439252)
ran two matching generation passes and the ordinary/tagged lint and vet
commands above. Fresh unit and race jobs reported 69 passing packages each;
they do not emit per-test counts.

```sh
npm exec -- nx run schemas:generate --skipNxCache
npm exec -- nx run identity-api:sqlc-generate --skipNxCache
npm exec -- nx run schemas:lint --skipNxCache
npm exec -- nx run identity-api:sqlc-vet --skipNxCache
npm exec -- nx run identity-api:test --skipNxCache
CGO_ENABLED=1 npm exec -- nx run identity-api:test-race --skipNxCache
npm exec -- nx exec -p schemas -- node --test "$GITHUB_WORKSPACE"/.github/scripts/*.test.mjs
npm exec -- nx run web:test-admin-browser --skipNxCache
npm exec -- nx run web:test-portal-browser --skipNxCache
npm exec -- nx run web:test-sql-session-browser --skipNxCache
npm exec -- nx run web:test-geography-browser --skipNxCache
npm exec -- nx run web:test-registration-browser --skipNxCache
npm exec -- nx exec -p web -- node "$GITHUB_WORKSPACE/.github/scripts/web-csp.browser.mjs" identity-web:ci
npm exec -- nx exec -p schemas -- node "$GITHUB_WORKSPACE/tools/docker/smoke-compose.mjs"
npm exec -- nx exec -p schemas -- node "$GITHUB_WORKSPACE/tools/docker/smoke-registration-config.mjs"
```

The integration inventory used `npm exec -- nx exec -p schemas -- node "$GITHUB_WORKSPACE/.github/scripts/portal-harness.mjs" --integration-target=<target>`.
The exact aggregate reported 63 package executions and 13,682 test/subtest
results, zero failures or skips, and verified teardown:

| Target | Packages | Results |
| --- | ---: | ---: |
| `test-admin-integration` | 7 | 2,096 |
| `test-geography-integration` | 1 | 68 |
| `test-grpc-integration` | 4 | 633 |
| `test-legal-workflow-integration` | 4 | 1,811 |
| `test-lifecycle-integration` | 1 | 398 |
| `test-portal-integration` | 21 | 4,722 |
| `test-retention-integration` | 3 | 355 |
| `test-security-db` | 22 | 3,599 |

`node .github/scripts/portal-harness.mjs --integration-race-package=<package>`
passed all 13 required packages and 1,522 test/subtest results, zero failures
or skips, with teardown confirmed. Affected packages included `smsotp` (136),
`registration` (161), `contactcode` (105), `contactmanager` (73) and `actionproof`
(199). The frontend job passed 531 CI policy, 27 shared UI and 1,344 web tests.
Admin browser acceptance completed teardown for `en` and `fa-IR`, with 29
checks and 70 layout assertions per locale. Registration (36) and geography
(22) had zero failures/skips and verified teardown. Portal, SQL session browser,
CSP, non-root container and both Compose smoke suites passed on hosted CI.

**Source and artifact identity.** The dispatch manifest, integration and race
aggregates, geography and registration reports, and API image manifest matched
source SHA-256 `3e8f6636721eda7ecd9c2d781a494df87875f0c26eba8d23242c4fe280b31eee`.
Generated inputs matched SQLC (33 files)
`973f5b514e7e6a4c817687839d1cb8bb399a3a06a6b54657f5ae9abf9e0baf65`,
Go protobuf (4 files)
`75587d9200428ef0535ad7a880a20f341929b111b2be2db397629dd3118f5c2a`, and
TypeScript protobuf (3 files)
`c13d5649d6d94d8a873d085c565d777ded166ae7647a5bc09c00e16f0eb90c50`.
Registration tested API image
`sha256:41a0c316b6778b9873cdc553cd6b010d3e100d4626f4c6e02bd28470113f2f1c`.
GitHub archive SHA-256 values:

- [Generated inputs](https://github.com/hatefsystems/identity/actions/runs/47203547306/artifacts/15773158423): `a2672f02ebb27e6562628234340395524c54177ecaa4df3deb12c22b7db4818e`.
- [Integration aggregate](https://github.com/hatefsystems/identity/actions/runs/47203547306/artifacts/15774268154): `5c41abc1630e32054c59455c6c78d9cbb0909eb1bcdab5e10bafa1f555086cc7`.
- [Security race aggregate](https://github.com/hatefsystems/identity/actions/runs/47203547306/artifacts/15774497261): `63abf30738e4156561fa4e4c705a18c1a8e9bcba9f0a1a2f4ca52abe868db109`.
- [Registration browser](https://github.com/hatefsystems/identity/actions/runs/47203547306/artifacts/15775235841): `8f67834f6e26c6c5a5676ad3ae8c119d4a5b897230f2067428c95f3f86678fa3`.
- [API image](https://github.com/hatefsystems/identity/actions/runs/47203547306/artifacts/15774496863): `5bdb67a1a78be4cd527a0db36c8198d9f6acf4992c0ff944b09bddfcb1d4c2c8`.
- [Admin browser aggregate](https://github.com/hatefsystems/identity/actions/runs/47203547306/artifacts/15773499485): `f6cad028ba28565391c076ef95146003d308ebdca7e3c6a2b82c9e3a1d6d38c9`.
- [Geography browser](https://github.com/hatefsystems/identity/actions/runs/47203547306/artifacts/15773088444): `913f10956cdc92761016b66a6606d30ddcf7b7d23cdea18bfbbfd07948caa469`.

No production data or live provider receipt is involved. T27 stays enforced,
T16A-C01 remains open pending T21A, and T41C stays blocked. This work does not
activate the SQL session authority or implement downstream recovery/issuance.

## T23 Resulting-State Security

T23-C01 completed on 2026-12-06. The source-bound workflow passed the required
integration and race inventories, the shared browser regressions and the
Compose check. The [T23 evidence](t23-resulting-state-verification.md#source-bound-acceptance)
records the implementation revision, the portal retry and artifact identities.
T22-C01 and T41C retain their independent requirements.

## T22 Scoped Sensitive Action Proofs

T22 implementation merged through PR #19. T22-C01 remains
open. The [source and criterion record](t22-action-proof-verification.md) contains
the admitted purpose/account matrix, assessed gaps, actual PostgreSQL-backed
proof and HTTP fixtures, independent replica race, wire-level lost-COMMIT tests,
and pending final gates. T22-B01 remains N/A for the service; T38C owns its UI.
This record does not complete T22A's final live SQL authority checks, T28A's
saved-code issuance purposes, or any other outstanding acceptance criterion.
T27 remains enforced and T41C remains blocked.

## T19A Durable Contact Admission

**T19A-C01 completed, 2026-12-04.** PR #14 merged at
`e53a3769531054767646fab264f716cfcec7b9c8`; its [post-merge run](https://github.com/hatefsystems/identity/actions/runs/47261140894)
passed all 34 jobs, including publication. That is baseline, not T19A evidence.
The branch contains the verified T16A budget and transaction foundation.

| Boundary | Before | T19A implementation |
| --- | --- | --- |
| Signup start and email resend | Redis quotas; SQL pending capacity, token and link spend | SQL quotas plus unchanged SQL link authority |
| Signup SMS | SQL generation, Redis active verifier/guess counter/lockout and spend | Shared SQL admission and one-use claim; spend with the current signup generation |
| New contact and old-contact action proofs | Redis OTP and admission; SQL mutation or action proof | Shared SQL admission and one-use claim; spend in the deciding account transaction |
| Other configured code issuers | Redis shared send and lockout lanes | Use the same SQL backing for shared floors; no new authentication or mutation purpose |
| Other authorities | Existing browser session, DPoP and Step-up checks | Preserved and not certified as SQL-earned by T19A |

Run the task-specific disposable fault gate with
`npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/t19a-faults.mjs"`.
It reports source and generated identity, results, each observed infrastructure
transition and teardown. It does not replace the [required gate matrix](#required-test-matrix).
Its startup checks and fault controls only address run-owned resources. A failed
diagnostic attempt initially hit a Redis OOM when changing directly from eviction
to restart; the harness now restores the normal memory policy between scenarios.

The first exact implementation revision, `829af7c80ffd55c688ba61db388e97b19b276312`,
passed the fault gate (one test, zero failures or skips, teardown confirmed).
It reported source digest
`88e8554bd769aa23854fe74a3d7c387dd4d6a87557c345afbd430095a8ad7200`
and SQL/Go/TypeScript generated inventories of 34/4/3. Its first
[hosted run](https://github.com/hatefsystems/identity/actions/runs/47268983424)
had 27 passing jobs, six failures and one expected publication skip. Security
DB (3,603 reported passes, one failed assertion) and retention (354 reported
passes, one failed assertion) still expected the pre-migration lineage. Both
admin browser startups and the two corresponding aggregate gates failed.
These runs are retained as history; passed jobs do not satisfy a later SHA.

The [approved CP02 architecture](t16a-cp02-session-authority-review.md#capability-and-dependency-map)
allows T19A to consume the verified T16A foundation before T16A-C01 closes.
The T19A authorization and GATE02 checks apply to the admission and proof
decisions listed in the T19A record. The enclosing maintenance routes still
depend on live-session and fresh-action authority owned by the downstream
records below.

| Owner | Current decision and acceptance boundary |
| --- | --- |
| [T19A](../.github/tasks/registration-single-contract-tasks.md#t19a) | Primary SQL charges shared limits, checks exact proof binding and deadline after locks, and commits an irreversible claim. Signup spends that claim with generation verification. Maintenance spends it with the matching proof or mutation. [Budget, verify and spend](../apps/identity-api/internal/contactadmission/store.go#L242) · [Signup finalization](../apps/identity-api/internal/registration/service.go#L486) · [Old-contact proof issuance](../apps/identity-api/internal/actionproof/contacts.go#L232) · [New-contact mutation](../apps/identity-api/internal/contactmanager/service.go#L663) |
| [T16A](../.github/tasks/registration-single-contract-tasks.md#t16a) | The SQL foundation supplies primary transactions and a durable ledger. Legacy maintenance checks still read the live session while holding the account lock. SQL session issuance, live authority and the combined T21A MFA acceptance remain T16A obligations. [Maintenance live check](../apps/identity-api/internal/contactmanager/service.go#L207) · [Account lock and recheck](../apps/identity-api/internal/contactmanager/service.go#L226) |
| [T22A](../.github/tasks/registration-single-contract-tasks.md#t22a) | The contact manager checks the prevalidated strong grant's subject, SID, JKT, version, method and deadline. Rechecking the actual earned Step-up evidence and live SQL session within the action transaction is downstream integration. T21A retains shared TOTP replay integration. [Step-up HTTP validation](../apps/identity-api/internal/server/phone.go#L130) · [Legacy strong grant check](../apps/identity-api/internal/contactmanager/service.go#L251) |
| [T27](../.github/tasks/registration-single-contract-tasks.md#t27) | A new-contact code proves the bound destination. Contact change additionally requires current policy and separate old-contact or strong authority. Present-email removal remains gated pending T41C. [Contact start authorization](../apps/identity-api/internal/contactmanager/service.go#L273) · [Removal gate](../apps/identity-api/internal/contactmanager/service.go#L719) |

The preserved Redis session and Step-up dependencies limit certification of the
enclosing route. They are downstream integration requirements under CP02 and
the current task records. Production activation still requires the applicable
consumer, cutover and recovery gates, including T23A and T42D.

| Criterion | Result and reproducible evidence |
| --- | --- |
| F01 | Passed. Two HTTP servers using separate PostgreSQL pools shared the same code state, guess totals and original deadlines across service transitions. |
| S01 | Passed. Redis flush, corrupted records, actual eviction, restart with data loss, loss of reachability and promotion of a stale replica preserved the committed destination lockout and denied spent proof. Both replicas returned unavailable while PostgreSQL was stopped. |
| U01 | Passed. Fresh Go unit and race suites covered budgets, proof windows, original deadlines and store unavailability. The focused Go package checks and integration-tagged lint passed. |
| I01 | Passed. Real PostgreSQL, Redis and HTTP proved cross-replica purpose and generation binding. Contact HTTP integration verified foreign-session non-consumption, exact target binding, separate verified destination ownership and the present-email removal gate. |
| X01 | Passed. Eight concurrent admission contenders committed three allowed charges. Concurrent HTTP resend produced one delivery and one generation advance. Concurrent verification produced one spend. The old code was rejected before expiry, and an observed row lock wait could not extend a proof deadline. Disconnecting the real PostgreSQL connection before COMMIT or after the server reply produced a bounded unknown response. An independent pool confirmed `claimed` or `spent` respectively, with neither code reusable. Contact manager and actionproof integration confirmed the corresponding maintenance commit and rollback behavior. |
| B01 | N/A for durable admission. T36/T38B own rate-limited and unavailable feedback. Shared bilingual browser regressions still apply. |
| D01 | Passed. [Primary data and contention](data-architecture.md#32-otp-rate-limiting-structure) · [API outcomes](api-design.md#durable-contact-admission-t19a) · [Cutover](devops-operations.md#contact-admission-cutover-t19a) |
| GATE01 | Passed. The task fault run and the hosted matrix share the source and generated fingerprints below. The full workflow passed 33 applicable jobs and skipped branch publication as expected. |
| GATE02 | Passed for T19A. Verified original deadlines, exact purpose and generation, bound contact authority, fail-closed unavailable or unknown outcomes, and one-use primary SQL spend. Bilingual browser coverage preserved the existing cookie, origin, privacy and session handoff checks. |
| C01 | Closed. Every applicable T19A criterion passed. The downstream authority and production activation gates above retain their own evidence requirements. |

On `7e67218346085c87eb23b4fb0326426e1f59ad5b`, the [latest dispatch](https://github.com/hatefsystems/identity/actions/runs/47277321239)
passed 32 jobs, failed Persian portal acceptance at the first deletion
passkey click before any API request, and skipped publication as expected.
Both admin locales and their inventory passed. The browser runner now releases
the completed browser before opening its independent first-passkey and
deletion scenarios and records a sanitized button diagnostic on failure.
The [PR run on `e0115dd`](https://github.com/hatefsystems/identity/actions/runs/47290110668)
passed the bilingual portal browser suite and the SQL session browser handoff.
Its quality job failed on two staticcheck selectors in the new connection-loss
fixture, leaving the dependent registration browser job skipped. The selectors
were corrected and the focused integration-tagged lint passed. The task fault
runner now resolves the Go module from its own file so the documented command
works from the Nx schemas project.

The [PR run on `609c03b`](https://github.com/hatefsystems/identity/actions/runs/47292273875)
passed quality, the bilingual portal suite, both admin locales, registration
browser acceptance and Compose. The shared portal job failed in its later SQL
session handoff step while reading the Persian cold-tab response. The harness
now reads the live-subject response on arrival, before waiting for portal
readiness, and retains the subject, request order and activity assertions.

The verified implementation is `7137482f227f41508b46299d14d587baabdee874`.
[PR #15 verification](https://github.com/hatefsystems/identity/actions/runs/47294979064)
checked out `fc5a12327ea54df045a451dcc497583a557208eb`, whose tree
matched the implementation. Its source digest was
`0195b13d47b4e5233076b80870c4f66129555f255b38ef9f2834f1467cc0c42a`.
The local task runner matched that digest and the generated inventories of 34
sqlc files, 4 Go protobuf files and 3 TypeScript files. It reported one pass, zero failures or
skips, all eight Redis/PostgreSQL transitions and completed teardown. The
focused local pass used Node 24.18.0, npm 11.21.0, Go 1.26.5, golangci-lint
2.12.2 and Nx 23.1.0.

On the same source, the eight hosted integration suites reported 13,726
passes, and the thirteen required race suites reported 1,534 passes. Both
aggregates recorded zero failures or skips and completed teardown. Portal
and SQL-session handoff passed in English and Persian, both admin locales
and the exact locale inventory passed, and geography acceptance completed.
Registration reported 36 checks and zero failures or skips on the
checksum-bound API image
`sha256:279c92437992164b161c77f4ae6d570af21b092041ffe80854da180de3538347`.
Compose, frontend and quality checks passed.

## T20 Contact Ownership Without Login

**T20-C01 remains open.** The implementation base is `faee40ed5b07bc315470b291132d0e5dec6a6647`.
T14, T19 and T19A were merged via PRs #13, #14 and #15; the verified T16A
foundation came from PR #12 under approved CP02 revision 1. T19A's verified PR
run passed. The [latest main run](https://github.com/hatefsystems/identity/actions/runs/47301334562)
passed 32 jobs, failed exact-image registration browser acceptance in
`flow-desktop-light` before an observed API reply, and did not publish. That
failure is baseline evidence, not a T20 result or a waiver.

| Baseline finding | Surface | T20 boundary |
| --- | --- | --- |
| High: contact proof as primary | [Legacy HTTP login](https://github.com/hatefsystems/identity/blob/faee40ed5b07bc315470b291132d0e5dec6a6647/apps/identity-api/internal/server/login.go#L18-L106) mounted request/verify and the [coordinator](https://github.com/hatefsystems/identity/blob/faee40ed5b07bc315470b291132d0e5dec6a6647/apps/identity-api/internal/login/service.go#L203-L299) returned a cookie issue or `mfa_required` from `contact_code`. | Retire both routes and the internal contact login purpose. Keep only admitted ownership writers and consumers. |
| High: historical MFA promotion | The [pending reader](https://github.com/hatefsystems/identity/blob/faee40ed5b07bc315470b291132d0e5dec6a6647/apps/identity-api/internal/login/pending.go#L114-L132) accepted the historical contact binding. [MFA completion](https://github.com/hatefsystems/identity/blob/faee40ed5b07bc315470b291132d0e5dec6a6647/apps/identity-api/internal/login/service.go#L301-L359) could complete it with TOTP even after new login was disabled. | Reject the historical shape and untyped contact evidence before independent factor or replay work. Keep typed primary-bound TOTP. |
| High: historical normal authority | [Session issuance and cookie lookup](https://github.com/hatefsystems/identity/blob/faee40ed5b07bc315470b291132d0e5dec6a6647/apps/identity-api/internal/session/manager.go#L172-L237), [owner/SID lookup](https://github.com/hatefsystems/identity/blob/faee40ed5b07bc315470b291132d0e5dec6a6647/apps/identity-api/internal/session/manager.go#L288-L302) and [token parent lookup](https://github.com/hatefsystems/identity/blob/faee40ed5b07bc315470b291132d0e5dec6a6647/apps/identity-api/internal/oidc/token/service.go#L622-L637) accepted live contact-origin parents. Admin separately denied their factor eligibility. | Reject contact-primary issuance, cookie and owner/SID resolution, activity, human token parent admission and Step-up. The Redis record's evidence is not upgraded. |
| Medium: misleading login client | The [login view](https://github.com/hatefsystems/identity/blob/faee40ed5b07bc315470b291132d0e5dec6a6647/apps/web/app/_components/login.tsx#L21-L84) and [coordinator](https://github.com/hatefsystems/identity/blob/faee40ed5b07bc315470b291132d0e5dec6a6647/apps/web/app/_lib/portal/login-coordinator.ts#L61-L86) offered delivered code and treated its response as sign-in or MFA. | Remove the branch in both catalogs and client. Keep explicit primary choices, and no unavailable reset or ARC handoff. |

The private protobuf service has no contact-login method. Named passkey and the
alternate WebAuthn session issuer require a passkey assertion; the shared
session guard is still decisive. OAuth authorization redirects do not by
themselves issue a code; user-code exchange, refresh, and private gRPC token
validation must all reject retired parents. Tested contact-record restoration is
not a claim that arbitrary compromise of the trusted legacy Redis session store
cannot fabricate unrelated primary evidence. The primary SQL authority and
independent restore acceptance remain T16A/T21A/T42D work, not enabled here.

Retain the exact login and ownership fault results on the implementation SHA.
In particular GATE03's automated layouts, keyboard and privacy evidence cannot
stand in for independent Persian wording, native assistive technology/zoom or
physical-device observations. Deployed ingress and actual provider receipts are
not implied by disposable captured delivery. Do not close T20-C01 on prior
T14/T19/T19A results or on a green shared workflow alone.

### T20 continuation checkpoint (2026-12-05)

Recovered the clean `t20` branch at
`b6090e529784f96476791df31b9b4ded234281a7`, fetched `origin`, and confirmed
that its only implementation commit follows the unchanged main baseline above.
No previous-computer uncommitted work or local test evidence was assumed.
The continuation is tracked in [draft PR #16](https://github.com/hatefsystems/identity/pull/16).

The [first exact-head dispatch](https://github.com/hatefsystems/identity/actions/runs/47486907039)
and [initial PR run](https://github.com/hatefsystems/identity/actions/runs/47487005743)
exposed two T20 verification defects: the retired-contact integration matrix
omitted its `pgx` import, and removing login delivery configuration from the
browser harness also removed the shared configuration needed by its explicitly
enabled first-passkey ownership proofs. The continuation adds the import and
provides the existing SMTP/HMAC configuration only for that proof scenario.
It does not restore contact-login routes or introduce new proof purposes.

Local toolchain: Node 24.18.0, npm 11.21.0, Nx 23.1.0 and Go 1.26.5 with
`GOTOOLCHAIN=local`; the host default Go 1.27.3 was excluded. Regenerated stale
checkout SQL/protobuf outputs with the resolved Nx targets before compilation.
Initial local attempts against the stale generated SQL failed compilation and
are not test passes; their run-owned containers were removed. Shared development
PostgreSQL, Redis and NATS were not adopted by the disposable harness.

Focused checks passed: `go test -race -count=1` through `nx exec` for
`./internal/login ./internal/session ./internal/stepup ./internal/contactcode`;
integration-tagged server compilation (`go test -race -tags=integration -run '^$'`,
which executes no tests); and the browser harness helper suite (186 tests,
zero failures/skips). Full integration acceptance, including those new tests,
still requires the final-source workflow. The separate owned infrastructure
fault command is `npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/t19a-faults.mjs"`.
Retain its source/generated fingerprints, all eight fault transitions, one-test
zero-skip result and confirmed teardown before treating X01 as passed.

The historical registration failure was a timeout at
`registration-browser.mjs:2634`, in `setBrowserTheme`, before any registration
API reply. Its artifact confirms zero provider calls and completed teardown.
The initial T20 runs could not retest that gate because the integration-vet
failure prevented production API image export. This is neither a waiver nor
proof that the browser failure is fixed. The final workflow and criterion-level
outcomes are recorded on PR #16 after observation. Keep T20-C01 open until all
mandatory evidence is available. Independent GATE03 observations remain missing;
G11/G12 provider/platform and deployed activation evidence remain separately owned.

The next [PR run](https://github.com/hatefsystems/identity/actions/runs/47487833210)
passed integration compilation/vet, then rejected three new negative-test cookie
fixtures under gosec G124. The fixtures now declare Secure, HttpOnly and
SameSite=Strict consistently with the real cookie; no lint exclusion or security
assertion was changed. Final results remain on PR #16. The separate fault suite
passed on `d1223821d6cfeb4a51def9facab21ce0be87aa6f`: one test, zero failures/skips,
all eight infrastructure transitions and confirmed teardown. Its source digest
was `10c589349cc612a18ae5af632b278a967c8e1b45671962cb6036579028ed6ade`.
A fresh local production web build and narrow HTTPS/Chromium theme-save
reproduction also passed in both locales; full exact-image registration remains
required. The owner confirmed that no independent external observations are
currently available. Preserve their existing task/release ownership and do not
infer completion from these automated results.

### T20 remaining GATE03 review (2026-12-05)

The [review and precise manual acceptance checklist](t20-gate03-acceptance-review.md)
binds the unchanged implementation to
`f896b4d30cd5c77af89880e6e30364b6b8644985` and the
[successful 33-job run](https://github.com/hatefsystems/identity/actions/runs/47488547272).
The earlier registration failure did not recur in that final exact-image run.
No runtime defect or presentation change was confirmed during this review.

An AI review of 84 Persian catalog leaves, English source meanings and live
login/MFA/unavailable-reset component selection found no confirmed blocking
security-semantic defect. Qualified independent human wording review remains
**NOT RUN**. Source cleanup handlers and previous automated Back navigation were
reviewed, but are not new native bfcache evidence.

Orca 46.1 and Firefox 161.0 are installed and a Linux Wayland session exists.
The supported browser tool returned `The browser access host is unavailable`;
native-app control is disabled in this session. Actual Orca speech/navigation,
native 200%/400% zoom, native Back/Forward private-content clearing and persisted
bfcache restoration are **NOT RUN**, not passed or silently N/A. No synthetic
test, AX dump or emulated viewport substitutes for them. The checklist records
the required human observations and sanitized evidence/sign-off format.

**T20-C01 remains open.** Existing policy supplies no standing acceptance-open
technical-merge exception; explicit owner merge authority is separate from task
acceptance. Any proposed merge-only exception must be explicitly recorded by
the owner, acknowledge the unmet mandatory requirements and preserve C01 and
production blocks. This review grants no exception or merge recommendation.
The owner marked PR #16 ready for review after the earlier checkpoint; that
non-draft state is preserved and does not constitute acceptance or merge
authorization. This scope does not review physical authenticators, provider
delivery, deployed ingress or downstream release gates.

## T21 Primary-Bound Independent MFA

The T21 baseline is main at
[`54a1963`](https://github.com/hatefsystems/identity/commit/54a1963f68cb3ec0dc193b7ffbfe48830ce509dd).
It contains the T20 implementation and review
([PR #16](https://github.com/hatefsystems/identity/pull/16)) and the verified
[T16A SQL foundation](#t16a-sql-session-foundation-verification). The
[approved CP02 implementation-order policy](t16a-cp02-session-authority-review.md#capability-and-dependency-map)
permits this work before T16A-C01. That integrated criterion still requires
T21A's real verifier and finalizer on a combined revision.

The existing T18 inputs used here are username/password verification without
password normalization, actual assertion UV, session issuance only after current
policy, and a bounded Redis preauth profile for either completed primary. Prior
[T20 executable evidence](https://github.com/hatefsystems/identity/actions/runs/47488547272)
covers primary journeys, UP-only denial and the retirement of contact login.
The [T16A foundation run](https://github.com/hatefsystems/identity/actions/runs/47063106906)
covers SQL primary disposition and preauth isolation. SQL fixture finalization
did not exercise software TOTP. T18-wide concurrency, release policy and
independent acceptance retain their own criteria.

The current Redis path reuses its three-attempt claim and shared replay guard.
It preserves the original primary verifier instant and uses the original
five-minute preauth bound, the matched TOTP step's expiry and the primary-based
session ceiling. The current enabled factor and account version are checked
under the final account lock, including after waits. Actual matcher time and
step remain distinct from policy completion time. The account version fences
effective role changes and password, passkey and factor changes. Current
privileged consumers keep their existing evidence and role checks. T17A owns
future privileged hardware and backup admission.

The [API](api-design.md) and [client contract](client-integration.md#finish-sign-in-with-the-enrolled-authenticator)
describe the policy and browser ceremony. The browser clears code drafts when
hidden and discards the ceremony on departure. It retains the original
deadline and attempt count on a same-page return. An uncertain completion is
terminal for that handle. TOTP drafts and handles remain private.

The real-service acceptance coverage includes signed UP-only and UV assertions,
software TOTP, exact persisted primary and matcher facts, a witnessed
PostgreSQL account-row wait across preauth expiry, current factor removal,
historical contact denial, and the existing Redis replay and ambiguity probes.
The draft PR records the commands, source identities, counts and outcomes.

T21-C01 remains open. T21A owns durable replay, factor generations and the
SQL completion adapter. Public SQL-mode MFA completion stays closed and no
Redis evidence is converted to SQL authority. Independent qualified Persian
wording, native assistive technology, native zoom and navigation/bfcache
observations remain open. T20-C01 remains open. T27 remains enforced and T41C
remains blocked.

## T14 Exact Contact Verification Evidence

**T14-C01 completed, 2026-12-03.** T14 was implemented with verification pending.
The verified implementation is `02b51fb9f81bf1f26341ff829faa2cfa761faf52`, based on
`e8ca1a5f43fd70e122ba86a198ebb8c590151876` (the reviewed T16A merge, [PR #12](https://github.com/hatefsystems/identity/pull/12)).
[Identity API dispatch 47169556083](https://github.com/hatefsystems/identity/actions/runs/47169556083)
and [PR run 47169565822](https://github.com/hatefsystems/identity/actions/runs/47169565822)
each passed all 33 applicable jobs on that implementation. Publish was the only
skipped job and is intentionally inapplicable to both events. This documentation
revision is a documentation-only descendant of the tested implementation; it
does not change runtime, test, generated-input, or workflow source. The full
artifact fingerprint below identifies the tested tree, including its then-current
documentation, not the later evidence revision.

| Criterion | Result         | Observed evidence                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| --------- | -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| T14-F01   | Verified       | `TestRegistrationHTTPAtomicBirthAndLostResponseFreshLoginIntegration` checked canonical link delivery, real link/SMS proof, original verification times read from the attempt, `registration` origin and byte-stable receipt replay. `TestContactManagerReverificationPreservesCurrentEvidenceIntegration` earned both maintenance proofs, then confirmed the original ciphertext (including time, method and origin) after reverification and replay.                                                                                                                                                |
| T14-S01   | Verified       | `TestContactEvidenceCrossAccountDestinationAndABARollbackIntegration`, `TestContactProofSQLPolicyAndCurrentEvidenceRefusals` and `TestIntegrationRecoveryDoubleSubmissionIssuesOneRestrictedSession` exercised negative evidence and authority boundaries. The registration HTTP case asserted that invalidation made the original mailbox proof unusable for named login, including a previously opened ceremony; no denied assertion updated the counter. Foreign and wrong-purpose ownership does not spend valid authority; new ownership alone does not authorize replacing an existing contact. |
| T14-U01   | Verified       | `contactproof` exact binding/original time, absent/unreadable and cross-purpose, invalid origin/method/destination, and frozen v1 vectors passed. Unknown v2 origin is denied; an otherwise valid v1 envelope proves only its exact current association and does not attest to registration origin.                                                                                                                                                                                                                                                                                                   |
| T14-I01   | Verified       | The hosted portal and security suites used disposable PostgreSQL. The registration HTTP proof was inspected in committed rows; `TestRegistrationSQLFailureAfterEveryBirthWriteIntegration` verified rollback. The real contact maintenance HTTP and service suites observed `email_otp` and `sms_otp`, and registration observed `email_link`. Frozen v1 vectors covered all three supported readers.                                                                                                                                                                                                 |
| T14-X01   | Verified       | `TestContactManagerCompetingRemovalAndVersionRevocationIntegration` observed a competing transaction blocked on the winning PostgreSQL account lock before letting commit proceed. Removal and replacement, suspension, account-wide revocation and role-change cases inspected the committed result. Real maintenance reverification and code/receipt replay preserved timestamps; rollback and uncertain-commit coverage remained in the suite.                                                                                                                                                     |
| T14-B01   | Not applicable | Provenance storage needs no dedicated browser criterion. Required shared browser regressions still passed; T36/T38B/T38C own their presentation and accessibility criteria.                                                                                                                                                                                                                                                                                                                                                                                                                           |
| T14-D01   | Verified       | The [data contract](data-architecture.md#current-contact-evidence-t14) and [API contract](api-design.md) distinguish verified ownership, invalidation and T27A eligibility. Changes do not implement or infer cooldown/last-eligible protection or remove the present-email gate.                                                                                                                                                                                                                                                                                                                     |
| T14-C01   | Completed      | GATE01 passed for the exact source with earned, destination-specific proof, not based on fixture contacts. Tests used real SQL and proof services with captured delivery; they do not certify providers.                                                                                                                                                                                                                                                                                                                                                                                              |

The implementation corrected an evidence-integrity defect: a different phone
lookup index could make deliberate same-destination reverification overwrite
authentic existing proof. The current encrypted destination and exact proof
now decide preservation. The pre-fix regression ran under the Linux race
detector with 69 passing results, three failure events, zero skips and
confirmed teardown; the fixed run passed 73. The fixture uses two actual
deliveries separated by the real one-minute destination quota window, not a
reset or quota change. The earlier [T14 run 46261017058](https://github.com/hatefsystems/identity/actions/runs/46261017058)
remains failed: the portal and contactmanager race suites hit the original
reverification fixture's quota issue; both tore down their services. The
[green T16A baseline run](https://github.com/hatefsystems/identity/actions/runs/47161206683)
is historical context, not proof of this correction. The first verification
[dispatch](https://github.com/hatefsystems/identity/actions/runs/47166804278) failed
on an integration-lint selector and missing runner font packages; its companion
[PR run](https://github.com/hatefsystems/identity/actions/runs/47166937330) had a
CSP browser failure and was cancelled. The selector was corrected before the
passing implementation runs; no browser gate or workflow was changed.

**Commands and results.** Hosted checks used Node 24.22.3, npm 11.19.1, Nx 23.1.0,
Go 1.26.11, golangci-lint 2.12.2 and Linux amd64 GCC 13.3.0 for CGO races.
The [quality job](https://github.com/hatefsystems/identity/actions/runs/47169556083/job/144481303056)
ran the following exact Nx targets; the two generation passes matched, and the
fresh unit and race invocations each reported 69 passing Go packages. The job
does not print a per-test count for those two invocations.

```sh
npm exec -- nx run schemas:generate --skipNxCache
npm exec -- nx run identity-api:sqlc-generate --skipNxCache
npm exec -- nx run schemas:lint --skipNxCache
npm exec -- nx run identity-api:sqlc-vet --skipNxCache
npm exec -- nx run identity-api:test --skipNxCache
CGO_ENABLED=1 npm exec -- nx run identity-api:test-race --skipNxCache
npm exec -- nx run identity-api:vet --skipNxCache
GOFLAGS=-tags=integration npm exec -- nx run identity-api:vet --skipNxCache
npm exec -- nx run identity-api:lint --skipNxCache
npm exec -- nx run identity-api:lint --skipNxCache --args='--build-tags=integration'
```

The test matrix ran `npm exec -- nx exec -p schemas -- node "$GITHUB_WORKSPACE/.github/scripts/portal-harness.mjs" --integration-target=<target>`
for the eight targets below. The harness used each uncached Nx target; the
[integration aggregate](https://github.com/hatefsystems/identity/actions/runs/47169556083/job/144488536707)
verified 13,653 test/subtest results, zero failures or skips, and completed teardown.

| Target                            | Package executions | Test results |
| --------------------------------- | -----------------: | -----------: |
| `test-admin-integration`          |                  7 |        2,089 |
| `test-geography-integration`      |                  1 |           68 |
| `test-grpc-integration`           |                  4 |          633 |
| `test-legal-workflow-integration` |                  4 |        1,804 |
| `test-lifecycle-integration`      |                  1 |          398 |
| `test-portal-integration`         |                 21 |        4,714 |
| `test-retention-integration`      |                  3 |          355 |
| `test-security-db`                |                 22 |        3,592 |

The affected race matrix ran `node .github/scripts/portal-harness.mjs --integration-race-package=<package>`
for the 13 packages enumerated in the workflow. The `security-race-aggregate`
artifact verified 1,521 test/subtest results, zero failures or skips, and
completed teardown, including `contactmanager` (73), `contactcode` (105),
`actionproof` (199), `registration` (161) and `recovery` (83).

```sh
npm exec -- nx exec -p schemas -- node --test "$GITHUB_WORKSPACE"/.github/scripts/*.test.mjs
npm exec -- nx run web:test-admin-browser --skipNxCache
npm exec -- nx run web:test-portal-browser --skipNxCache
npm exec -- nx run web:test-sql-session-browser --skipNxCache
npm exec -- nx run web:test-geography-browser --skipNxCache
npm exec -- nx run web:test-registration-browser --skipNxCache
npm exec -- nx exec -p web -- node "$GITHUB_WORKSPACE/.github/scripts/web-csp.browser.mjs" identity-web:ci
npm exec -- nx exec -p schemas -- node "$GITHUB_WORKSPACE/tools/docker/smoke-compose.mjs"
npm exec -- nx exec -p schemas -- node "$GITHUB_WORKSPACE/tools/docker/smoke-registration-config.mjs"
```

The exact [frontend job](https://github.com/hatefsystems/identity/actions/runs/47169556083/job/144481304055)
ran the policy command (531 passed, no failures/skips), UI
(27 tests) and web (1,344 tests), lint, types, build, image and CSP checks. The
admin inventory checked both `en` and `fa-IR` (29 checks and 70 layout
assertions per locale). Portal/SQL handoff, geography (22), registration (36),
and both Compose smoke suites passed. Integration, race, geography and
registration reports recorded successful owned-service teardown. Registration
ran against the verified quality API image
`sha256:147b2b626c606e86df7c0dab9ab44a288447b7a9e7ea9474bf2b12b289ff5615`.

Retained archive digests (`sha256`, as recorded by GitHub Actions):

- [Generated inputs](https://github.com/hatefsystems/identity/actions/runs/47169556083/artifacts/15758470942): `b133a6802d14c6ad8d6107bd34a200766c3b2abc77767c4aa46e30a6a742f8af`.
- [Integration aggregate](https://github.com/hatefsystems/identity/actions/runs/47169556083/artifacts/15757064002): `87bc728a7f3a447c0e55c040ecb6bc07ecafb9db0b4e96dc286d76119429a10d`.
- [Security race aggregate](https://github.com/hatefsystems/identity/actions/runs/47169556083/artifacts/15759067009): `02fda1bfe52e5be40c7376928e1f5b9fcd6eb3cd112378c1b2238b25a8a1cb27`.
- [Registration browser evidence](https://github.com/hatefsystems/identity/actions/runs/47169556083/artifacts/15760020221): `775ba6f91551e10d057f74f9c6cbc58c3a28e177dc02af64f9488427baf90cc7`.

The hosted acceptance input manifest and the integration, race, registration
and geography reports matched source SHA-256
`5124ea260da045ef2a984bb1fd6e56b68372ddefe69afcc8814261ab3c64cf6c`.
Generated inputs matched SQLC (33 files)
`973f5b514e7e6a4c817687839d1cb8bb399a3a06a6b54657f5ae9abf9e0baf65`,
Go protobuf (4 files)
`75587d9200428ef0535ad7a880a20f341929b111b2be2db397629dd3118f5c2a`, and
TypeScript protobuf (3 files)
`c13d5649d6d94d8a873d085c565d777ded166ae7647a5bc09c00e16f0eb90c50`.
Local diagnosis used Node 24.18.0, npm 11.21.0, Go 1.26.5 and GCC 15.2.0.
The final focused `go -C apps/identity-api test -tags=integration -count=1 -json -run '^Test(RegistrationHTTPAtomicBirthAndLostResponseFreshLoginIntegration|RegistrationSQLFailureAfterEveryBirthWriteIntegration|IntegrationRecoveryDoubleSubmissionIssuesOneRestrictedSession)$' ./internal/server`
ran once using `startPortalServices`: 13 results, zero skips or failures,
and verified teardown. Initial local Nx execution selected an extra project;
those wrapper results are not counted as final evidence. Two local policy
failures were caused by inherited `NODE_TLS_REJECT_UNAUTHORIZED=0`; with the
override unset, all 531 passed. Neither local result substitutes for hosted CI.

T14 satisfies only its own dependency for T19 and T23. T13 release acceptance,
T27A, T41C, production SQL session cutover, and independent launch and provider
checks remain separate. No production data or settings were accessed or changed.

## T15 Password Verification

The standalone hasher criteria T15-F01, T15-S01 and T15-U01 cover
the 14/15 code-point and 1024/1025 byte boundaries, invalid UTF-8, reviewed local
blocklist, exact spaces and Unicode bytes, and bounded PHC parsing before
derivation. The independent Argon2id reference vector verifies a stored
credential below the creation minimum. Trimming it or substituting NFC text
fails verification. Review confirmed constant-time key comparison and errors
that omit password and PHC contents.
[T15 backlog](../.github/tasks/registration-single-contract-tasks.md#t15)

T15-X01 exercises 24 simultaneous admissions, with two computations admitted
and 22 callers receiving `ErrBusy`. Cancelled callers return while both slots
are still occupied. Creation, rehash, stored-hash and dummy verification reject
overload until those computations finish. T15-D01 records the NFC SHOULD
divergence and the role of a password match as primary or purpose-specific
evidence. [Authentication policy](authentication-and-recovery-policy.md#standards-applicability)

Local verification on 2026-11-30 (Asia/Tehran) used HEAD
`58c7b2447c32afb16644cbb8f5166df362204f24` on `t15`. The source was clean
for the retention run. The contact-manager regression runs and admin browser
used the same HEAD plus the integration fixture diff
`796e3e3323aa107a34270f9fb586a6a14a3a6b4ebca8e553c2955ca552f22f13`
(SHA-256 of `git diff --binary`). That integration-tagged fixture is outside
the retention, untagged Go and CI policy test inputs. The fixture seeds prior
encrypted phone evidence before real same-destination reverification, replay
denial and persisted-evidence checks. This avoids issuing two codes in the
one-per-minute delivery window while exercising the production quota.
The earlier failure appeared in both the portal integration and contact-manager
race jobs. [Base workflow](https://github.com/hatefsystems/identity/actions/runs/46261017058)

Toolchain was Linux amd64, Node 24.18.0, npm 11.21.0, Nx 23.1.0, Go 1.26.5
(`GOTOOLCHAIN=local`), GCC 14.2.0, golangci-lint 2.12.2, Docker 29.9.2 and
Playwright 1.64.1.
Commands ran from the repository root with `CI=true` and the Nx daemon off.
The first lint attempts reached the local five-minute analysis timeout. Both
exact commands passed on retry with zero issues. In the first race run, the
SMTP timeout fixture did not reach its protocol boundary within its 100 ms
negotiation budget. The targeted and full race retries kept that budget and
its assertions.

| Command                                                                                                                                 | Observed result                                                                                                                                                                                         |
| --------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CGO_ENABLED=1 GOFLAGS=-json npm exec -- nx run identity-api:test --skipNxCache`                                                        | 6,565 tests/subtests in 69 test packages, 6,503 passed, 0 failed and 62 skipped. Three additional packages had no test files.                                                                           |
| `CGO_ENABLED=1 GOFLAGS=-json npm exec -- nx run identity-api:test-race --skipNxCache`                                                   | Full retry exited 0. Of 6,565, 6,503 passed, 0 failed and 62 skipped. All 98 password tests/subtests passed. First attempt had 6,501 passes, 62 skips and 2 failures (one SMTP subtest and its parent). |
| `CGO_ENABLED=1 npm exec -- nx exec -p schemas -- go -C "$PWD/apps/identity-api" test -race -count=1 -json ./internal/smtptransport`     | The unchanged SMTP package passed all 72 tests/subtests with 0 failures or skips on retry.                                                                                                              |
| `npm exec -- nx run identity-api:lint --skipNxCache`                                                                                    | Passed with zero issues.                                                                                                                                                                                |
| `npm exec -- nx run identity-api:lint --skipNxCache --args='--build-tags=integration'`                                                  | Passed with zero issues.                                                                                                                                                                                |
| `npm exec -- nx run identity-api:vet --skipNxCache`                                                                                     | Passed.                                                                                                                                                                                                 |
| `GOFLAGS=-tags=integration npm exec -- nx run identity-api:vet --skipNxCache`                                                           | Passed.                                                                                                                                                                                                 |
| `npm exec -- nx exec -p schemas -- node --test "$PWD"/.github/scripts/*.test.mjs`                                                       | 527 passed, 0 failed, 0 skipped.                                                                                                                                                                        |
| `npm exec -- nx run schemas:generate --skipNxCache` and `npm exec -- nx run identity-api:sqlc-generate --skipNxCache`                   | Passed. Generated inputs were fingerprinted by the integration harness.                                                                                                                                 |
| `npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/portal-harness.mjs" --integration-target=test-retention-integration`      | 355 passed, 0 failed, 0 skipped. The three packages contributed 65 audit retention, 51 ledger proof and 239 retention database checks.                                                                  |
| `npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/portal-harness.mjs" --integration-race-package=./internal/contactmanager` | 71 passed in one package, 0 failed, 0 skipped. Teardown confirmed.                                                                                                                                      |
| `npm exec -- nx run web:test-admin-browser --skipNxCache`                                                                               | Passed 29 checks and 70 layouts in `en`, 29 checks and 70 layouts in `fa-IR`. Both locales completed teardown.                                                                                          |
| `npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/portal-harness.mjs" --integration-target=test-portal-integration`         | 4,629 passed in 21 packages, 0 failed, 0 skipped. Teardown confirmed.                                                                                                                                   |

All 62 untagged Go skips require PostgreSQL. The migration package accounts
for 61, and `TestPgAdvisoryLockerMutualExclusion` accounts for one. The
`test-security-db` cell covers both packages and passed 3,538 checks in 22
packages with zero failures/skips and confirmed teardown on main at
`cbadc244b7d15031b113cca580b6de59cab91ee2`. All 62 skip identities appear
in that cell’s passing test inventory. The password package had zero skips.
The same baseline had zero-skip registration (161), action-proof (199) and
password-manager (57) integration race results with confirmed teardown.
[Security database cell](https://github.com/hatefsystems/identity/actions/runs/46261017058/job/141340475254)
| [Registration race](https://github.com/hatefsystems/identity/actions/runs/46261017058/job/141341416260)
| [Action-proof race](https://github.com/hatefsystems/identity/actions/runs/46261017058/job/141341416236)
| [Password-manager race](https://github.com/hatefsystems/identity/actions/runs/46261017058/job/141341416217)

The retention source SHA-256 was
`1a670fe6cb650eb92bc170fe4931174a1495e9e3ae85ab1d647d9de9efe8c0db`.
The harness reported exit 0 and confirmed teardown for run
`t15-retention-58c7b244`. Its freshly owned PostgreSQL, Redis and JetStream
containers and bridge network were retired. Container, network and volume
inventories matched their respective pre-run snapshots.
The contact-manager race and portal harnesses recorded source SHA-256
`acd947f56105ee72a10e7e46ebacc0d80d3cb847fa6329c141f97ff5d52a1875`
and completed teardown. Both browser reports recorded the same tested
worktree at start and finish and confirmed process and service teardown.
The browser and integration runs returned container, network, volume and
harness temporary-directory inventories to their corresponding baselines.
The verification-record commit adds these results to the tested fixture diff.

| Generated input                 | Files | SHA-256                                                            |
| ------------------------------- | ----: | ------------------------------------------------------------------ |
| `apps/identity-api/internal/db` |    32 | `73747244ef7ea17bfa5c4811901188ed894251c60584089937678298c13b56bd` |
| `libs/schemas/gen/go`           |     4 | `75587d9200428ef0535ad7a880a20f341929b111b2be2db397629dd3118f5c2a` |
| `libs/schemas/gen/ts`           |     3 | `c13d5649d6d94d8a873d085c565d777ded166ae7647a5bc09c00e16f0eb90c50` |

The caching update at `4599d25d415cabc63933b09213bf98f7cc85a262` removed
generation before the CI integration and geography browser harnesses checked
the generated input inventory. The workflow now uses the pinned artifact
download and `node .github/scripts/acceptance-report.mjs restore-inputs "$RUNNER_TEMP/acceptance-inputs"`
in both jobs before starting the harness. The restore verifies run, attempt,
source and generated digests. [CI setup failure](https://github.com/hatefsystems/identity/actions/runs/46430639139)

## T16 Earned Authentication Evidence

**T16-C01, 2026-12-01.** Verification is for the evidence contract, not the
authority of its Redis store. The [topic dispatch](https://github.com/hatefsystems/identity/actions/runs/46590468213)
passed all 31 applicable jobs on `9905bacf00adb893e810388084167b7022863290`,
attempt 1; publishing was skipped by design. The [PR run](https://github.com/hatefsystems/identity/actions/runs/46594826955)
on that head SHA failed frontend browser CSP and admin browser independent legal
requests; a non-gating dependency advisory was also reported. Compose did not run
in that attempt. The
[merge run](https://github.com/hatefsystems/identity/actions/runs/46594855423)
passed on `ba16ded1527f7733ab5564ce6b1b739cd5bd96f8`; `git show --format='%H %T'`
confirmed both commits have tree `7b90bb052394f9b777c16a17861dc6286a1f6499`.
The failed PR attempt is not counted as a pass.

| Criteria | Observed on the dispatched source |
| --- | --- |
| T16-F01 | The real login suite's `TestLoginRealServicesMandatoryMFAAndCrossStepupReplayIntegration` checked persisted primary and matched TOTP with separately recorded original/verification/completion times; the admin browser fixture observed stable authentication time in all 12 login journeys per locale. |
| T16-S01 | `TestEarnedEvidenceAdmission` denied enrollment, presence-only, factor inventory, contact, and backup without an eligible primary at typed admission. The untyped opt-in contact lane is separately tracked by T20, not claimed retired. |
| T16-U01 | The evidence-policy matrix observed passkey UV with and without required MFA, actual TOTP versus admitted backup with TOTP false, and denial of contradictory evidence; `TestEarnedSerializationRejectsUnknownFieldsAndPolicyVersions` checked unknown fields/revisions. The Go TOTP package passed with the accepted-step assertion. |
| T16-I01 | The owned portal suite includes real login policy/MFA, version cutoff, typed normal/restricted middleware exclusion and the actual recovery routes. Pending password and passkey factors emit no cookie; browser `noSession` checks denial at `/api/v1/users/me`. The [T16 reader inventory](data-architecture.md#cp02-evidence-schema-review) identifies stored records and consumers. |
| T16-X01 | Owned suites observed pending one-winner, role/status changes, and unknown outcome without cookie; `TestIssueRejectsWrongProfileAndExpiredPreauthUnderLock` uses a deterministic lock-wait clock. Redis round-trip, legacy/unknown shape, malformed state and renewal tests passed without inferring or restamping evidence. These are tests of the existing hybrid boundary, not SQL-issued authority. |
| T16-B01 | N/A for evidence-contract UI work. The reused admin regression ran both locales and inspected immutable evidence through a disposable fixture; distinct future bootstrap acceptance is not inferred. |
| T16-D01 | Reviewed the [policy](authentication-and-recovery-policy.md#authentication-and-recovery-states), [data](data-architecture.md#earned-authentication-evidence-t16), [API](api-design.md#12-authentication-flow-frontend-api) and [client](client-integration.md#13-first-party-portal-sessions-task-73) contract and actual-reader references. The T16 commit passed `git diff --check 9905bac^ 9905bac`; live references were checked in this documentation consolidation. |
| T16-C01 | The [evidence schema review](data-architecture.md#cp02-evidence-schema-review) and the criterion-level GATE01 evidence above close T16's contract only. They are not approval of [T16A CP02](t16a-cp02-session-authority-review.md). |

The hosted toolchain was Linux amd64, Node 24.22.3, workspace npm 11.21.0, Go
1.26.11, golangci-lint 2.12.2 and GCC 13.3.0 with CGO enabled for owned-service race.

| Hosted gate | Executed commands and retained result |
| --- | --- |
| [Backend quality](https://github.com/hatefsystems/identity/actions/runs/46590468213/job/142446784865) | `npm exec -- nx run identity-api:test --skipNxCache` and `identity-api:test-race` with the same flags ran fresh Go tests (`-count=1`) in 69 test-bearing packages each (3 others had no tests). SQL/protobuf checks, generation, default and integration-tagged `identity-api:vet` and `identity-api:lint` with `--skipNxCache`, builds and image smoke checks passed. Tagged vet used `GOFLAGS=-tags=integration`; tagged lint used `--args='--build-tags=integration'`. |
| [Integration inventory](https://github.com/hatefsystems/identity/actions/runs/46590468213/job/142457223663) | `npm exec -- nx exec -p schemas -- node "$GITHUB_WORKSPACE/.github/scripts/portal-harness.mjs" --integration-target=<suite>` ran eight allowlisted suites with 13,522 test/subtest results, no failures or skips, and verified teardown. Portal (21 packages, 4,665 results) included the named login/session tests; retention (3 packages, 355 results) also passed. |
| [Owned-service race inventory](https://github.com/hatefsystems/identity/actions/runs/46590468213/job/142454832214) | `node .github/scripts/portal-harness.mjs --integration-race-package=<package>` ran 13 packages, 1,519 results, no failures or skips, and verified teardown. |
| [Frontend](https://github.com/hatefsystems/identity/actions/runs/46590468213/job/142446784904) | `npm exec -- nx exec -p schemas -- node --test "$GITHUB_WORKSPACE"/.github/scripts/*.test.mjs` passed 527 checks, zero failures or skips. Web and UI unit suites passed 1,331 and 27 tests, respectively; lint, type checks, builds and browser CSP passed. |
| [Admin browser](https://github.com/hatefsystems/identity/actions/runs/46590468213/job/142446784924) | `npm exec -- nx run web:test-admin-browser --skipNxCache`: `en` and `fa-IR` each passed 29 checks and 70 layouts, cited the clean dispatched SHA with unchanged worktree at finish, and confirmed teardown. No native/manual acceptance inferred. |
| Other hosted jobs | Portal/geography browser and Compose passed. [Exact-image registration](https://github.com/hatefsystems/identity/actions/runs/46590468213/job/142450027287) passed 36 checks, zero failures or skips, and verified teardown. |

The acceptance manifest and both owned-service aggregates agree on source
SHA-256 `d59a6033cd47ef57efb9285716f0391efb87d5f104255b513d524c26cbd1e9f9`.
The verified generated digests are SQLC (32 files) `73747244ef7ea17bfa5c4811901188ed894251c60584089937678298c13b56bd`,
Go protobuf (4 files) `75587d9200428ef0535ad7a880a20f341929b111b2be2db397629dd3118f5c2a`,
and TypeScript protobuf (3 files) `c13d5649d6d94d8a873d085c565d777ded166ae7647a5bc09c00e16f0eb90c50`.
Registration used API image `sha256:c640d9b92682effbd74699421d838a0752206df4856733a071501a4b7bbec045`.

## T16A SQL session foundation verification

The owner approved CP02 revision 1 at main commit
`3c265cea626744259b7c16d6c6f5896326cd87b5`, specification blob
`19f2126e24bb6ab1b96fc45f9ec4f31e6069a432`. The branch implementation is
[commit a0ed3ee](https://github.com/hatefsystems/identity/commit/a0ed3ee327e7a66604692d58d8741dabbe8194a1).
The evidence below covers disposable systems.

| Gate | Command or run | Observed result |
| --- | --- | --- |
| Browser handoff and failure | `npm exec -- nx run web:test-sql-session-browser --skipNxCache` on `a0ed3ee327e7a66604692d58d8741dabbe8194a1` | Production Chromium completed both locales, light and dark, five viewports each and 20 structurally masked screenshots. Warm and cold substitutions returned 409. Preferences and bootstrap preserved idle time. Missing key, no-JavaScript, cache corruption/flush/outage/restart, both API restarts and SQL outage/restart passed. The two API processes each served 12 profile GET requests. Teardown completed. |
| Source and generated inputs | Browser report `sql-session-evidence.json` | Source SHA-256 `de290b9d8a5e8279da6115e574308632027156a0206da4818a0ab097393dc4f8`. SQLC (33 files) `09cb08a8d405eaa3a1bbbf0499ed14d84ceb62314f58f8e4d559b5d2d88a9e7b`. Go protobuf (4) `75587d9200428ef0535ad7a880a20f341929b111b2be2db397629dd3118f5c2a`. TypeScript protobuf (3) `c13d5649d6d94d8a873d085c565d777ded166ae7647a5bc09c00e16f0eb90c50`. |
| Database, security, and concurrency | Disposable services, Nx-wrapped `go test -tags=integration -race -p=1 -count=1 -run '^TestSQL(Session\|Passkey)' ./internal/server` on the implementation tree | Two restricted API pools, one winner for a shared assertion, independent ordinary sessions, actual UV, pending MFA, transactional fixture finalization, policy/generation changes, post-wait expiry, restricted cleanup and both commit-acknowledgement outcomes passed. The database witnessed zero or one committed session in the respective acknowledgement cases. Neither response released a cookie or identity binding. Teardown completed. |
| Hosted repository gates | [Initial dispatch](https://github.com/hatefsystems/identity/actions/runs/46927772389) | 29 jobs passed. The two database cells reported the same privacy FK inventory failure, their aggregate failed, and the Persian concurrent-tab test stopped the existing portal browser job before its SQL step. The separate local SQL browser result above passed. |

On `b703c5650956cdb986364636132a229794dfb298`, the [verified eight-suite
database aggregate](https://github.com/hatefsystems/identity/actions/runs/46977221986/job/143812887748)
includes the privacy retention FK inventory and held/released erasure, a
Redis-only cookie, a preauth handle presented as a cookie, a read-only connection
and a PostgreSQL-witnessed lock wait across actor promotion and session
revocation. Both stale requests were denied without changing idle time. That
dispatch also identified a test-cookie lint finding and a browser interception
failure. Its registration and Compose dependencies did not run.

The [foundation verification run](https://github.com/hatefsystems/identity/actions/runs/47063106906)
passed on branch commit `2ce988b2f12c5a851e92d83a59147fbda34514d8`.
All 33 applicable jobs succeeded. Release-image publication was skipped.
The source fingerprint was `c374dd06de1cbb99f60795557b85342e4f6d66aa65439119f32b6b817a193c2d`.
The SQL browser target generated its complete input inventory on the runner.
The local run on this commit recorded 12 profile GETs per replica, both locales,
two themes, five viewports, 20 masked screenshots and completed teardown.

| Hosted evidence on this commit | Artifact SHA-256 |
| --- | --- |
| [Exact eight-suite integration aggregate](https://github.com/hatefsystems/identity/actions/runs/47063106906/artifacts/15698751521) | `61f057d40308b4602e209dba03cb648e725617e831acdedb4057b4363e94a0ac` |
| [Security race aggregate](https://github.com/hatefsystems/identity/actions/runs/47063106906/artifacts/15699470317) | `320f92c72c4eafb52e6dc3900236019c3a4898b67ddde4205ea46fa5620d561d` |
| [Production-build portal browser evidence](https://github.com/hatefsystems/identity/actions/runs/47063106906/artifacts/15698389170) | `c1b43b5905e187064a31756bb2d9d17db4d6bfbdd6742e6269b8823e4329d219` |

The MFA evidence uses a fixture that inserts the matched step inside the caller's
transaction. Full-policy acceptance requires T21A's actual factor verifier on
the combined source. T23A owns recovery-barrier mutation. T42D owns independent
failover and disaster-recovery acceptance. T27 remains enforced and T41C remains
blocked. Independent accessibility, physical-device, capacity, deployed-ingress
and production changeover evidence remain open.

## T40B Security-event Reader Foundation

T13 [technical reader evidence](optional-email-readers.md#verification) and its
[merge run](https://github.com/hatefsystems/identity/actions/runs/46251102958)
support optional email and the existing reader boundary. The pre-launch
accessibility and T41C release gates are still open. At T40B delivery T16's
evidence contract and CP02 shape review were present, but its GATE01 inventory
was not yet consolidated. See the separate [T16 record](#t16-earned-authentication-evidence).
T40B does not rely on new T16A authority and activates no new writers.

Focused local verification used Go 1.26.10 (Linux amd64, CGO enabled for race),
Node 24.18.0 and npm 11.21.0. The four Go packages `audit`, `audit/signer`,
`lifecycle` and `server` passed 1,916 test/subtest results under `-race -count=1`
and integration-tagged vet passed. The CI script policy suite passed 531 checks;
both runs had zero skips. The live documentation references passed; diagram
rendering was not run (no diagram changes). The local lifecycle harness could
not start its owned restartable broker because an existing `admin-test-nats`
container already occupied the name. No lifecycle integration results came
from that attempt; the hosted run provided the owned-service evidence instead.
Default and integration-tagged Go lint both passed after correcting the fixture's
revision type; no lint rule or test assertion was suppressed.

The [Identity API dispatch](https://github.com/hatefsystems/identity/actions/runs/46630931762)
passed on implementation SHA `cce319ee8643ddc7f1472c649711e82f885255b6`, attempt 1.
All 33 applicable jobs passed; release image publishing was skipped on the task
branch by design. CI used Linux amd64, Node 24.22.3, npm 11.19.1, Go 1.26.11,
golangci-lint 2.12.2 and GCC 13.3.0 for the owned-service race suites.

| Hosted gate                                                                                                                   | Observed result                                                                                                                                                          |
| ----------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [Generated code, tests and static checks](https://github.com/hatefsystems/identity/actions/runs/46630931762/job/142584965911) | Passed generated-code reproducibility, fresh Go tests and race detection, both lint and vet modes, API/worker builds and image smoke checks.                             |
| [Required integration inventory](https://github.com/hatefsystems/identity/actions/runs/46630931762/job/142590034254)          | Eight suites, 13,576 test/subtest results, zero skips, verified teardown. Includes lifecycle (398), portal with account producers and HTTP (4,691), and retention (355). |
| [Owned-service race inventory](https://github.com/hatefsystems/identity/actions/runs/46630931762/job/142587806020)            | 13 packages, 1,519 test/subtest results, zero skips, verified teardown. Includes the audit signer (59).                                                                  |
| [Admin browser locale inventory](https://github.com/hatefsystems/identity/actions/runs/46630931762/job/142590383964)          | `en` and `fa-IR` each met the 29-check, 70-layout inventory; both locale logs confirmed teardown.                                                                        |
| Other workflow jobs                                                                                                           | Frontend, portal and geography browser, registration and Compose passed. The exact-image registration job recorded 36 checks, zero skips, and verified teardown.         |

The hosted source SHA-256 was `056db2e208f29f09b01d6d298ed7f0c5d6cc8977eb06af008b78360cefb2cb19`.
The verified generated SHA-256 values were SQLC (32 files) `73747244ef7ea17bfa5c4811901188ed894251c60584089937678298c13b56bd`,
Go protobuf (4 files) `75587d9200428ef0535ad7a880a20f341929b111b2be2db397629dd3118f5c2a`,
and TypeScript protobuf (3 files) `c13d5649d6d94d8a873d085c565d777ded166ae7647a5bc09c00e16f0eb90c50`.
Registration ran against API image `sha256:4c3df280bcbf6e2044d126995e386a67076c5809434c1035e5e402f6d66572ad`.

| Criterion | Verification path                                                                                                                                                                                                                                                                                                              |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| T40B-F01  | [Wire inventory](api-design.md#security-event-obligations-t40b) and [transaction rules](data-architecture.md#security-event-intent-t40b); `TestSecurityChangeObligations` exercises the new operations; deletion uses the existing lifecycle v1 path.                                                                          |
| T40B-S01  | `TestSecurityChangeRejectsDataAndSubstitutions`, audit chain golden tests, real signer integration and `TestSecurityChangeReceiptIsNotRecoveryAuthority`. No HTTP, cookie, gRPC, role or proof authority is added.                                                                                                             |
| T40B-U01  | Frozen lifecycle email-v1/private-profile-v2 vectors and strict reserved audit-v2 allowlists; malformed, unknown, duplicate, null and version rejection and redacted diagnostics.                                                                                                                                              |
| T40B-I01  | Existing lifecycle transactional enqueue/publish/cleanup and real NATS pull into the wire reader; portal integration for originating writers and real audit signer integration for reserved metadata.                                                                                                                          |
| T40B-X01  | Existing owned PostgreSQL and JetStream lifecycle suites plus consumer contract fixture: rollback, broker restart, PubAck/DB uncertainty, replay, out-of-order input and gaps. Audit signer integration distinguishes PubAck from chain inclusion.                                                                             |
| T40B-B01  | N/A for the event foundation; shared browser regressions still run in CI.                                                                                                                                                                                                                                                      |
| T40B-D01  | API/data/client inventory, reader-first rollout and rollback; T40A and T41 remain separate.                                                                                                                                                                                                                                    |
| T40B-C01  | GATE01 and GATE02 passed for the in-repository reader foundation. Both current formats were observed through PostgreSQL outbox and JetStream to the wire reader. Authority remains checked separately, including when an event adopts a grant or issuance description. External deployed readers still gate writer activation. |

## Standards Evidence

Official retrieval date 2026-11-24. [Policy standards applicability](authentication-and-recovery-policy.md#standards-applicability)
is canonical; this table records observed status/errata limitations, not blanket
conformity or adoption of every reported erratum.

| Reference                                                                                                                                                                                                                                                                                                                                    | Official Status Evidence / Limit                                                                                                                                                                 |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [NIST B-4](https://csrc.nist.gov/pubs/sp/800/63/b/4/final) / [C-4](https://csrc.nist.gov/pubs/sp/800/63/c/4/final)                                                                                                                                                                                                                           | Final 31 July 2025; official CSRC and published sections inspected. Separate complete NIST errata inventory not verified.                                                                        |
| [WebAuthn 3 dated version](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/)                                                                                                                                                                                                                                                              | Directly retrieved W3C Recommendation dated 25 August 2026; older 26 May CR snapshot is not the selected status. Errata route exists but complete issue dispositions not independently reviewed. |
| [ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en)                                                                                                                                                                                                                                                                               | Pinned stable release 30 May 2025, official overview/authentication chapter reviewed; L1-L3 only. No Level 4 or whole-profile pass.                                                              |
| [OAuth 2.1 draft-17](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/17/)                                                                                                                                                                                                                                                             | Active draft, Datatracker update 30 October and draft header 31 October 2026; expires 4 May 2027. Not an RFC.                                                                                    |
| [RFC 9700](https://www.rfc-editor.org/info/rfc9700) / [errata](https://errata.rfc-editor.org/search/?rfc_number=9700)                                                                                                                                                                                                                        | BCP 240 January 2025; official search returned no matching errata.                                                                                                                               |
| [RFC 9449](https://www.rfc-editor.org/info/rfc9449) / [errata](https://errata.rfc-editor.org/search/?rfc_number=9449)                                                                                                                                                                                                                        | Proposed Standard September 2023; verified editorial 7646 reported by official search.                                                                                                           |
| [RFC 6238](https://www.rfc-editor.org/info/rfc6238) / [errata](https://errata.rfc-editor.org/search/?rfc_number=6238)                                                                                                                                                                                                                        | Informational May 2011; verified 2866 and 4678; SHA-specific Appendix B secrets require proper vectors.                                                                                          |
| [RFC 4226](https://www.rfc-editor.org/info/rfc4226) / [errata](https://errata.rfc-editor.org/search/?rfc_number=4226)                                                                                                                                                                                                                        | Informational December 2005; verified 163/4994/5130/5723; reported/held/rejected entries are not silently treated as approved corrections.                                                       |
| [RFC 10017](https://www.rfc-editor.org/info/rfc10017) / [errata](https://errata.rfc-editor.org/search/?rfc_number=10017)                                                                                                                                                                                                                     | BCP 212 August 2026; official search returned no matching errata. Same-domain cookie profile has scoped applicability.                                                                           |
| [OIDC Core errata 2](https://openid.net/specs/openid-connect-core-1_0-errata2.html)                                                                                                                                                                                                                                                          | Approved errata set 2, 15 December 2023, selected published version. Full independent OIDC certification not performed.                                                                          |
| [FIDO recovery](https://fidoalliance.org/recommended-account-recovery-practices/) / [multiple authenticators](https://fidoalliance.org/white-paper-multiple-authenticators-for-reducing-account-recovery-needs-for-fido-enabled-consumer-accounts/) / [passkey types](https://www.passkeycentral.org/introduction-to-passkeys/passkey-types) | Official landing pages/living type guidance inspected. Binary PDFs' detailed internal sections were not extracted/verified; no invented section citations.                                       |
| [OWASP cheat sheets](https://cheatsheetseries.owasp.org/)                                                                                                                                                                                                                                                                                    | Official authentication/MFA/forgot-password/session/password-storage/CSRF/passkey guidance retrieved; unversioned nonbinding guidance, not certification.                                        |

Open applicability gaps include online password-only ARC/lookup issuance at AAL2,
at-least-two recovery/notification address support, ASVS MFA/identity-proofing/TOTP
windows, and NIST Unicode NFC SHOULD versus ASVS exact-byte password verification.
At least 128 bits/HMAC, independent MFA after UV, one-repair barrier, 24h cooldown
and privileged recovery denial are Hatef choices. No target-policy expansion or
certification is inferred from citing a standard.

## Reproducible Documentation Checks

A fresh checkout needs only the repository-required Node/npm versions and
`npm ci` for structural checks. Run from the workspace root; `$PWD` is expanded
before `nx exec -p schemas` changes its working directory:

```sh
npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/check-documentation.mjs" --references-only
npm exec -- nx exec -p schemas -- node --test "$PWD/.github/scripts/check-documentation.test.mjs"
npm exec -- nx exec -p schemas -- prettier --check "$PWD/README.md" "$PWD/.github/tasks/registration-single-contract-tasks.md" "$PWD/docs/**/*.md" "$PWD/.github/scripts/check-documentation*.mjs"
```

References-only mode explicitly reports diagram validation as **Not Run**. A full
check requires pinned Mermaid/jsdom in an explicitly selected isolated directory
outside the checkout; no repository dependency, private agent folder, database or
browser service is required:

```sh
export MERMAID_TOOLS_DIR="<isolated-directory-outside-the-checkout>"
npm install --prefix "$MERMAID_TOOLS_DIR" --no-audit --no-fund --package-lock=false --ignore-scripts mermaid@11.17.2 jsdom@27.4.0
npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/check-documentation.mjs" --mermaid-tools "$MERMAID_TOOLS_DIR"
```

The directory is an explicit local tooling choice, not a documentation dependency
on one machine's path. Missing tooling, wrong versions or invalid diagrams fail
the full gate; they do not silently become a pass. The CLI resolves its repository
root from its own tracked location and queries only installed Nx project metadata.
It does not execute referenced examples or read private agent configuration.

Output is JSON on stdout. Optional `--output "<new-json-report-path>"` writes a
sanitized source-bound record without overwriting an existing file. The
[published 2026-11-24 record](history/documentation-validation-2026-11-24.json)
contains only counts, statuses, versions and fingerprints. It is documentation
evidence, not runtime, penetration, provider, physical-device or launch acceptance.
Historical raw artifacts are not prerequisites and their original absence is
not hidden by publishing summaries. Any later changes invalidate affected checks.

## This Documentation Pass

The table below preserves the original local documentation pass. The
[portable follow-up](documentation-alignment-report.md#portable-documentation-follow-up)
supersedes its temporary entry point and does not convert historical observations
into current application acceptance.

### Original Local Pass (2026-11-24)

| Gate                                      | Current Observation                                                                                                                                                                                                                                                                                         |
| ----------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Scope/source                              | Passed documentation-only combined scope at unchanged HEAD: 16 modified and 6 new files. External staging preserved. Final document fingerprint/counts retained in `/tmp/kilo/identity-doc-validation.json` and described in alignment.                                                                     |
| Node/npm/Nx                               | Verified Node v24.18.0/npm 11.21.0 with local NVM prefix; resolved projects and `nx exec --help`. Nx MCP documentation request returned HTTP 500, so local resolved CLI evidence was used.                                                                                                                  |
| Markdown formatting                       | Passed all 22 files using actual Prettier 3.9.5 and absolute root paths through Nx; evidence-report edits rechecked. Planning's relative-path command/project-CWD error was corrected, not counted as a pass.                                                                                               |
| Paths/anchors/tasks/invariants/commands   | Passed temporary Markdown-parser/current-target/source-range checker: no failures, 71 IDs/64 executable records/960 sections/512 criteria, 280 acyclic dependencies, complete index and local references. Manual documentation consistency completed; historical commands are not current runtime evidence. |
| Mermaid                                   | Passed all three changed/new diagrams using owner-authorized isolated Mermaid 11.17.2/jsdom 27.4.0. No repository dependency or browser/database startup; syntax is not browser/physical/runtime acceptance.                                                                                                |
| Runtime/local CI/security/manual/deployed | **Not Run**, intentionally outside documentation-only scope. No runtime, exploit, provider receipt, physical device, independent review or launch pass claimed.                                                                                                                                             |


## T21A durable MFA completion

Baseline: `0bc3b5d65a8e9348803f10300b2ad22870223ace` (main, merged
[PR #17](https://github.com/hatefsystems/identity/pull/17)). The T21 checkpoint
`5b7450fe94067f9cbbf87f318b91481e69774032` was rechecked against
[run 47531664284](https://github.com/hatefsystems/identity/actions/runs/47531664284):
33 successful jobs and only intentionally skipped publication. The clean task
branch `t21a` starts from that main merge; no stacking is required.

T16A reservation, shared code burn, primary-only transactions and finalizer are
reused. T19A-C01 is recorded complete. CP02 permits ordinary integration while
T16A-C01/T21-C01 stay open. T17A hardware and independent backup policy remains
incomplete, so privileged admission is denied. T22A, T23A, T28B and T42 retain
their owners. T27 stays enforced and T41C stays blocked.

| Criterion/gate | Delivery and acceptance disposition |
| --- | --- |
| T21A-F01 | Implemented: actual software TOTP, shared account/generation/step claim and one normal finalizer transaction. Automated verification passed on the identified implementation below. |
| T21A-S01 | Implemented SQL-only authority, live generation/account checks and terminal uncertainty. Automated adversarial checks passed within the known-primary boundary; T42D retains topology/failover acceptance. |
| T21A-U01 | Existing actual matcher/window and reservation/key-rotation vectors reused; focused and hosted checks passed. |
| T21A-I01 | Added real SQL-role/two-pool HTTP completion, restart via a new pool and persisted primary/TOTP truth assertions. Automated verification passed on the identified implementation below. |
| T21A-X01 | Added competing actual completions, both reservation/final commit-acknowledgement outcomes, post-match generation/role/version/re-encryption changes, shared-purpose conflicts and witnessed account-lock expiry. Local CGO race and hosted integration verification passed on the identified implementation below. |
| T21A-B01 | Added bilingual real SQL TOTP completion and response-loss/explicit-restart browser cases using Chromium response interception. Automated bilingual cases passed; independent native observations remain unavailable. |
| T21A-D01 | Updated backlog, schema/policy/generation, API/client and this readiness record. Local reference check passed. |
| T21A-C01 | Open. Mandatory evidence and independent review are incomplete. |
| GATE01 | Automated inventory passed; open for the remaining independent acceptance criteria. |
| GATE02 | Automated combined-source checks passed; strict cookies, nonce-backed DPoP, same-origin and intent guards retained. Deployed-ingress acceptance is separate. |
| GATE03 | Automated bilingual verification passed; open for independent native accessibility, zoom, app-switch/bfcache and qualified Persian review. |

Development checks used Node 24.18.0/npm 11.21.0 and installed Go 1.26.10 with
`GOTOOLCHAIN=local`; the host default Go 1.27.3 was excluded. Nx targets were
resolved before checks. Focused package race tests passed before the policy
revision change and therefore are not final-source evidence. Early disposable
runs exposed a migrator-role backfill permission error and a revision-1 lookup
predicate after the revision-2 policy fence; both were corrected. A browser
interceptor initially used a separate TLS client; it now uses Chromium's pinned
connection without reading bodies or credential headers. Failed/preliminary
runs do not satisfy acceptance. The draft PR carries exact commit/run identities,
observed final commands, counts, skips, generated fingerprints and teardown.

Implementation is staged for disposable verification. Acceptance, merge
readiness, deployment and production activation are not granted. T16A-C01,
T21-C01 and T21A-C01 remain open until each mandatory criterion is observed.


The first [T21A hosted run](https://github.com/hatefsystems/identity/actions/runs/47625129620)
tested branch `6e03c20e106719b70115b3e9bbbb22afd8045dc3` through merge candidate
`8f1fbc1516b534ec4720e41d0d2fea602094b739`. Its parents were the baseline main
and that task head; both trees were `7c6a17e1d728c9d8f95b2c454f8cba132a9dbf30`.
It finished with 20 successful, 11 failed and 3 skipped jobs. It is not accepted.
Failures identified import grouping, migration-16 forward-only refusal and the
retention lineage inventory, and active-account fixture deletion crossing the new
generation retention fence. Fixture cleanup now retires only its owned account
before physical deletion; the production fence is retained. The SQL browser
completed English actual MFA and uncertainty, but Persian fixture creation followed
a deliberate Redis flush. All MFA fixture commands now precede cache-destructive
journeys. The next run must verify these corrections and the expanded fault cases.


On the corrected working source, owned PostgreSQL/Redis HTTP tests ran the five
`TestSQLMFA*` functions with CGO race detection. Both Nx executions passed
(60.025s and 76.237s), with verified owned-service teardown. This includes six
post-match mutation/purpose variants, four reservation/final acknowledgement
outcomes, actual competing completions and a witnessed lock wait across the
original tightened preauth bound. Those results do not replace the final hosted
source/generated identity or the independent manual gates.


### Automated verification checkpoint

[Run 47626763284](https://github.com/hatefsystems/identity/actions/runs/47626763284)
passed all 33 applicable jobs. Publication was the sole intentionally skipped
job. Branch implementation `a2542213edc8fccadbe238c9d00f69b9b2ff1b7b` was checked
through merge `d843d12b7d308e57b1848a569a30a1bea458e05b`; the latter's parents
are baseline main `0bc3b5d65a8e9348803f10300b2ad22870223ace` and that task head.
Both trees are `2ac8c8e9d61e25f288ae3e69857f1388ca03265f`. Source fingerprint:
`bbf95b720aaf27343067ad9237e6bddcd583dc355b92c9089dcbf860803cf78d`.

| Evidence | Observed result |
| --- | --- |
| [Eight-suite integration aggregate](https://github.com/hatefsystems/identity/actions/runs/47626763284/artifacts/15978461757) | 63 package executions, 13,823 test executions; zero failures/skips; owned-service teardown confirmed. |
| [Race aggregate](https://github.com/hatefsystems/identity/actions/runs/47626763284/artifacts/15977817652) | Exactly 13 packages, 1,521 tests; zero failures/skips; teardown confirmed. Hosted Go 1.26.11, CGO enabled, GCC 13.3.0 on Linux amd64. |
| [Portal and SQL browser evidence](https://github.com/hatefsystems/identity/actions/runs/47626763284/artifacts/15977813321) | SQL MFA completion/uncertainty, explicit restart, API/PostgreSQL restart and SQL outage/Redis loss checks passed. English/Persian, two themes, five viewports and 20 SQL privacy-masked screenshots retained; both replicas served profile reads (14/18); teardown confirmed. |
| [Checksum-bound API image](https://github.com/hatefsystems/identity/actions/runs/47626763284/artifacts/15978820068) | Image ID `sha256:b3dcadf822532eafb2b921f8244febc14f2ed8383dfde4ecd951dce3f0c6cc27`; exported tar SHA-256 `4dbc5a863d30a776e4296a4ad346dd096162cceaa5bcf76583ac9acda7283a04`. Registration and Compose jobs passed. |

The [source-bound input manifest](https://github.com/hatefsystems/identity/actions/runs/47626763284/artifacts/15977728307)
records SQLC (34 files) `bf1f44d0686e3b283f2e9aad6576814a4d2557319a49bab8b01b807422d039cb`,
Go protobuf (4) `75587d9200428ef0535ad7a880a20f341929b111b2be2db397629dd3118f5c2a`
and TypeScript protobuf (3)
`c13d5649d6d94d8a873d085c565d777ded166ae7647a5bc09c00e16f0eb90c50`.
They match the local generated identities. Local focused checks used Go 1.26.10;
the hosted patch version is recorded separately above. Artifact ZIP SHA-256:
integration `b37a53ecda55356a3b39f436c1612b5eb248ca660a7789b321d77fa6cc460e3c`,
race `8300a4921b83b0263688c9fb294dc6f3ea9df5a2810ddd0c225f6e18c9a508f2`,
portal `e1d9e9150383eb5cf7b337bac5ad375c40730e40c6ab630a012da1905e018ef2`.

This evidence/browser-assertion revision leaves the API implementation unchanged
and additionally asserts actual-UV passkey plus actual TOTP in SQL and zero
private bootstrap after uncertain completion or restart. Its final head and
workflow are recorded in draft PR #18. T21A-B01 remains partial for independent
native observations. T21A-C01, T16A-C01, T21-C01, full GATE01/GATE03 acceptance,
merge readiness and production activation remain open. T27 remains enforced;
T41C and privileged/hardware, fresh-action, repair-barrier, backup completion,
durable OAuth and HA/restore activation retain their existing owners and gates.

## T41B nullable audit attribution checkpoint

See the [T41B architecture, coverage and acceptance record](t41b-audit-attribution.md).
Canonical formats and retention policies are unchanged. The approved existing
writer integrations and exact delivery-copy lifecycle passed source-bound
GATE01/GATE02 on final delivery `5cf22f6b631dbfcaf5145cc2e6ec5f9d0c59171a`.
**T41B-C01 completed on 2026-12-09**: F01, S01, U01, I01, X01 and D01 passed;
B01 is N/A for the audit pipeline, with existing browser regressions also passed.
The [closeout evidence](t41b-audit-attribution.md#t41b-c01-closeout-2026-12-09)
binds the actual signer/NULL/coverage/rollback checks, exact generated inputs,
required suite inventories and teardown to that delivery and its merged tree.
PR #21 is merged; subsequent main workflows also passed. Existing valid tests
were reviewed without rerunning them for this documentation closeout.

This closes repository acceptance for the approved T41B scope. It does not close
T22-C01, T13 pre-launch release acceptance, T41C, manual/hardware/provider or
deployed-ingress gates. Future writers retain their named integration obligations.
Class C metadata remains potentially linkable, its storage-limitation gap remains
open, and existing retention/legal-hold, privacy and disclosure controls continue.
No new legal approval, production capacity/SLO certification, runtime provisioning
or production activation is inferred.

## T41A dormant technical foundation

DP-08/09 authorize the [decision register's disposable scope](t41a-notification-foundation.md#owner-decisions-before-implementation).
The [Go foundation](../apps/identity-api/internal/notification/securitynotice/worker.go)
and [migration 18](../apps/identity-api/db/migrations/00018_security_notices.sql)
are not wired to production entrypoints and ship no admitted routes or role
grants. The old deletion v1/v2 readers and SMS.ir VERIFY remain unchanged.

| Criterion | Observed result for the dormant foundation |
| --- | --- |
| T41A-F01 | Passed in owned services. Exact authenticated T14 evidence selected one recipient, froze the event, route, sender, locale, template and cutoff, and produced truthful committed submission states. SMTP `250` and synthetic SMS prove protocol acceptance. Controlled receipt remains open. |
| T41A-S01 | Passed. Restricted producer, email, SMS and maintenance logins denied direct table, foreign-route and unrelated capability access. Canonical envelopes rejected malformed and substituted work, and the worker kept its diagnostics bounded. |
| T41A-U01 | Passed. All 29 provisional bilingual templates matched the approved catalog. Snapshot binding, size, HTML, wire and deletion v1/v2 reader regressions passed. |
| T41A-I01 | Passed. Fresh PostgreSQL, exact v17-to-v18 upgrade and forward-only refusal, native PostgreSQL 16 restore, effective-role probes, SMTP loopback and synthetic SMS ran in the mandatory inventory. |
| T41A-X01 | Passed in owned services. Actual commit disconnects, concurrent quotas and markers, expired leases and settlement, contact changes, scrubbing, erasure and holds preserved durable intent and original submission authority. |
| T41A-B01 | N/A for the worker. Automated regression browsers passed. Qualified independent Persian security and legal review and actual controlled receipt remain open. |
| T41A-D01 | Passed. The [decision register](t41a-notification-foundation.md) and this evidence record cover recipient policy, immutable reader compatibility, forward recovery and external obligations. |
| T41A-C01 | Open. External provider, receipt, independent review and data-processing acceptance still require authorized evidence. |

### T41A independent technical review

The [historical workflow](https://github.com/hatefsystems/identity/actions/runs/48307375949)
tested head `f7f691710f9a5fff96960490d98a19708b72d1f7` on merge revision
`c632f1c766e60f99504b664c6e0b4baceae99325`. Its generated-input source digest
was `da0b25c5fbf43cdd1afe9b6973ce4fd246bc13dbad09218e7c6730a1711725d0`.
31 jobs passed, retention and the dependent integration aggregate failed, and
publication skipped. The retention job had 354 passes, one failure, zero skips
and confirmed teardown. The original result remains a failure.

| Severity | Confirmed finding and remediation |
| --- | --- |
| Medium | The ordinary finish path accepted a result after its SQL settlement deadline until maintenance ran. The exact-attempt guard now checks the clock under the final locks. The [maintenance regression](../apps/identity-api/internal/notification/securitynotice/sql_integration_test.go) rejects a late result before reaping and proves the original attempt settles to `unknown` without resubmission. |
| Medium | A configuration update could admit an eligible route between recipient planning and a committed suppression. Route planning now obtains the shared configuration lock in a separate statement before reading eligible routes and keeps it through the deciding commit. The [route regression](../apps/identity-api/internal/notification/securitynotice/sql_integration_test.go) checks both sides of that commit using independent sessions. |
| Low | The retention fixture expected the full migration history to end at v17. Owned PostgreSQL, Redis and JetStream reproduced the same single failure. A focused query showed successful SQL reading the full v0–v18 history. The harness's categories accumulate across test output. The [retention regression](../apps/identity-api/internal/retentiondbintegration/retention_test.go) now asserts exact v0–v18 history, the v18-specific refusal and unchanged snapshots across forward retries. |
| Informational | Review covered the owner-pinned SQL capabilities, immutable T14 association and snapshot bindings, deadline and quota checks, hold-aware retention, and no runtime wiring for new routes. Deployment-wide connection limits, provider limits and maintenance throughput still require approved composition and measured operational evidence. |

An intermediate local run overlapped other owned services and stopped at the
proof-pagination fixture setup. The focused proof and migration cases passed
in isolation, and the final local and hosted retention suites each passed
355 tests with zero failures or skips and confirmed teardown.

### Verified runtime and GATE01/GATE02

The verified runtime is `db2655cc994684fd266ed593f176dd305dcd522a`.
[Automatic run 48728241174, attempt 1](https://github.com/hatefsystems/identity/actions/runs/48728241174)
tested merge revision `4a32fce043d76b8f55a9a2f39dfff7ed45d433b2`, whose
parents are `deff0fea1290960fb502e215d4952f6de6a609c1` and the runtime head.
The hosted and local source fingerprints match
`f34061057314ee65c0266b3cff73f3e9c16797f99b8dd423376df331c384d9ee`.
All 33 applicable jobs passed. The publication job recorded the expected skip.

| Gate | Source-bound results |
| --- | --- |
| Integration | All eight suites passed with 64 package executions and 14,220 tests. Security DB ran 3,920 tests across 23 packages, including exact upgrade and native restore of pending work, an unknown marker, charges and holds. All suites recorded zero failures and skips and completed teardown. [Integration aggregate](https://github.com/hatefsystems/identity/actions/runs/48728241174/artifacts/16493348353) |
| Race | All 13 hosted packages passed 1,560 tests under Go 1.26.11 and GCC 13.3.0 on Linux amd64 with CGO. The focused owned T41A and SMTP run passed 319 cases on Go 1.26.5 and GCC 15.2.0. Both reported zero failures and skips and completed teardown. [Hosted race aggregate](https://github.com/hatefsystems/identity/actions/runs/48728241174/artifacts/16494001495) |
| Generated inputs and static checks | Two clean generation passes agreed. SQL and protobuf checks, Go unit tests and race, both Go vet and lint modes, build, frontend and Compose passed. Local reference checks passed across 33 documents, and the owned restore used matching PostgreSQL 16.16 tools. [Generated inputs](https://github.com/hatefsystems/identity/actions/runs/48728241174/artifacts/16493456731) |
| Browser | Production registration ran 36 checks, geography ran 22, the portal ran 18 per locale plus the two-replica SQL-session handoff, and the admin locale inventory ran 29 checks across 70 layouts. Owned service teardown was confirmed. [Workflow job inventory](https://github.com/hatefsystems/identity/actions/runs/48728241174) |

The restricted-role and concurrency evidence exercised owner-only configuration,
shared account and configuration locks, the 60s lease, 10s deferral, one-hour
send window and 120s settlement. The tests verified one marker per notice, one
in-flight submission per account, configured account rates of 3/minute and
12/hour, and channel limits for email (4 in flight, 6/minute, 120/hour,
600/day) and SMS (2 in flight, 3/minute, 30/hour, 60/day). Concurrent send slot
contention preserved unsent mandatory work and non-attributing charges. The
seven-day ordinary retention deadline stays anchored to source creation. Actual
throughput, contention backlogs and the shared seven-connection deployment budget
remain operational verification items for separately approved provisioning.

GATE01 and GATE02 passed for the dormant scope. The exact runtime is technically
ready for an owner-authorized dormant merge. The draft awaits the owner's
decision. T41A-C01 remains open for approved SMTP relay and sender, verified
SMS.ir non-OTP contract, qualified independent Persian security and legal review,
legal basis and processor approval, external key custody and provider copies,
and observed controlled mailbox and handset receipt. T27 remains enforced and
T41C remains blocked. The [draft PR](https://github.com/hatefsystems/identity/pull/23)
records the verification of this documentation on the branch head.

### Approved T17 dormant foundation handoff

On 2026-12-11 the owner explicitly approved a dependency exception for disposable
T17 development and verification against verified T41A runtime
`db2655cc994684fd266ed593f176dd305dcd522a`. PR #23 merged that runtime and the
delivery revision `7d583ecc05e722d5154a2075d236d259cb8b601b` into main at
`526ba76a739d73712b6579aa32a505c15d49c345`. All jobs passed on that exact main
revision. T41A-C01 remains open, T27 remains enforced, and T41C remains blocked.
The [authoritative T17 requirements](../.github/tasks/registration-single-contract-tasks.md#t17)
keep all security invariants and mandatory acceptance requirements. Production
activation is outside the approved handoff scope.

[Merged PR #23](https://github.com/hatefsystems/identity/pull/23) ·
[Exact main workflow](https://github.com/hatefsystems/identity/actions/runs/48774506478)

| Contract | Approved boundary |
| --- | --- |
| Available interface | Use `securitynotice.Writer.Record` for `role/granted` and `role/revoked` only on genuine role mutations. In T17's deciding `READ COMMITTED` transaction, bind the authoritative actor, affected account and role revision. Commit the role change and authority fences with one T40B audit intent and one routed or definitively suppressed notice. Preserve T16A, T23 and T40B requirements. |
| Failure handling | Roll back the mutation and both intents together on any required write or recipient eligibility error. Resolve an uncertain commit by read-only inspection of the original operation. Evidence of a no-op must leave role revisions, sessions, audit intent and notice intent unchanged. |
| Required T17 evidence | Verify grant, revoke, no-op, concurrent issuance and use, rollback and uncertain commit, including fresh authoritative HTTP, gRPC and token checks with the admin feature disabled. Prove recipient binding, stale-session denial and capability loss through T17's GATE01/GATE02/GATE03. |
| Activation authority | Use owned PostgreSQL and synthetic provider sinks only. Production writer enablement, role provisioning, external delivery and closure of T41A-C01 each require their own recorded evidence and approval. |
| Rollback and compatibility | Stop dependent writes first. Retain v18, matching notice readers and frozen work needed for approved preservation, both deletion v1/v2 readers, original deadlines, and hold controls. Keep restored copies offline. Use compatible binaries or approved forward recovery. |

### T17 operator attribution and role fence

On 2026-12-11 the owner approved compatible audit readers followed by a
disposable operator writer. The operator keeps the UUID and SPIFFE ID attested
by the trusted launcher. The affected account is the human subject. No account
is invented for the workload. The approved scope includes owned synthetic
PostgreSQL only.

| Boundary | Contract |
| --- | --- |
| Role writer | The launcher-authenticated `admin-roles` command is the only role writer. The disposable notice path checks the installed fixture governance policy and an owner-installed binding for the physical database login, effective role, actual operator UUID, SPIFFE ID and audit subject. The migration installs an empty binding table and grants no runtime privileges. |
| Transaction | Resolve governance and applicable username policy, acquire the account advisory lock, lock the user row, then read operator authorization and membership. A genuine change applies the exact membership and advances the existing account security revision under those locks. The existing auth-epoch trigger and session evidence version checks fence older authority. The same transaction commits one canonical audit intent, the encrypted role context and one routed or suppressed notice. A no-op keeps the existing request audit with an explicit no-op flag. |
| Reconciliation | An uncertain commit is inspected with the original event and notice IDs from the same operator login using a read-only query. A complete matching committed result establishes success. Missing or unavailable evidence leaves the outcome unknown. The command performs no automatic replay. |
| Reader compatibility | The existing API attribution and canonical payload remain readable. The role reader additionally accepts structurally valid workload SPIFFE attribution. Only the separately scoped role writer can persist that attribution. Install reader-compatible binaries before enabling the disposable writer, and keep them through settlement of its original work. Migration v19 is forward-only. |
| Authorization | SQL session issuance, MFA completion and normal-session lookups are ordinary-only and bind earned evidence to current policy and account version. Production browser and user-token checks reject privileged-category accounts. Existing disposable admin fixtures retain their pre-activation coverage. T17A owns hardware-backed phishing-resistant UV and independent backup. |
| Consumers | gRPC token validation checks the current user-token parent and account authority. gRPC permission lookup returns live membership-derived permission data to an authenticated workload. T42C owns admission of privileged consumers and their evidence requirements. T42A and T42B own durable grants and interactive issuance. |
| Browser | The existing capability-loss path disposes the admin client, aborts pending work and clears private views. The server account and revision decision determines whether a separate ordinary session remains usable. Independent GATE03 observations remain required. |
| Saved codes | T28A must revoke both saved consumer code families within the same deciding transaction when privilege or admitted assurance changes. T17 fences stale bound authority and leaves family-generation revocation to T28A. |

#### T17 verification history

The focused owned-service pass exercised 27 tests and subtests across six
packages with zero skips and confirmed teardown. It included rejected and
committed role changes, recipient eligibility, the original-operation read-back
after actual commit disconnects, recovery denial, the mounted gRPC token fence,
and forward-only migration history. The focused Go race pass covered 11
packages, and integration-tagged lint reported zero issues.

[Automatic run 48789171986](https://github.com/hatefsystems/identity/actions/runs/48789171986)
tested merge revision `d13ecf797799c17f7f87859237e3e9ef63d19bbe` on implementation
head `7bfc68ff638de6ec5534fdc7ab36bafd15b51066`. The `test-security-db` and
`test-admin-integration` cells failed in the shared forward-recovery restore
drill. The drill still required the v18 table inventory. The correction requires
the exact v19 inventory, including all four notification tables and the new
operator binding table, and retains the row and digest comparisons. The
integration aggregate remains failed for that original run.

#### T17 post-merge technical closeout

[PR #24](https://github.com/hatefsystems/identity/pull/24) merged at
`9c760c267f7bc8972d8a400900c244728b5676a9`. Its tree matches the verified
delivery and tested PR merge. [PR workflow 48793656603](https://github.com/hatefsystems/identity/actions/runs/48793656603)
passed all 33 applicable jobs, including eight integration suites and both
admin browser locales. The accepted run provides reusable evidence for the
same merged code and fixtures.

[Post-merge run 48798556525](https://github.com/hatefsystems/identity/actions/runs/48798556525)
tested the named main revision. The gRPC cell stopped during PostgreSQL client
installation after the runner's Microsoft package feed returned HTTP 403.
The frontend cell failed in the standalone CSP browser appearance control wait.
The integration inventory had no gRPC execution for that run. Compose and
publication were skipped. The successful PR results retain their own source
and run identities.

| Criterion | Closeout coverage |
| --- | --- |
| T17-S01 | Exercise the current ordinary-only category decision with password, actual UV, UP only, historical contact evidence, preauthentication, recovery, a consumed backup and an unknown evidence policy. The approved privilege gate remains closed pending T17A. |
| T17-U01 | Exercise the production policy functions over PostgreSQL with optional MFA, required MFA, an enabled factor with missing material, and a privileged category. Check independent factor evidence and preauthentication separately. Reuse the consumer recovery denial and evidence-shape unit matrices. |
| T17-I01 | Drive the actual disposable operator service as a restricted database login through no-op, grant and revoke. Observe committed revision, membership, canonical audit intent and notice counts. Verify an authenticated HTTP session guard, cross-replica mTLS gRPC token validation, and the user token issuer with admin HTTP absent. |
| T17-X01 | Pause the real role commit and require PostgreSQL to witness the other replica waiting before release. Check that issuance cannot continue from its old revision. The SQL browser exercises denial for a promoted account's old session after run-owned Redis loss and PostgreSQL outage and restart, while a separate account remains usable. Reuse commit-disconnect and token dependency-failure evidence. |
| T17-B01 | Check that role revocation clears the affected private UI and leaves a separate ordinary account's exact session usable. Reuse the executable late disclosure, visibility, stale account and localized privacy checks. Independent accessibility, native zoom and remaining physical observations stay open. |

[PR #25](https://github.com/hatefsystems/identity/pull/25) merged at
`22d17ead9608afd94c22fe76de0cb728addf60e3`. [Post-merge workflow 48936143203](https://github.com/hatefsystems/identity/actions/runs/48936143203)
completed successfully on that main SHA with 34 successful job conclusions.
T17-C01 stays open for independent acceptance, including the observations in
T17-B01 above.

### Approved T17A development handoff

On 2026-12-12 the owner approved a limited dependency exception for
[T17A](../.github/tasks/registration-single-contract-tasks.md#t17a) on `t17a`.
The exact input is main revision `22d17ead9608afd94c22fe76de0cb728addf60e3`
from merged PRs #24 and #25 and post-merge workflow 48936143203. T17A may use
the verified T17 authority interfaces before independent T17-C01 acceptance.
Reuse the verified T16A foundation under its existing handoff. Development and
verification are limited to owned disposable services and synthetic data.

The [CP03 specification](t17a-cp03-hardware-admission-review.md#recorded-owner-approval)
records the owner's 2026-12-12 approval of D1–D6 at
`38ffb3a34a3ee043e8efa4007e092c7eb49eba7d` and separate authorization for
runtime implementation and technical verification on `t17a`. Apply migrations
only to owned disposable PostgreSQL and use synthetic data. The real hardware
allowlist starts empty and requires explicit admission per profile.
T17A-C01 and GATE01, GATE02 and GATE03 remain open. Actual hardware and
independent backup evidence are pending. All mandatory security and production
acceptance criteria apply. T41A-C01 and T16A-C01 stay open, T27 remains
enforced, and T41C remains blocked. Production activation, real privileged
provisioning and merge require separate owner authorization.

### T17A trust and governance foundation

Migration 20 introduces the restricted `privileged_auth` schema with empty
metadata, profile, hardware and pair inventories. It keeps the CP02 session
schema and ordinary authentication graph intact. The metadata importer
validates the pinned FIDO signing chain and current revocation material before
acquiring the PostgreSQL policy guard. Its restricted database login may
publish a monotonic snapshot and cannot admit a profile or inspect device
records. Publication never changes ordinary session policy.

The hardware verifier checks credential-bound attestation and a separate
actual-UP/UV assertion, with synthetic roots isolated from the production
metadata signature path. The pair schema rejects shared asset, custody and
dependency records and the live hardware predicate denies stale or revoked
evidence. A governed account advances its security revision when it enters
governance and stays outside consumer recovery and ordinary authority after
role removal. Existing T17 denial-only role revocation remains available.

This foundation keeps privileged admission closed. Witnessed enrollment and
replacement operations, privileged session completion, and application-level
HTTP, gRPC, token and bilingual browser integration still require delivery and
their own acceptance evidence. Physical security keys and Windows Hello
require independent observations under D6. T17A-C01 and all outstanding
independent and production gates remain open.

Migration 21 adds a denial-only containment command for disposable services.
The database requires the physical and effective operator login to match an
installed binding. Its grants permit only revocation and read-only receipt
confirmation. Revocation waits on the shared policy and account guards, then
commits the hardware disposition, account authority fences and existing Class C
audit outbox record together. The receipt is scoped to the original operator,
operation, account and device. It reconciles a lost acknowledgement without
repeating the mutation. Containment remains available without live hardware
metadata and leaves any surviving authenticator available for the separately
governed replacement process.

Authenticator profile changes take the exclusive CP02 policy guard before row
writes. An admitted profile can only be withdrawn. A change to its model,
firmware, root, batch or approval requires a different profile ID. The live
hardware check binds packed attestation to the approved batch and requires a
finite original deadline. These checks provide no user-facing privilege on
their own.

| T17A criterion | Runtime delivery and evidence |
| --- | --- |
| F01 | The verifier and SQL pair predicate check scoped hardware evidence. Initial witnessed enrollment, positive role admission and controlled replacement are open. |
| S01 | Covered denial cases include untrusted attestation, missing or withdrawn trust, and governed saved-code denial after removal of the last role. The full recovery and total-loss route matrix remains open. |
| U01 | Synthetic signed-chain and actual-UV tests exercise the verifier. PostgreSQL rejects shared dependencies, stale account evidence, an absent or nonfinite deadline and withdrawn hardware. The complete CP03 matrix remains open. |
| I01 | The restricted containment role and original-operation receipts are exercised over PostgreSQL. Existing authorization code, exchange, refresh and gRPC validation deny governed accounts with admin HTTP absent. Positive CP02 privileged session and consumer authority are open. |
| X01 | PostgreSQL witnesses the account-lock wait, and transport faults cover both outcomes of an unacknowledged containment commit. Enrollment, replacement and privileged-use overlap, cross-replica and dependency-loss cases remain open. |
| B01 | T17A enrollment, replacement, capability-loss and total-loss browser flows remain open in both locales. Independent physical hardware and accessibility observations are outstanding. |
| D01 | Approved D1–D6 and the implemented containment scope are recorded. Reconcile the final runtime and evidence after the remaining executable criteria. |
| C01 | Open. The real-hardware allowlist remains empty and all three T17A shared gates remain open. |

T42A and T42B own future interactive grants and issuance. T42C owns privileged
consumer admission. The existing privileged user-token paths stay closed while
the required live parent and pair contract is unavailable.

### T17A disposable runtime work in progress

Migration 22 adds witnessed initial enrollment, controlled pair replacement
and typed privileged CP02 hardware evidence. It installs no actor bindings,
subject designations, profiles, trust roots or runtime grants. The role scripts
keep the ceremony service, witness, role operator and session writer separate.
The positive test uses generated certificate chains and two independently
generated credential keys on owned PostgreSQL. Its inventory is mandatory in
`test-security-db`.

The enrollment transaction advances the account fence at entry and again
at role admission. It pairs the exact two witnessed records only after
fresh signed assertions and uses the T17 audit and notification transaction.
Replacement requires a signed actual-UV assertion from a still-admitted
member and a witnessed, independently admitted new device. The swap retires
the original generation and updates the account fence. The receipt is scoped
to the original browser key, account and operation.

The CP02 session record preserves the actual asserted credential, original
authentication time and original expiry. The disposable HTTP bootstrap and
reauthentication paths require the exact browser key and cookie. Reauthentication
adds fresh hardware evidence to that parent without issuing new authority.
The `T17A_DISPOSABLE_PRIVILEGED_LOGIN=true` server option requires the test
environment, distinct checked SQL grants and the mounted primary fence.
Ordinary sessions continue to use the ordinary SQL role contract.

Migration 23 adds one-use hardware action proofs for account status changes and
targeted disclosure of account PII. Each proof binds the existing privileged
session, browser key, exact purpose and target. A dedicated restricted SQL
login consumes it in the transaction that authorizes the operation and writes
the audit intent. A rolled-back operation leaves the proof available while
its original deadline and parent authority remain live. Successful moderation
also commits its lifecycle revision and event intent. Reauthentication and
action proofs retain separate challenge purposes. Migration 24 pins each action
challenge to the permission revision. A later permission change invalidates the
original action challenge or proof, including after the permission is restored.
It also rechecks the retained device, replacement evidence and original
deadline in the deferred replacement commit guard.

Migration 25 extends scoped proofs to the remaining administration and legal
operations. The disposable SQL server uses the separate `T17A_ADMIN_DB_ROLE`
and `T17A_ADMIN_DATABASE_URL` on the same fenced primary. The installed
disposable governance baseline, rate limiter and durable audit configuration
are required. The SQL gRPC listener stays closed. T42A owns durable grants,
T42B owns interactive authorization and consent, and T42C owns privileged
consumer admission and live authority checks.

The test-mode browser ceremony listener also requires a separate
`T17A_ENROLLMENT_DB_ROLE`, `T17A_ENROLLMENT_DATABASE_URL` and
`T17A_ENROLLMENT_TRUST_FILE`. The bundle contains the signed compact FIDO
metadata BLOB, DER revocation lists and approved packed-profile parameters
keyed by exact SQL profile UUID. The runtime verifies the pinned metadata
signer, rejects test signing roots and leaves profile approval and metadata
publication in the existing operator workflows. The ceremony login can execute
only the named enrollment and replacement functions. Separate verifier and role
operator logins hold the approval and role-grant functions.
The browser route `/privileged` is exposed in the disposable web installation
with `IDENTITY_T17A_DISPOSABLE_BROWSER=true`.

The browser UI has separate stages for registration, possession, final role
assertions, fresh reauthentication and replacement. The witness receives
opaque staged references, and the role operator independently completes
admission. An uncertain replacement offers only a read-only check of the
original receipt. The UI clears its local authority on cancellation, loss of
session evidence, or page exit. The HTTP fixture signs with generated device
keys and runs admission, witness approval and role grant on separate,
restricted PostgreSQL connections.

The mandatory browser target uses Chromium virtual authenticators, two Go API
replicas, real PostgreSQL authority, the production Next.js standalone server,
and separate English desktop light and Persian mobile dark journeys. It checks
cookie and browser-key binding, cross-replica bootstrap, same-session hardware
verification, a committed scoped legal hold and replay denial, admin audit
verification, Redis loss, PostgreSQL failure and recovery, and live containment.
Separate browser contract checks exercise enrollment, replacement and the
read-only uncertain-outcome receipt UI. The signed PostgreSQL integration
tests exercise witnessed enrollment and replacement with generated trust
material. Physical hardware admission and accessibility observations require
independent evidence.

The [disposable fault runner](../.github/scripts/privileged-database-faults.mjs)
drives the same signed lifecycle through PostgreSQL shutdown and restart, a
Redis outage, and mismatched cache evidence. The probe checks private bootstrap
and the original parent authority on both sides of the restart.

| Consumer recovery boundary | Disposable verification and remaining acceptance |
| --- | --- |
| Password reset and independent contact recovery | The browser reset routes are unavailable and SQL-mode mounts no consumer password-reset or standalone contact-recovery API. The planned old-contact proof and repair flow remain under T28C. |
| ARC and saved backup codes | The existing PostgreSQL recovery fixture denies code generation, status and redemption after governed role removal and verifies the saved-code rows stay intact. Dedicated ARC and MFA backup-family revocation at the deciding boundary remains under T28A. |
| Alternate enrollment | The witnessed fixture verifies entry requires a one-use authorization, and removing every governed role after total loss cannot restart initial enrollment. A surviving admitted device is required for controlled replacement. |
| Role removal and reclassification | Denial-only role removal stays available after total loss. PostgreSQL keeps the governed category and denies reclassification to ordinary authority. |
| Admin and support | The disposable SQL admin contract mounts scoped account and legal operations. Moderation treats pending and former governed accounts as privileged targets. Support and administrative access provide no total-loss override. |

T17A-C01 remains open for independent physical-device, native accessibility,
qualified Persian security and legal, and deployed-ingress review. The
real-hardware allowlist stays empty. T41A-C01, T16A-C01 and T17-C01 remain
open. T27 stays enforced and T41C stays blocked. Production activation and
outstanding dependency-security findings remain in force.

#### T17A technical acceptance

[Workflow 49101983801](https://github.com/hatefsystems/identity/actions/runs/49101983801)
is the successful automatic pull-request run for delivery head
`fbd413b30614723913c0ea9fe78d68edf05ead52` on `t17a`, attempt 1. It completed
with 34 successful jobs. Publish release images was skipped because this branch
is not a main or tag publication. The tested checkout is merge revision
`fbeefff9dc84e6ed484e202725eb22367145bd42`. Its parents are main
`22d17ead9608afd94c22fe76de0cb728addf60e3` and the delivery head, in that order.

Source fingerprint `bae542672f8384c693fc379c9d48eb67fbe7b0f89cbdaf3eacd14721b390ef6e`
and run `49101983801` attempt `1` match the acceptance-input manifest and the
integration, race, registration and geography reports.

| Generated tree | Files | SHA-256 |
| --- | ---: | --- |
| `apps/identity-api/internal/db` | 36 | `1dff33ade95e7d28ce3f80285b4b1b9d56b6f678a5f026d942aa2afe0c128dfe` |
| `libs/schemas/gen/go` | 4 | `75587d9200428ef0535ad7a880a20f341929b111b2be2db397629dd3118f5c2a` |
| `libs/schemas/gen/ts` | 3 | `c13d5649d6d94d8a873d085c565d777ded166ae7647a5bc09c00e16f0eb90c50` |

The integration aggregate passed all eight suites, 14,357 tests, zero failures
and zero skips. Owned-service teardown completed on every cell.

| Suite | Packages | Tests |
| --- | ---: | ---: |
| `test-admin-integration` | 7 | 2,169 |
| `test-geography-integration` | 1 | 68 |
| `test-grpc-integration` | 4 | 685 |
| `test-legal-workflow-integration` | 4 | 1,870 |
| `test-lifecycle-integration` | 1 | 398 |
| `test-portal-integration` | 21 | 4,855 |
| `test-retention-integration` | 3 | 355 |
| `test-security-db` | 24 | 3,957 |

The race aggregate passed all fourteen packages, 1,588 tests, zero failures
and zero skips, with teardown completed on every cell. The packages are
`actionproof` (217), `adminaction` (45), `audit/signer` (72), `contactcode`
(111), `contactmanager` (75), `geography` (68), `mfa` (127),
`oidc/clientauth` (66), `passwordmanager` (57), `privileged` (26), `recovery`
(85), `registration` (172), `smsotp` (123) and `webauthn` (344). The toolchain
profile is `linux-amd64-cgo-go1.26.5-gcc` with `CGO_ENABLED=1`,
`GOVERSION=go1.26.11` and GCC 13.3.0 for `x86_64-linux-gnu`.

Registration browser evidence passed 36 tests and zero skips for `en` and
`fa-IR`, with owned teardown. It loaded API image
`sha256:0fe9d16eb1769abebb66035d23b9cfe649e6ae862a3b72854da44fe5006d787a`.
Geography browser evidence passed 22 tests and zero skips for both locales,
desktop and mobile journeys, and owned teardown. Admin browser inventory
passed `en` and `fa-IR`, 29 checks and 70 layouts, on the tested merge
revision with a clean worktree. The inventory verifier accepts a locale only
after teardown completes.

Privileged browser evidence passed English desktop light and Persian mobile
dark, including login, reauthentication, the protected legal-hold commit,
Redis loss, PostgreSQL restart, containment and total-loss denial, with
teardown completed. SQL session browser evidence and both portal locales also
completed teardown. Native bfcache and hidden-tab observations remain
unrecorded.

This run is the executable technical record for delivery head `fbd413b`. It
does not close T17A-C01. Independent physical-device, native accessibility,
qualified Persian security and legal review, and deployed-ingress acceptance
remain open. No AAL3, FAL or general conformance claim follows from it.

##### Independent disclosure review

An independent security review of the combined T17A implementation at
`fbd413b30614723913c0ea9fe78d68edf05ead52`, compared with `main` and approved
CP03 D1–D6, confirmed three privileged disclosure defects:

| Severity | Location | Defect |
| --- | --- | --- |
| High | Hold-review history | Decrypted review history was returned from a fresh parent session, and an action-proof header was rejected. |
| High | Unfiltered hold list | An omitted `account_ref` decrypted every account's sealed hold details under a proof targeted only at the operator. |
| Medium | Transparency review | `GET` of a transparency report returned the artifact payload without `legal.transparency.download`. |

Migration 26 admits `legal.holds.reviews.read`, bound to the hold and to
permission `legal.holds.read`. The privileged hold list requires the filtered
account as the proof target. Privileged transparency review keeps the digest
and versions and returns a null payload. Regression coverage is
`TestProtectedAdminAndLegalOperationsHTTPMatrix`. Enrollment, replacement,
recovery exclusion, ordinary SQL authority, browser binding, required
independent MFA, and the empty real-hardware allowlist stay in force. A
follow-up review confirmed the three response-boundary fixes. The final review
below found a hold-history authorization ordering defect and a concurrency
coverage gap.

##### Final six-commit T17A security review

Reviewed `fbd413b30614723913c0ea9fe78d68edf05ead52..aa8fb64fc13f5f0a42c2b52acb6f4118565c9e00`
against CP03 D1–D6 approved at `38ffb3a34a3ee043e8efa4007e092c7eb49eba7d`.

| Commit | Verdict |
| --- | --- |
| `6ae7f1d` | Migration 26 preserves earlier proof purposes and adds live `legal.holds.read` and exact hold binding for `legal.holds.reviews.read`. Account-filtered hold details and metadata-only transparency review close the earlier response defects. Hold-history proof consumption occurred after decrypting the history. The follow-up moves that decision ahead of decryption under the existing actor/account locks. |
| `1184ab2` | Advances explicit migration-head and inventory expectations to 26, including the Goose sentinel count of 27. The read-only, failure atomicity, restricted migrator, concurrency, and forward-only checks remain in force. Reusing an unspent mutation proof preserves the distinct-purpose denial. Its added fixture reauthentication was later superseded. |
| `0bf13ac` | Preserves the account-list proof denial on history followed by success for the exact account. The same verified proof also remains unspent after the cross-account denial. |
| `d9d28a0` | Fixture-only reauthentication goes through the dedicated hardware assertion and issues no renewed parent. The reauthentication workaround was superseded by the subnet correction. The existing HTTP and SQL tests still check original authority times, dedicated freshness, and scoped-proof exclusion. |
| `1d8f42b` | Changes only the disclosure fixture's source subnet, retaining the operator, browser key, cookie, and session. SQL still charges 30 per WebAuthn subnet before nonce allocation. The dedicated subnet test checks the shared quota across routes and the independent subnet. The canonical login-identifier and admin actor limits stay in force. |
| `aa8fb64` | The broad SQL error allowance and unread success counter left the race inconclusive. The replacement observes both real blocking orders and requires the exact committed proof inventory, revocation, account revision and epoch fence, containment receipt, and audit. Deadlock, timeout, serialization, and constraint errors fail the ordered checks. The earlier failed job identified the race test but suppressed the underlying error, so this review does not attribute it to a runtime deadlock. |

[Workflow 49123376708](https://github.com/hatefsystems/identity/actions/runs/49123376708)
passed 34 applicable jobs for the reviewed head. Its tested merge was
`a9952766b81c171c0cadea237dc1a4d5dd2c229b`. Its integration aggregate recorded
eight suites and 14,358 tests with zero failures or skips and completed teardown.
Publication was skipped. The green run preceded the corrections below.

The disposable regression reproduced the history defect with an exact-purpose
proof for a different hold. The response was denied but the sealed history was
opened. The corrected flow checks and stages consumption before decrypting,
under the same transaction as the permission check and audit intent. An
undelivered commit withholds the response and leaves the proof and success audit
uncommitted. One correct request commits one proof and one redacted success
audit. Replay and cross-hold requests cannot decrypt the history. Pressure on
the account guard exercises both containment orders and checks the original
six-proof inventory from a separate connection. The forward-only lineage is
exactly `0..26`, including the Goose sentinel. Production deadlines, SQL
grants, and admission limits remain unchanged.

Technical merge readiness for [PR #26](https://github.com/hatefsystems/identity/pull/26)
requires the correction's final source-bound hosted gates and completed owned
teardown. T17A-C01, the independent observations, production restrictions,
and separate owner authority for merge and T18 remain in force.

#### Approved limited T18 dormant-foundation handoff

On 2026-12-13 the owner approved the limited T18 dependency exception. It
allows later T18 development to use the verified ordinary SQL password and
hardware-denial boundaries after final technical acceptance of T17A, including
the disclosure remediation above. This record does not start T18
implementation, activation, production use, or closure of upstream criteria.

T18 development remains limited to owned disposable services and synthetic
data. It keeps ordinary SQL authority, original browser binding, and required
independent MFA where policy requires it. Privileged and former governed
accounts stay ineligible. The real-hardware allowlist stays empty. T17A-C01,
T17-C01, T16A-C01 and T41A-C01 stay open wherever independent acceptance
remains outstanding. T27 stays enforced and T41C stays blocked. Production
activation restrictions and outstanding dependency-security findings remain
in force. A separate owner approval is required before T18 implementation
starts.

### T18 ordinary primary authentication

T18 completes ordinary-account primary authentication in disposable SQL
session-authority mode over the verified `main` baseline
(`fbd82ef9cf925e75b27351baf42e388f6f65dade`, merged PR #26 head
`fe2f44b74848d6a2afaf2d530028a20ed948c9a9`, post-merge
[workflow 49155654583](https://github.com/hatefsystems/identity/actions/runs/49155654583)).
It reuses T04A canonical username normalization and lookup, T15 exact-byte
Argon2id verification and bounded compute admission, CP02/T16A PostgreSQL
session authority and lock ordering, T17/T17A privileged and former-governed
exclusions, T20 retired contact-only login routes, and T21/T21A bounded
preauthentication and MFA foundations.

Implemented contract and boundaries:

- **Username and password:** `POST /api/v1/auth/login` resolves usernames with
  T04A normalization and verifies password bytes unchanged with T15 Argon2id.
  Empty passwords, unknown usernames, wrong passwords, missing or unsupported
  stored hashes, inactive or deleted accounts, privileged role-holders, and
  former governed accounts all execute dummy/sanitized denial (`401
  invalid_credentials`) without leaking account or credential state.
- **Passkey with actual signed UV:** `WEBAUTHN_USER_VERIFICATION` admits only
  `required`, login options always set `userVerification: "required"`, and
  server verification independently validates `webauthn.get`, `crossOrigin:
  false`, absent `topOrigin`, exact configured origin, exact SHA-256 RP ID hash
  (blocking all-zero AppID fallback), canonical credential ID, canonical
  challenge, account/handle binding, signature, counter progression (allowing
  zero-to-zero and rejecting equal/regressed non-zero counters), backup-flag
  consistency, and actual signed UP and UV before and after signature
  validation. Ordinary passkey authentication remains independent of T17A
  privileged hardware metadata and keeps the real-hardware allowlist empty.
- **PostgreSQL-authoritative decisions and full-policy MFA:** Cryptographic
  verification executes outside the deciding transaction; positive authority
  depends on live PostgreSQL state under the existing lock order. Eligible
  ordinary no-MFA accounts receive a normal session (`204`, `__Host-session`
  cookie, subject/session headers). Eligible ordinary accounts with required
  independent MFA receive bounded preauthentication (`200 mfa_required`, no
  session cookie, original primary evidence/time/browser-key/deadline
  preserved). Missing, disabled, invalid, or revoked MFA evidence yields no
  normal session. Unknown commits return `503 outcome_unknown` with no cookie,
  identity headers, or preauthentication handle. Redis outage, corruption, or
  forged cache entries never grant or alter ordinary authority.
- **T18 versus T18A boundary:** T18 covers canonical username/password and
  discoverable actual-UV passkey sign-in while preserving the existing optional
  named-passkey verified-email evidence guard. T18A separately owns explicit
  verified-email identification for login and remediation of the existing named
  credential-descriptor count and shape signal (assessment F03). T21A/T28B own
  remaining independent MFA and saved-code completion; T23/T27 restrictions
  remain unchanged.

| Criterion | Status and scope |
| --- | --- |
| T18-F01 | Implemented and verified on disposable services: ordinary username/password and actual-UV passkey logins issue normal authority when no MFA is required and bounded preauthentication when independent MFA is required. |
| T18-S01 | Implemented and verified: wrong/missing/unsupported primary credentials, UP-only and UV-without-UP assertions, invalid WebAuthn protocol fields, revoked credentials, unknown/stale policy or evidence, retired contact-only routes (`404`), recovery-derived attempts, and privileged/former-governed/pending-enrollment accounts are denied without issuing normal cookies or authority. |
| T18-U01 | Implemented and verified: exact-byte password, WebAuthn config (`required`-only), WebAuthn protocol/flag/RPIDHash/origin/counter/governance matrix, and recovery-evidence rejection unit tests pass under `-race`. |
| T18-I01 | Implemented and verified over PostgreSQL across two mounted API replicas with restricted SQL roles, shared T15 verifier and admission budgets, cross-replica issuance/consumption, and empty privileged hardware metadata/allowlist tables. |
| T18-X01 | Implemented and verified with deterministic PostgreSQL lock waits (`pg_blocking_pids`) covering password removal/rotation, passkey revocation, role promotion (password and passkey), governance entry, MFA enable/disable policy changes, status/revision changes, challenge replay/foreign-JKT isolation, lock-wait expiry, passkey/preauth/password unknown commits, Redis corruption/outage, PostgreSQL primary-fence withdrawal/restoration (`TestSQLPrimaryRedisAndDatabaseOutageIntegration`), and actual PostgreSQL container shutdown/restart (`sql-session-browser.mjs` `docker stop`/`docker start` in `en` and `fa-IR`). |
| T18-B01 | Automated GATE03 browser checks pass in `en` (LTR) and `fa-IR` (RTL) across desktop/mobile viewports and light/dark themes, exercising password autofill and exact-byte paste, keyboard/focus handling, sanitized password failure, explicit passkey cancellation, expired passkey challenge, preserved browser key, bounded MFA continuation, and zero implicit contact fallback. Independent native-device and accessibility acceptance remain separate. |
| T18-D01 | Authoritative architecture, API, assessment pointers, and readiness documentation updated to reflect actual-UV passkey enforcement, retired contact-only login, and the exact T18/T18A boundary. |
| T18-C01 | Open for independent native-device, accessibility, qualified Persian review, and deployed-ingress observations. Preserves T17A-C01, T17-C01, T16A-C01, and T41A-C01 open, T27 enforced, T41C blocked, empty real-hardware allowlist, production activation restrictions, and outstanding dependency-security findings. |

#### Independent T18 technical security review

An independent review agent audited the complete T18 diff against `main`
(`fbd82ef9cf925e75b27351baf42e388f6f65dade..1f9a9714bfa6a642e0f7f0cbef0a083e85cfadb9`)
across all 17 priority security classes (password verification, enumeration,
WebAuthn substitution, UP-only rejection, browser-key binding, replay,
revocation races, privileged downgrade, MFA enforcement, premature cookies,
recovery/contact exclusion, Redis/PostgreSQL authority, lock ordering,
deadlines, unknown commits, database permissions, and information leakage).

| Severity | Location | Finding and remediation |
| --- | --- | --- |
| Medium | `apps/identity-api/internal/webauthn/service.go:403-413`, `challenge_sql.go:84-95` | In SQL mode, `BeginLogin` propagated `ErrAccountNotActive` from `SQLChallenges.Save` when a non-governed privileged role-holder (or concurrently mutated account) requested named passkey options, returning HTTP `401` instead of a `200` decoy. Fixed by falling back to `beginMockLogin` on `errors.Is(err, ErrAccountNotActive)`, with unit and SQL HTTP regression tests (`TestLoginProtocolVerificationMatrix/named_login_save_ineligible_falls_back_to_mock_decoy` and `TestSQLPasskeyPrimaryMatrixIntegration/excluded_*`). |
| Low | `apps/identity-api/internal/session/sql_authority.go:200` | `SQLAuthority.eligible` omitted an explicit `u.PrivilegedGoverned` guard ahead of PostgreSQL trigger `session_auth.guard_primary`, which would surface trigger `23514` (`503`) instead of `ErrAccountIneligible` (`401` + `RejectSQLSource`) if reached with a current `auth_version`. Added explicit `u.PrivilegedGoverned` denial in `eligible`. |

No Critical or High vulnerabilities were identified. An informational deadline
margin in `sql_delivery_test.go` was also widened.

#### T18 final-source CI verification and failure-boundary audit

[Workflow 49764488857](https://github.com/hatefsystems/identity/actions/runs/49764488857)
(attempt `1`) passed all 34 applicable jobs for PR #27 head
`ad822f29c316d6e6698ab55214d7a1286d7678f7` (with `Publish release images`
expected-skipped on PR). Its tested synthetic merge revision was
`e4301466998e59eb8b85a1fe7b5fdd0ba8bd22c1` with verified parents
`fbd82ef9cf925e75b27351baf42e388f6f65dade` (`main`) and
`ad822f29c316d6e6698ab55214d7a1286d7678f7` (`t18`). Source fingerprint
`120eaca1c1e4203e11500bc82d81b5ecd75c482318e43e528031c8af5b252a3c` and the
generated trees (`apps/identity-api/internal/db`, `libs/schemas/gen/go`,
`libs/schemas/gen/ts`) matched across all source-bound jobs:

- **Integration aggregate (`security-db`)**: 8/8 suites, 65 packages, 14,608
  tests, 0 failed, 0 skipped, owned teardown completed.
- **Race aggregate (`security-race`)**: 14/14 packages, 1,612 tests, 0 failed,
  0 skipped, owned teardown completed (`go1.26.11`, `gcc 13.3.0`,
  `CGO_ENABLED=1`).
- **Browser acceptance**: `portal-browser` (`sql-session-evidence.json` passed
  in `en` and `fa-IR` across 2 themes and 5 viewports, teardown completed),
  `admin-browser-inventory` (`en` and `fa-IR`, 29 checks, 70 layouts),
  `geography-browser` (22 tests, 0 skipped), `registration-browser` (36 tests,
  0 skipped, 0 provider violations, API image
  `sha256:9a5cfac2d875aa042279c2dc919377467e302100bfc53bcd8426194dc1b0fc89`),
  and `compose-smoke`.
- **Test-only commit `ad822f29c316d6e6698ab55214d7a1286d7678f7` audit**:
  Preserves production `webauthn-subnet` (30 per subnet) and login-identifier
  rate limits (varying only fixture `/48` IPv6 test subnets across independent
  subtests in `TestSQLPasskeyPrimaryMatrixIntegration`), preserves
  deterministic `pg_blocking_pids` pre-deadline lock-wait and post-deadline
  expiry denial (`650ms` TTL / `-70ms` wait margin inside `PrimaryDB.Transaction`
  `750ms`/`200ms` caps), preserves original DPoP browser binding and foreign-key
  isolation, and targets the mounted `HEAD /api/v1/users/me` route so forged
  and non-primary cookies are explicitly denied by `sqlSessionUse` (`401`).
- **PostgreSQL outage evidence distinction**:
  - *Primary-fence withdrawal and restoration*:
    `TestSQLPrimaryRedisAndDatabaseOutageIntegration` withdraws and restores the
    SQL primary writer fence (`id.Fence`) directly on `POST /api/v1/auth/login`
    and `POST /api/v1/auth/webauthn/login/generate-options`, confirming `503`
    fail-closed denial with zero authority and clean recovery.
  - *Actual PostgreSQL container shutdown and restart*:
    `.github/scripts/sql-session-browser.mjs` executes real `docker stop` and
    `docker start` against the disposable `postgres:16-alpine` container in
    both `en` and `fa-IR`, confirming `503` fail-closed behavior with private
    views withheld during actual database shutdown, `roleFenceSurvivedRestart`,
    active session and bounded MFA continuity, and subsequent fresh ordinary
    password and actual-UV passkey logins after database restart.

#### Approved limited T18A dormant-foundation handoff

On 2026-12-16 the project owner approved the limited T18A dependency exception,
conditional on successful T18 technical acceptance, merge of
[PR #27](https://github.com/hatefsystems/identity/pull/27), and successful
post-merge CI on `main`. This record does not merge PR #27, start T18A
implementation, activate production authority, or close upstream completion
criteria.

T18A development remains restricted to owned disposable services and synthetic
data. It preserves ordinary SQL authority, original browser binding, and
required independent MFA where policy requires it, and retains assessment F03
named-passkey credential-inventory enumeration remediation as an explicit T18A
requirement. Privileged and former governed accounts remain ineligible and the
real-hardware allowlist remains empty. T18-C01, T17A-C01, T17-C01, T16A-C01,
and T41A-C01 stay open wherever independent acceptance remains outstanding. T27
stays enforced and T41C stays blocked. Production activation remains
unauthorized, and outstanding dependency-security findings remain in force.
Separate owner authorization is required before merging PR #27 or starting T18A
implementation.

#### T18A explicit identification design and verification boundary

Ordinary SQL admission checks mandatory immutable username ownership. The staged
SQL source records an explicit username key and its policy identity, fingerprint,
lookup key identity and epoch, or the SHA-256 binding of the current authenticated
email evidence. Email lookup admits a single eligible
association, including the pending-deletion reservation in uniqueness checking.
The deciding transaction revalidates the exact association under the account
lock, and independent MFA completion rechecks the persisted association before
authority. Session policy revision 3 fences older source contracts through
migration 27. It changes policy metadata and requires a fresh login after the
policy change; it does not migrate account data.

Three named-passkey options designs were considered. Publishing a padded list
would still disclose stable IDs, ordering and descriptor details. Removing
named selection would lose an approved account selection journey. The selected
design uses the normal discoverable options builder for every selection, stores
the candidate account and association privately, and verifies the returned
credential and handle against that exact account. Even a zero-key eligible
account may have a private source; it cannot complete without an eligible
credential. Absent, stale, unverified, ambiguous and excluded selections yield
non-earning sources. A PostgreSQL failure is an unavailable response.

The staged SQL installation requires resident credentials for the descriptor-free
chooser. Nonresident keys cannot complete these ceremonies. The browser or
authenticator may display locally available accounts for the RP and the
user may observe selection, cancellation, and the final result. Browser/OS
behavior, timing above the existing minimum floor, contention and service
availability remain measurable. No universal timing or constant-work claim
is made. The stored ordinary credential representation does not persist
transport hints; descriptor-free options cannot emit them. The password quota
remains per canonical explicitly selected identifier, with shared subnet and
Argon2 admission. An account with both identifiers can receive attempts through
each selection; correlating anonymous quota responses across aliases would reveal
association.

The SQL integration matrix exercises descriptor absence, exact response
length and shape with only the random challenge substituted, repeated requests,
sanitized foreign-credential denials, email/password and named/passkey success,
email-absent paths, ambiguous associations and changed proof provenance. Timing
samples are diagnostic observations. Full hosted GATE01/GATE02/GATE03 and
independent review remain prerequisite evidence for T18A-C01. The approved
limited dormant-foundation restriction, T27 gate and empty real-hardware
allowlist continue to apply.


On 2026-12-19, the focused owned PostgreSQL/Redis run passed
`TestT18AExplicitIdentificationAndAnonymousOptionsIntegration`,
`TestSQLPrimaryDecisionAfterSecurityMutationIntegration`,
`TestSQLPrimaryRedisAndDatabaseOutageIntegration` and
`TestSQLPasskeyAndPreauthConcurrencyIntegration` with confirmed service teardown.
Across 20 populations and 60 options responses, all bodies were 147 bytes,
with identical non-challenge fields and relevant headers. The recorded end-to-end
options samples ranged from approximately 165 to 222 milliseconds on this
disposable fixture, which does not establish timing immunity. The lock-wait
matrix included email replacement, verification removal and named-email removal.
Focused Go race tests and vet, SQL vet, web lint and type checking, 163 focused
web tests and 195 harness tests passed. The independent static review found
no blocking findings within the staged SQL scope. Hosted CI and independent
manual platform/Persian/accessibility acceptance are still pending.

## T22A deciding-transaction checks

The portal browser job executes `t22a-decisions.mjs` against owned PostgreSQL
and Redis with the race detector. The expanded inventory covers ordinary UV
and TOTP earning, scoped proof HTTP issuance and spending, pending first and
additional passkeys, MFA setup/verify/disable, contact ownership and removal,
blocked-lock revocation/expiry, replica contention and lost COMMIT acknowledgements.
The inventory includes native UV password mutations on accounts without MFA,
scoped password-change SID revocation, and TOTP earning after a committed burn
with a real SID or policy wait. [Identity API run 51052210173](https://github.com/hatefsystems/identity/actions/runs/51052210173)
on revision `db34776b0b06926b72ef2b6422b1ce45e0590001` passed all 34 applicable
hosted jobs (with release publication skipped as expected on `t22a`), including
all eight integration suites (15,075 tests), all fourteen package race cells
(1,621 tests), the corrected standalone web image and production-browser CSP
gate (`web:test-csp-browser` across `en` and `fa-IR`), the dependent full-stack
Compose smoke gate (`compose-smoke`), and all admin, geography, registration,
privileged and portal browser suites with verified teardown.
SQL session browser acceptance exercises the untagged production API binary in
both locales with synthetic authenticators and owned SMTP and SMS.ir contract
fixtures. Each maintenance locale retains the actual contact quotas and verifies
teardown. Live provider receipts and physical authenticator acceptance remain
independent.
The historical `redisbrowserregression` build stays excluded from images and
cannot supply production-binary acceptance.

Independent final-source security review confirmed zero in-scope defects across
all ordinary SQL action consumers, and the project owner approved scoped
technical acceptance of the disposable T22A foundation and a limited development
handoff to `T23A` (after PR merge approval and green post-merge `main` CI;
documentation revision `15ba2ba8978e79f4333defb9a1df0f397b964e97` also passed
all 34 applicable jobs in
[Identity API run 51171096624](https://github.com/hatefsystems/identity/actions/runs/51171096624));
see [the T22A record](t22a-deciding-transaction-verification.md). Previously
accepted `T23-C01` remains intact, while `T22A-C01` remains open pending `T23A`
durable repair-barrier enforcement, open upstream `C01` closures (`T16A-C01`,
`T17A-C01`, `T21A-C01`, `T22-C01`) and independent manual/deployment gates
(`G02`–`G14`). `T27`, `T41C`, CP03 hardware restrictions and production
activation gates remain unchanged.

## T23A repair-barrier foundation

The [T23A CP04 evidence record](t23a-repair-barrier-verification.md) records the
exact post-merge baseline, owner-approved limited development handoff despite
GHCR publication failure, implementation and criterion-specific verification.
T23A integrates the barrier with the T16A/T21A normal authority graph and the
T22A final action-parent check. Its disposable tests exercise restricted repair
transaction fixtures with actual SQL HTTP admission. T23-C01 remains accepted.
All 34 applicable jobs passed on the implementation source. The CP04 evidence
record binds the integration and race inventories, browser evidence and
tested merge revision to the run.
[T23A implementation workflow](https://github.com/hatefsystems/identity/actions/runs/51872429465)
T22A-C01, T16A-C01, T17A-C01, T21A-C01 and T22-C01 remain open independently.
T23A-C01, CP04 independent review, manual G02–G14, T28/T29/T38C journeys,
T41C activation and T42 acceptance remain gated by their actual evidence.

## T24 development authorization

The [owner decision](pre-launch-development-authorization.md#t24-authorization)
authorizes isolated T24 development against the verified SQL foundations while
the independent upstream acceptance and production criteria remain open.
The [T24 record](t24-password-management-verification.md) specifies the
password management decisions and verification inventory.

Review remediation adds SQL derivation-time authority and saved-code tests
to the deciding-transaction race gate. The SQL browser evidence separates
equal-password uncertainty from a committed change that invalidates the
session, including keyboard focus, removal denial and read-only reconciliation
in both locales. This does not qualify real devices or production delivery.
Normal password-only sign-in is distinct from management: the disposable
panel uses scoped native UV or enrolled TOTP, not the API-only password and
verified-contact change path. T38C owns full management UI and T29A restricted
repair. T24-C01, T22A-C01, T23A-C01, T41A-C01, CP04 and CP05 remain independent
decisions. The historical local portal deadline remains unresolved.

## T25 first-passkey evidence

The [T25 record](t25-first-passkey-enrollment-verification.md) maps the SQL
HTTP tests, race inventory and bilingual production-binary journeys. Inspect
`sql-action-decisions.json` and both maintenance entries in
`sql-session-evidence.json` from the same tested revision. Require complete
teardown and the integration and race aggregates. Automated Chromium coverage
cannot close independent GATE03, upstream C01 or production criteria.

## T27 primary contact evidence

The [T27 record](t27-contact-management-verification.md) supplements, not
replaces, the historical verification-in-progress record. Require the seven
T27 HTTP tests in `sql-action-decisions.json` alongside the T22A, T24 and
T25 tests. Match the source, generated inputs, run and attempt across the
integration and race aggregates. Require witnessed PostgreSQL blocking,
one-winner state, exact intent counts, suppression and rollback, no skips and
confirmed cleanup. T27-B01 is N/A; keep all browser regression gates. T38C
owns contact UI accessibility. C01 requires independent review, not just CI.

## T27A contact recovery cooldown

[CP04 and TEST12 evidence](t27a-contact-recovery-cooldown-verification.md)
extends the T23A repair fence and T27 current-contact checks. Require
microsecond boundaries, registration replay and rollback, distinct verified
and eligible survivor denials, SQL-witnessed contention, re-addition,
restricted grant invalidation and masked bilingual browser evidence.
The automatic draft PR run supplies source-bound inventories and teardown.
Independent CP04 review, manual GATE03, ingress, route provisioning and
production acceptance remain open. The T41C gate remains in force.

For [independent re-review](t27a-contact-recovery-cooldown-verification.md#independent-review-remediation),
require the restricted birth ACL and rollback cases, migration 30 to 31 with
unchanged historical rows, deadline agreement across PostgreSQL and Redis,
both lock-boundary directions, both enrollment COMMIT acknowledgement losses,
and the two separate bilingual contact read controls. No implementation run
closes T27A-C01 or CP04 by itself.
