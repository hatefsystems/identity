# T23 resulting-state security

**T23-C01 completed on 2026-12-06.** The post-merge baseline is
`7a6c490b06534f784d08ed873a131e35aa0f87c1`.
[Identity API baseline run](https://github.com/hatefsystems/identity/actions/runs/47670435997)

T13 provides truthful optional-email storage and reader contracts. T13-C01
retains pre-launch release work. T14-C01 verifies destination-bound contact
evidence, and T16-C01 verifies the earned-authentication evidence contract.
T22 merged through PR #19. T22-C01 retains the inherited Redis lookup during a
held account lock. T23 reuses those session checks. T22A owns comprehensive
SQL fresh-action and session revalidation. [Prerequisite evidence](security-testing-and-readiness.md)
[Approved CP02](t16a-cp02-session-authority-review.md)

## Baseline assessment and runtime coverage

| Writer | Authorization and serialization | Baseline observation and T23 decision |
| --- | --- | --- |
| Password add/change with `PUT /api/v1/users/me/password` and removal with `DELETE` | Fresh UV/TOTP or purpose-bound password-change proof where permitted. Hashing precedes namespace and account locks. | The partial check counted stored passkey rows and omitted verified contacts. Evaluate the proposed verifier with current username, primary methods and contacts before writing. Real changes bump auth version once. Equal-verifier change and absent removal keep existing one-use rules. [Password manager](../apps/identity-api/internal/passwordmanager/service.go#L111) |
| Additional and first passkey finish at `POST /api/v1/auth/webauthn/register/verify` | Existing Step-up or first-key purpose, ceremony binding, version and first-key deadline. Namespace guard, account mutex and user row. | The transaction verified the ceremony and incremented the version without checking complete protection. Evaluate eligible proposed public-key material with the locked account. [WebAuthn service](../apps/identity-api/internal/webauthn/service.go#L144) |
| Restricted recovery passkey finish at `POST /api/v1/auth/enrollment/webauthn/register/verify` | Existing restricted session and UV ceremony; same deciding writer. | Apply the same resulting-state decision. This route retains the pre-existing restricted admission and claim boundary. [Recovery API](../apps/identity-api/internal/server/recovery.go) |
| Passkey deletion at `DELETE /api/v1/auth/webauthn/keys/{id}` | Existing fresh Step-up, ownership and captured auth version. | The partial check subtracted every row equally. Only subtract the requested credential if its material counts as eligible. Use an advisory projection for the key list and enforce the decision again on deletion. [WebAuthn service](../apps/identity-api/internal/webauthn/service.go#L1195) |
| Passkey rename at `PATCH /api/v1/auth/webauthn/keys/{id}` | Existing Step-up, ownership, captured version and account serialization. | Update display metadata only. Keep auth version, factor generations and existing authority. [WebAuthn service](../apps/identity-api/internal/webauthn/service.go#L1145) |
| TOTP `POST /api/v1/auth/mfa/generate`, `POST /api/v1/auth/mfa/verify` and `DELETE /api/v1/auth/mfa` | Existing scoped enrollment purpose or fresh UV/TOTP as applicable. The pending enrollment and account share the established transaction. | Check the proposed factor after verifying enrollment. Current ordinary opt-in TOTP supports strongly authorized disable. Every other writer preserves the enabled MFA requirement. Real enable or disable advances TOTP generation and auth version once. Pending-only disable preserves both. [MFA service](../apps/identity-api/internal/mfa/service.go#L337) |
| Email and mobile `POST /api/v1/users/me/{email,phone}/send-code`, `POST /api/v1/users/me/{email,phone}/verify` and `DELETE /api/v1/users/me/{email,phone}` | Old contact action authorization, separately earned exact new ownership, current auth version and deadline. | Validate the proposed evidence and retained contact. The SQL evidence trigger removes superseded proof. Finishing a fresh reverification retains original verification evidence and the existing auth fence. Absent removal still consumes authorized proof without bumping the version. T27 keeps present-email removal closed. [Contact manager](../apps/identity-api/internal/contactmanager/service.go#L598) |
| Internal SMS phone writer | Internal conditional current-version writer. Its delivery-only runtime construction has no management policy and fails closed for direct writes. | A configured SQL writer uses the same namespace, account and row order and shared resulting-state decision. Current runtime contact mutations use the contact manager. [SMS PostgreSQL store](../apps/identity-api/internal/smsotp/users.go#L85) |
| gRPC, login, account lifecycle and background jobs | gRPC profile operations are readers. Login can update counters and replay state. Lifecycle and privacy operate on account status or terminal purge under their own contracts. | These paths do not manage individual factors on an active account. Registration birth, trusted role provisioning and future writers retain their owning policies and gates. [gRPC service](../apps/identity-api/internal/identitygrpc/service.go) |

**Severity.** Loss of the last verified contact or reliance on unusable primary material can lock a user out after a committed security change. Treating an ordinary passkey or TOTP as sufficient privileged protection creates a high-severity policy gap. A role alone supplies no evidence of current hardware or an independent backup. The management guard declines privileged security mutations while T17A evidence remains unavailable.

## Eligibility and transaction contract

[Shared policy check and PostgreSQL snapshot](../apps/identity-api/internal/accountpolicy/management.go#L37)

| Protection | Evidence used by T23 |
| --- | --- |
| Username | Current protected username projected by the admitted username store under its policy guard. |
| Password | An enabled password route, a protected username and a verifier accepted by login's format admission. |
| Passkey | An account-bound credential with a usable WebAuthn public key and handle, and stored evidence of UP and UV. Sign-in verifies actual UV again. The database has no separate disabled-credential state. |
| Verified contact | T14 evidence authenticates the exact account, channel, current destination, verification method and time. A field, index or an invalidated or unreadable envelope does not count. T14 v1 proof can demonstrate exact ownership even when registration versus maintenance origin was unavailable. |
| Independent MFA | An enabled factor needs usable TOTP material. The existing ordinary disable ceremony may clear opt-in TOTP after explicitly authorized fresh Step-up. |
| Privileged protection | T17A supplies hardware-backed UV and independent backup admission. Decline privileged security mutations until that evidence is available. |

The caller holds the admitted username policy guard, subject advisory mutex and
user row lock through the decision and commit. The shared guard reads primary
PostgreSQL through that transaction and checks a copy of the state with the
authorized change applied. Replacing evidence, consuming SQL claims where the
existing contract requires it, advancing versions, and staging existing
invalidation and lifecycle effects share the commit. Other replicas must read
the new version and state after acquiring the same subject lock. Known rollback
preserves protected state and versions. Lost commit acknowledgement requires
reconciliation through the existing path and gives no authority to replay.

T23 needs one current **verified** contact. T27A decides which verified
destinations qualify for **recovery**, including cooldown and origin rules.
The present-email operation gate remains in place through T41C. T17 owns wider
category/session fencing. T22A owns final live SQL authority. T23A owns the
durable repair barrier. T24–T29 own their lifecycle writers and must preserve
this transaction contract when they add or replace a writer. T38C owns the
presentation of blocked actions.

## Verification evidence

The first two local portal suite runs were diagnostic. They exercised changing
working trees and did not satisfy the full package inventory. The second
reported 15 packages, 4,474 tests, 121 failures and zero skips. Both verified
teardown of their owned services. The reports remain outside the repository
under the run-owned temporary artifact directories. Neither run establishes
GATE01 or GATE02.

The targeted run on the implementation source of
`456cf55879a3d9c525d48d8d3fad5fc38abc3808` passed 91 distinct Go test
cases across six packages with zero skips. Nx ran the selection twice.
It exercised first-key HTTP with email and SMS, real password removal with an
independent SQL reader, competing factor and contact changes, rollback,
and T22's wire faults immediately before and after commit. The competing
email/phone test observed two PostgreSQL backends waiting on one account.
Phone removal committed once and the retained email still had its exact proof.
The isolated PostgreSQL, Redis, NATS and Docker network teardown completed.

| Local check | Scope and result |
| --- | --- |
| Go race | `npm exec -- nx exec -p identity-api -- go -C "$PWD/apps/identity-api" test -race -count=1` across the eight changed runtime packages. Passed on the initial implementation. |
| Tagged vet and fixture unit tests | Integration-tagged vet on affected Go packages and `go test -tags=portalfixture -count=1 ./cmd/portal-fixture` through Nx. Passed. |
| Real services | `go test -tags=integration -count=1 -v -p=2 -run` with the focused T23 and inherited consumer selection via Nx on services from `startPortalServices`. Passed. Diagnostic log SHA-256 `962460bbb67bcc0ae58af382731e9d0d8fff93e58b175ff4136569cb18b228f9`. |
| Harness | `npm exec -- nx exec -p schemas -- node --test "$PWD/.github/scripts/portal-harness.test.mjs"`. 186 passed, zero failed or skipped. |
| Documentation | `npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/check-documentation.mjs" --references-only`. 31 documents and 807 links checked on the initial implementation. |

Go 1.26.5 and Node 24.18.0 were used locally. The pinned linter is
golangci-lint 2.12.2. The first tagged lint pass surfaced fixture helper
style and selector issues, addressed in the following checkpoint.
[Draft PR and hosted checks](https://github.com/hatefsystems/identity/pull/20)

The initial hosted run surfaced tagged lint issues, a missing management
policy in the internal SMS writer fixture, a contact-deadline fault injector
that no longer wrapped the guard's cipher, and a browser fixture action
missing from the test-only command allowlist. These findings prompted fixture,
dependency wiring and lint corrections. The failures remain in the hosted
history. [Initial Identity API run](https://github.com/hatefsystems/identity/actions/runs/47683347604)

The corrective local run passed 76 distinct cases, including both lock orders
for MFA versus an internal verified-contact replacement and expiration during
contact evidence evaluation. The portal fixture installed and verified
protection on owned services. A separate tagged race run observed both a
contended subject and a successful unrelated subject write in the same
database before the held account lock was released. The password and last-passkey removal test also waited for
two transactions to queue on the same PostgreSQL advisory lock. An independent
connection observed one committed removal, one retained primary and one
auth-version increment. The disposable resources were removed after each run.

## Source-bound acceptance

The implementation revision
`18697855596e0c1765f4ccce3aaaa0643113d246` passed GATE01 and GATE02.
The workflow recorded 33 successful jobs. The release publication job was
skipped as expected on the task branch. The first portal job timed out
waiting for the login link in the keyless SQL-session browser case.
The targeted rerun passed the same assertion in both locales on the same
revision. The archived first attempt retains the timeout.
[Implementation workflow](https://github.com/hatefsystems/identity/actions/runs/47690122770)

| Gate | Exact-source evidence |
| --- | --- |
| Source and generated inputs | Source digest `27bff443a817033e56ce873a1240cb254bffd60524f961d41d77029684a74705`. Generated SQLC bindings and Go/TypeScript schemas reproduced in two clean passes and were restored by the dependent verification jobs. |
| Build, vet, lint and unit/race | `Generated code, tests, and static checks` passed, including normal and integration-tagged vet and golangci-lint, SQLC vet, schema lint, full Go tests and builds. |
| Real SQL, Redis, HTTP and gRPC | Eight required suites executed 13,889 test cases with zero failures and zero skips. The aggregate confirms isolated teardown for every suite. |
| Isolated race matrix | Thirteen required packages executed 1,543 test cases with zero failures and zero skips. The aggregate confirms isolated teardown for every package. |
| Shared browser and Compose | Frontend checks and build, both admin locales, both portal locales, the two-replica SQL-session handoff, geography, registration on the checksum-bound image and full-stack Compose passed. Portal and SQL-session artifacts confirm teardown. |
| Documentation | The repository references checker passed on the implementation revision. The evidence-only revision records acceptance, without changing runtime code, tests or CI configuration. |

The hosted runner used workflow Node 24, Go `1.26.11`, GCC `13.3.0`,
golangci-lint `2.12.2` and workspace Nx `23.1.0`. The workflow and pinned
Nx targets contain the exact hosted commands and inventories.
[Workflow source](../.github/workflows/identity-api.yml)

| Artifact | ID | SHA-256 |
| --- | --- | --- |
| `acceptance-inputs-47690122770-1` | `16005071235` | `b58704e7afd4c49c32c4f191bae7c2e9349dc48d2213686f0e19d0196d22b4cc` |
| `integration-aggregate` | `16005029847` | `4756982a525ab52650fc289cba3e9313f77ce36f7b50bea8f1c13542c10f16b1` |
| `security-race-aggregate` | `16005357729` | `ceeadca0ee4c7c81e2cb6d3650a5f6b2c96b65fca70e9916ec1fb7991ab92266` |
| `portal-browser-evidence` | `16006202235` | `6c167534d8256006d9250fbbf3bf298b3c341c57c7634c5f81eb8a947fd524dd` |
| `admin-browser-aggregate` | `16005136419` | `790bd82007d3235853a53292cf77915232fc033e8d8479d8eabe7588a2f80fd0` |
| `geography-browser-evidence` | `16004408232` | `0d4f7ca596793e7454a9df2f8b7f56f350dbc308f3caa3adfbbccac214c895fc` |
| `registration-browser-evidence` | `16005800659` | `2d6a49ab14f2fdff451065b1abe798d77ec4186d40022715ffae733982bcd938` |

## Acceptance by criterion

| Criterion | Disposition |
| --- | --- |
| T23-F01 | Passed. HTTP and PostgreSQL tests verified authorized removal with a retained primary and verified contact. Passkey renames preserved usable authority and versions. |
| T23-S01 | Passed. Negative cases protected the last eligible primary and verified contact. Privileged security changes fail closed while approved hardware and independent backup evidence are unavailable. Strong proof requirements and T27 remained enforced. |
| T23-U01 | Passed. The 100-case resulting-state matrix and credential tests covered combinations of primary factors, verified contacts, and required MFA and privileged protection. |
| T23-I01 | Passed. Existing account-security writers use transaction-bound protection under account serialization. Real HTTP, alternate writer and service tests covered positive and negative outcomes. |
| T23-X01 | Passed. PostgreSQL contention produced one safe winner. Independent account writes progressed, known rollback retained protections and versions, and lost commit acknowledgement did not restore authority or permit replay. |
| T23-B01 | N/A for the backend guard. T38C owns blocked-action presentation. The shared browser regressions passed. |
| T23-D01 | Passed. The policy, runtime writers and transaction contract distinguish verified contact from T27A recovery eligibility. |
| T23-C01 | Complete for the verified implementation. T22-C01 remains open, and T41C owns production activation. |

Physical hardware, provider qualification, deployed ingress, assistive
technology and pre-launch acceptance stay with their separate gates. The
browser artifacts also retain the unobserved native history-restore and
hidden-tab cases. T23 verification used disposable services and confirms the
tested behaviors and resource teardown. Production performance has its own
measurement requirements.
