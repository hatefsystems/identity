# T23A durable one-repair barrier

## Baseline and authorized handoff

The combined starting revision is `4cb97ae46c02c1435e0c49ac29e2e6c409f5b99c`
(post-merge PR #30). [Identity API run 51231261557](https://github.com/hatefsystems/identity/actions/runs/51231261557)
completed 34 technical jobs successfully. The exact-source integration aggregate
recorded 15,092 tests across 65 package executions and the race aggregate 1,621
tests across 14 packages, both with zero skips and completed owned-service
teardown. Registration browser recorded 36 tests, zero failed or skipped, and
completed teardown. The source digest was
`99df13ca5f8d954fefe82b3cb3d3f20d7b79c23d0fce2b034bcc81188f151099`.
The generated SQL, Go protobuf and TypeScript protobuf digests were respectively
`c95ea47d22bb415413d30b45ee46a9f2d6b385053f3840746fe7ef075c6e9bf0`,
`75587d9200428ef0535ad7a880a20f341929b111b2be2db397629dd3118f5c2a`, and
`c13d5649d6d94d8a873d085c565d777ded166ae7647a5bc09c00e16f0eb90c50`.

The overall run failed in [Publish release images](https://github.com/hatefsystems/identity/actions/runs/51231261557/job/158258485094)
at `Publish verified versions and promote stable aliases` with Docker
`unknown blob`. API version publication was absent after the failed push,
web publication and alias changes were unattempted. On 2026-12-23 the owner
explicitly authorized limited T23A development from this technically green
baseline while leaving publication open. This is a specific development handoff.
All independent upstream acceptance and deployment restrictions continue to apply.

| Dependency | Combined-source implementation | Acceptance / handoff |
| --- | --- | --- |
| T16A | `session_auth.attempt`, `primary_evidence`, `preauth`, `completion`, `browser_session`; account auth-version/epoch ordering; caller-owned `DecidePrimaryTx`, `CompleteNormalTx`, `FreshLoginHookTx` and primary readiness. | CP02 foundation and ordinary MFA verified. T16A-C01 open for independent and other named gates. |
| T17A | `privileged_auth` hardware enrollment/login/parent/action evidence, approved current trust and backup pair, governed category and role fencing. | T17A-C01 open. Empty real-hardware allowlist and synthetic/disposable restrictions preserved. Ordinary repair excludes privileged accounts. |
| T21A | `factor_generation`, `accepted_step`, durable primary-bound preauth and same-transaction TOTP replay in `GetLoginStep`. | Ordinary implementation recorded; T21A-C01 open. T28B backup admission stays closed. |
| T22A | `ResolveNormalTx`, `LockActionTx`, `RecheckActionTx`, exact SID/evidence/deadline and pending/proof guards. | Limited handoff approved, T22A-C01 and T22-C01 open. Actual SEC07 integration added here. |
| T23 | `accountpolicy.ReadManagement`, `CheckResulting`, contact/eligible-primary and category protection. | T23-C01 accepted, regression gates apply. T23A adds a barrier check before management decisions. |
| T40B | SQL enqueue, reservable v2 `security.change.arc` repaired contract and compatible readers. | T40B-C01 complete for repository readers. External acceptance and T41C remain open. |

The baseline contained the hook contract but production composition supplied no
barrier. Normal-session lookup and T22A rechecks had no durable barrier predicate.
The Redis-mode human authority reader also lacked that predicate, even though
sensitive Redis management routes were closed. These are the confirmed T23A gaps.

## CP04 design and transaction review

Use the existing approved [authentication and recovery policy](authentication-and-recovery-policy.md),
[CP02 lock and session authority decision](t16a-cp02-session-authority-review.md),
[CP03 hardware review](t17a-cp03-hardware-admission-review.md) and
[architecture decision](adr/0001-authentication-recovery-and-security-state-authority.md).
T23A stages no recovery endpoint or ordinary production SQL action activation.

`session_auth.repair_barrier` in migration 29 stores an immutable row for each
committed repair and a single active barrier per account enforced by a partial
unique index. The primary key is the exact one-use repair identity. The account,
factor, new and optionally replaced credential ID digest, credential generation,
repair `auth_version`, `auth_epoch`, session policy revision, required-MFA flag,
TOTP generation and database repair time are recorded. The monotonically ordered
repair epoch is the barrier version. An active row has no clearing attempt. A
cleared row retains the exact clearing SQL attempt and SID, current security and
policy version, primary method, credential digest, verification time, applicable
TOTP generation/step/time and completion/clearing time. Historical snapshots do
not keep login graphs alive beyond their established retention window. Routine
cleanup cannot erase barriers. The existing physical-account erasure transaction
removes barrier history under its pending-deletion and legal-hold checks.

`auth_version` is the existing account security and primary-credential generation
fence. `auth_epoch` is its strictly ordered discoverable-source fence. The
repair-era independent TOTP generation is distinct. `lifecycle_revision` retains
its current lifecycle-event purpose. Session policy manifest revision 4 is
forward-only and fences incompatible binaries and old SQL evidence by digest.

| Current state | Operation / evidence | Result |
| --- | --- | --- |
| No active barrier | Eligible ordinary, one-use purpose/target-bound grant and exact factor mutation with security version advanced | One active row, no normal authority from repair. |
| No active barrier | Ineligible, cancelled, expired, failed or uncompleted mutation | No committed barrier; rollback all effects. |
| Active | Another ARC, recovery challenge, grant, code regeneration, old contact OTP or alternate factor management | Denied. Registration birth remains separate; ordinary account mutations require fresh clear-barrier authority. |
| Active | Primary source from before the repair, including older named password/passkey attempt or earlier discoverable begin epoch | Denied, even with later verification time or new credential material. |
| Active, ordinary password-only | Current fresh password verification, complete unchanged policy | Clear exact barrier and issue normal SQL session atomically. |
| Active, ordinary passkey | Current owned passkey assertion with actual UV | Apply entire current policy; clear only on normal completion. |
| Active, independent MFA required | Fresh eligible primary without actual independent completion | Preauth only. Barrier remains active. |
| Active, independent MFA required | Fresh primary and current T21A TOTP generation/accepted step in its deciding transaction | Clear exact barrier and issue normal SQL session atomically. |
| Active, independent MFA required | Backup alone, OTP alone, stale step or primary, MFA disable, missing or unsupported evidence | Denied. T28B primary-bound backup admission remains separately owned. |
| Privileged or governed | Consumer repair, reclassification or fallback | Denied. Active barrier blocks promotion/governance and cannot reset using privileged or ordinary fallback. Existing CP03 admission requires approved hardware and independent backup; it remains separately gated. |
| Cleared | Old repair response, refresh, token, or old normal session | Cannot write or clear another barrier; the next repair uses a new unique identity, higher epoch and exact latest clear fence. |

Deliberate multi-factor-loss lockout remains. A repaired primary cannot be
pre-existing independent surviving evidence for a second repair. In particular,
losing both the required MFA and all primaries cannot be recovered by repair of
one and immediate repair of the other. Actual independently earned full-policy
login is the only reset. Time, inventory, administrative actions, Redis state,
contact proof, extra ARC and backup issuance have no reset transition.

### Deciding transactions and writer contract

Follow the approved CP02 order (applicable username policy guard, shared session
policy guard, preauth capacity when needed, account advisory mutex, user row,
active barrier row, then the existing source/session, contact, proof, pending
operation, factor/credential and intent classes in their established order).
The account mutex covers a missing barrier row. SQL fresh reads follow waits.
Normal login may lock an active barrier; ordinary actions resolve the exact
parent and deny it. Reset writes the already-locked row after staging the normal
source graph, never acquiring a second account or opening another transaction.
The database requires the session and completion to be newly inserted in the
reset transaction and the barrier to have been committed earlier. It verifies
current category, status, version/generation, exact account/attempt/SID, actual UV
for passkeys, current required-MFA state, TOTP generation, and ordinary flow.
Named and password attempts pin the captured account version. Discoverable
attempts pin a begin epoch strictly after the repair epoch. Verification time is
an additional constraint. The normal graph's deferred checks establish actual
MFA replay lineage and same-transaction issuance. A separate deferred session
constraint vetoes any staged normal session that leaves an active barrier.
The primary database decides all these facts.

Future T28C must read `CurrentRepairFenceTx` under these locks at repair-grant
admission and freeze the latest cleared repair identity and clearing attempt
(or both zero for accounts without history) in its grant. It must verify the
actual ARC, old-contact eligibility, purpose, category, original deadline, JKT,
and pre-existing surviving factor evidence where required. This check also denies
an active barrier before any further grant issuance.

Future T29A/B/C must acquire the username guard and call `LockRepairTx` with the
exact authenticated grant's repair identity, factor, auth version/epoch, policy
revision, ARC family generation, latest clear fence, original deadline and
applicable new/old passkey IDs. This returns a transaction-bound snapshot.
The repair writer independently performs final grant verification and one-use
consumption, exact factor mutation, resulting-state policy check and version
advance. It retains unrelated credential material, contact and username state,
required MFA, and the existing TOTP generation unless the named operation is
TOTP replacement, which must advance it once. `ActivateTx` exercises the SQL
barrier and T40B audit foundation in disposable fixtures. Real T29 writers must
use the approved combined `ActivateWithNoticeTx` contract when notification
admission is available, preserving the existing security notice policy, locale,
reader compatibility, and atomic audit/notice intents. This method gives no
provider authority and fails if the writer is missing, rejected or errors.
Every caller owns rollback on failure and final `CheckDecisionDeadlineTx` after
all applicable intents, then immediately COMMIT using `PrimaryDB.Transaction`.
The API role used by current normal/action routes has zero activation grants.
Grant consumption and code family consequences are T28C/T29-owned, and the
fixture grant ledger tests their required atomic boundary without introducing
production grant issuance. No other writer may activate or clear this relation.

Known rollback removes the mutation, grant spend, repair barrier and intents
together. Unknown COMMIT acknowledgement releases no repair or normal authority
and cannot authorize replay. A later fresh login is a new ceremony. The barrier
stores the outcome whether or not its acknowledgement reached a caller. Current
account version invalidates all older authorization artifacts. Reset does not
extend a source, proof, session, TOTP or grant deadline.

### Database runtime permissions

The table is owned by the existing NOLOGIN session owner. Normal and disposable
ordinary action SQL roles have SELECT and UPDATE of just `reset_attempt` and
`reset_sid`; the trigger derives all other clearing columns. INSERT, DELETE,
TRUNCATE, provenance modification, and direct arbitrary reset are denied.
Privileged login uses the same role baseline and explicitly denies active
barriers. The distinct privileged admin role receives only the scoped barrier
row-lock function, with no barrier table read/write grants. The shared CP03
live-pair predicate also denies active barriers. The Redis/contact SQL runtime grant is restricted to SELECT of account
and reset-attempt columns for denial at existing session/token checks. The Redis reader has no positive admission or clearance capability. The expirer receives
SELECT/DELETE for the existing account-erasure procedure. The migration's
partial index, deferred admission trigger, ACLs, role ownership and integrity
triggers are covered by the runtime catalog checks. Direct relevant user-factor,
WebAuthn material, TOTP-generation and role writers are fenced by triggers as
additional protection. Cosmetic key names and verified assertion counters do
not trip credential guards. An active barrier cannot change MFA policy or enter
privileged governance by a direct alternate factor or role mutation.

## Entry-point and mutation inventory

| Entry point and writer | Barrier decision / owner |
| --- | --- |
| POST `/api/v1/auth/login` | `login.SQLLogin.Password`, `DecidePrimaryTx`, mandatory fresh-login finalizer; valid required-MFA primary only preauth. |
| POST `/api/v1/auth/webauthn/login/generate-options`, `/verify` | Existing SQL named/discoverable attempt, real UV and credential ownership/version/epoch, full-policy hook on final normal issuance. |
| POST `/api/v1/auth/login/mfa` | `CompleteNormalTx` after current source and accepted TOTP step; reset with complete graph, no preauth reset. |
| GET/HEAD `/api/v1/users/me`, GET `/api/v1/users/me/sessions`, DELETE `/api/v1/users/me/sessions/{id}`, POST `/api/v1/auth/logout` | `ResolveNormalTx` denies active barrier. Local logout behavior retains existing bounded authority semantics. |
| PUT/DELETE `/api/v1/users/me/password` | T22A exact action-parent checks and shared resulting-state guard in password manager. |
| GET `/api/v1/auth/webauthn/keys` where mounted; POST `/api/v1/auth/webauthn/register/generate-options`, `/verify`; PATCH/DELETE `/api/v1/auth/webauthn/keys/{id}` | Same action admission and recheck under owner lock; pending enrollment and old grants cannot cross repair. Rename remains cosmetic, but normal parent is required. |
| POST `/api/v1/auth/mfa/generate`, `/verify`; DELETE `/api/v1/auth/mfa` | Same parent and frozen pending authorization in `mfa/sql_maintenance.go`; TOTP generation guard blocks substitution. |
| POST `/api/v1/auth/stepup/challenge`, `/verify` | Same parent at earning and spending in `stepup/sql*`; no generic repair authority. |
| POST `/api/v1/auth/action-proofs/{password-change,account-deletion,first-passkey,mfa-enrollment,contact-change,contact-removal}/{challenge,verify}` | `actionproof/sql_authority.go` and purpose-specific consumers reuse the exact active-barrier-denying parent and pending/proof bindings. |
| GET `/api/v1/users/me/contacts`; POST `/api/v1/users/me/{email,phone}/send-code`, `/verify`; DELETE `/api/v1/users/me/{email,phone}` | Same active-barrier-denying action parent and resulting-state policy. T27 present-email removal gate remains. Internal SMS maintenance checks `ReadManagement`. |
| GET `/api/v1/auth/recovery-codes/status`, POST `/api/v1/auth/recovery-codes/generate`, `/api/v1/auth/recovery/start`, `/api/v1/auth/mfa/verify-recovery-code`, `/api/v1/auth/enrollment/webauthn/register/{generate-options,verify}`, `/api/v1/auth/deletion/reclaim/{options,}`, DELETE `/api/v1/users/me` | SQL runtime has no such issuance or mutation routes. Production Redis composition retains its existing closed sensitive routes. Read-only inventory requires normal session where mounted. T28/T29/T30 own downstream authority. |
| `/oauth2/auth`, `/oauth2/token` authorization code, refresh, access and token exchange, gRPC human bearer authority | SQL runtime has no human OAuth/token issuer. Existing Redis account/token `DBAccountState` denies active repair state even at its current version, including deciding issuance after the user lock. Client workload authority has its separate contract. T42A provides durable human OAuth. |
| POST `/api/v1/auth/privileged/{login,reauthentication,action-proof}/{options,verify}`, `/api/v1/auth/privileged/session`, `/api/v1/auth/privileged/enrollment/*`, trusted role admission and `/api/v1/admin/*` | `DecidePrivilegedPrimaryTx`, `eligibleEvidence`, `HardwareLogin` parent and existing CP03 gates. Consumer repair rejects category. Direct promotion and governance mutation fail on an active barrier. Trusted status/revocation/retention operations retain their existing authority and cannot clear a barrier. |
| Registration, GET `/api/v1/users/me/username`, GET/PATCH `/api/v1/users/me/private-data`, PATCH `/api/v1/users/me`, cleanup | Registration creates new account identity; no existing repair mutation. All ordinary browser mutations require a normal parent. Session/nonce/TOTP cleanup does not delete barrier state. Actual physical erasure follows the reviewed terminal account procedure. |

The combined T22A parent resolution and blocked-lock tests demonstrate that the
active barrier is read again under the deciding lock, including a request already
admitted at HTTP middleware. Further independent CP02 and downstream evidence
remains required before T22A-S01/C01 close. T23's accepted resulting-state policy
remains in use, including mandatory username, protected last factors and contact,
required MFA and privileged independent backup.

## Verification record

Local acceptance selection uses production SQL roles, real owned PostgreSQL and
Redis, real HTTP handlers and native virtual WebAuthn assertion verification.
The fixture grant relation exists exclusively in the disposable database. Test
names and criterion mapping follow.

| Criterion | Evidence planned / exercised by this implementation |
| --- | --- |
| T23A-F01 | `TestT23ARepairBarrierIntegration`: password-only, required MFA, stale preauth, actual-UV passkey and TOTP replacement generation reset. |
| T23A-S01 | Same test: active second repair, old normal parent, management route inventory, SQL privilege/role/factor denial, older passkey source and presence-only assertion, Redis/token account-state negative. |
| T23A-U01 | `TestRepairDecisionBindings`, `TestRepairPreservesUnrelatedCredentialMaterial`, SQL constraints and integration policy matrix. |
| T23A-I01 | `TestT23ARepairBarrierIntegration` uses independent restricted replica pools, a narrow fixture repair role, exact SQL repair/clear and audit witnesses; `TestT23ARepairNoticeAtomicityIntegration` exercises the paired notice/audit origin with a synthetic queued route and rollback. Existing T22A/T23 suites exercise the shared resulting-state/authority consumers. |
| T23A-X01 | `TestT23AConcurrentRepairAndResetIntegration`, `TestT23AResetUnknownCommitIntegration`, `TestT23APolicyPublicationDuringResetIntegration`, blocked final action, stale MFA/primary, known rollback, real PostgreSQL blocking PIDs, commit acknowledgement fault injection and `TestT23ABarrierRetentionIntegration` for routine purge and actual fixture erasure. |
| T23A-B01 | Existing production SQL browser suite adds both locale password-repair and required-MFA barrier fixtures, persistent preauth through API restart, active Redis flush/loss and ambiguous response no-replay. Actual T29 and T38C restricted-result journeys and independent accessibility/Persian review remain open. |
| T23A-D01 | This review, policy, API, data and readiness updates, T22A handoff addendum. |
| T23A-C01 | Open pending final source-bound automated results, independent CP04 review, GATE01/02/03 and subsequent real T29 writer evidence as applicable. |

No new operational activation, real hardware, deployed ingress, external
notification receipt, independent security or disaster-recovery acceptance is
claimed. All T28/T29/T38C future journeys, T27A eligibility, G02–G14 independent
manual gates, T41C and T42 retain their owned evidence and release boundaries.

### Focused local evidence (2026-12-23)

Pinned local pairing: Node 24.18.0, npm 11.21.0, Nx 23.1.0, Go 1.26.5
(`GOTOOLCHAIN=local`), golangci-lint 2.12.2. The earlier diagnostic passes
used the verified Node/Go/Nx with npm 10.8.2. The final focused checks use the
repository's admitted npm 11.21.0 pairing.

| Gate | Result |
| --- | --- |
| Go focused `test -json -race -count=1` | 1,789 distinct passing test cases across six packages (`session`, `accountpolicy`, `privileged`, `server`, `login`, `oidc/token`), zero failed/skipped. Log SHA-256 `87e24760e110af882831a230336719d36d8dd1ecb8dcbb1915e0c33a322b8367`. |
| Owned PostgreSQL/Redis focused race integration | 45 distinct passing cases (15 top-level tests), zero failed/skipped. Includes all T23A scenarios, T23 HTTP resulting-state regression, exact migration refusal, restricted migrator, CP03 witnessed enrollment and consumer/total-loss denial, durable account cutoff and SQL role/retention checks. Owned services teardown completed. Log SHA-256 `3339962eeae051df0119472f0f05d6e1fa9cd0e7e2a2f0c90f25999fff545dfe`. |
| Final focused scoped-proof and T23A regression | Seven distinct passing cases (two top-level), zero failed/skipped. Includes actual scoped proof and pending WebAuthn enrollment earned before repair, denied afterwards, and the separately restricted T22A password-proof role contract. Owned teardown completed. Log SHA-256 `022bfa420a64054b1aa094357fa9c646227ea9358ded429bc6f7363a9a83a958`. Together these focused database runs observed 46 distinct passing cases. |
| Formatting, generated SQL and static checks | `gofmt -l`, `git diff --check`, SQL generation, `identity-api:sqlc-vet`, tagged Go vet and full integration-tagged golangci-lint passed. Lint reported zero issues. |
| Live documentation references | Checked the root index, references, criterion IDs and anchors with the repository checker in references-only mode. |

The owned-service selection is a focused check. The complete eight integration
and fourteen race package matrix, source-bound browser evidence, container and
frontend gates will be recorded against the implementation workflow revision.

### First implementation workflow (2026-12-23)

[Identity API run 51247605088](https://github.com/hatefsystems/identity/actions/runs/51247605088)
attempt 1 tested PR #31 head `1660dccfa613ce3bf4fcd3fde8f6277f3b6a5caf` at
merge revision `cbad1539eac704ed791df3c1a22949425f360345`. Its verified
parents were the authorized baseline and that head. The tested source digest
was `35e83de8298fcc5fbe8ce269582aae89db37f64018973fc7af3ce22c89f36df8`.
The generated SQL digest was
`be5c56fd24778851e284d16f8040cee90963a83d7ad287766ca7719b37925fe2`.
The Go and TypeScript protobuf digests match the baseline fingerprints above.

The run concluded with 26 successful jobs, eight failed jobs, and the expected
task-branch publication skip. Source-bound registration browser evidence
recorded 36 tests, zero failed or skipped, and completed teardown. This result
applies to the first implementation revision.

| Failed check | Observed result and correction |
| --- | --- |
| First-passkey integration and WebAuthn race | The separate restricted WebAuthn and HTTP fixture roles lacked access to the active-barrier lookup used by the shared management reader. Owned PostgreSQL reproduced the failure. The two roles now have the precise two-column read, with schema usage where absent. |
| Security DB purge-safety inventory | The new barrier's restrictive account foreign key was missing from the explicit list for the existing account-purge guard. The inventory now names that exact constraint. T23A's owned retention suite covers ordinary cleanup, active-barrier refusal and guarded terminal erasure. |
| Integration and race aggregation | The inventory aggregators refused the upstream failed cells. |
| Production SQL session browser | The password-add mutation succeeded, then the subsequent password sign-in returned HTTP 503 at the existing assertion. A local exact-revision run also recorded an HTTP 503 at an earlier native passkey verification. |

A diagnostic run with temporary stage logging passed the entire local
production-binary SQL browser suite, with owned teardown completed. It
exercised both locales, password-only and mandatory-MFA repair reset, active
state across restart, an uncertain response without replay, and Redis flush and
loss in the Persian case. The original HTTP 503 cause remains unconfirmed.
The diagnostic run had source digest
`d8d81450cb3b73e87df984ee09eb1e3964357319da1e72804bd62c450feeadd0`
and log SHA-256
`fe725fece9d37abcc1dd614783ac2b1bf9fbadab24102f6be4f8b5f4ca3b4134`.
Stage logging was removed. Final browser acceptance remains tied to the
source-bound hosted result.

The corrected fixture and retention checks passed locally on 2026-12-24 with
the pinned toolchain and `-race -tags=integration`. The owned harness observed
23 distinct passing cases, including 11 top-level tests, across `privacy`,
`webauthn` and `server`. Two Nx executions produced 46 passes with zero
failures or skips. Teardown completed. Log SHA-256
`d8e47c7c32873760889bb1b492a6a26260aa73d7fae282d0a47ab345e45b9ead`.
Tagged Go vet, tagged lint, formatting and documentation references passed.

### Corrected implementation workflow (2026-12-24)

[Identity API run 51510546975](https://github.com/hatefsystems/identity/actions/runs/51510546975)
tested PR #31 head `3ef124cdaa494b19482f890b3cea8e0109ad9f62` at
merge revision `18097b3689d9f44c1c6a80b9705bf0e0a864b603`, whose verified
parents were the authorized baseline and the pushed head. The merge tree
matched the head tree. The source digest was
`65bbb247bc291f96777223504b3325efa7f3076ec504cbc5110b38076e105656`.
The generated SQL, Go protobuf and TypeScript protobuf inventories matched
the first implementation workflow (`36`, `4` and `3` files respectively).

Attempt 1 passed 32 jobs. The complete source-bound integration inventory
covered eight suites, 65 package executions and 15,236 tests. The race
inventory covered 14 packages and 1,621 tests with Go 1.26.11 and GCC 13.3.0.
Both aggregates recorded zero failures and skips and completed teardown.
Registration and geography browser evidence recorded 36 and 22 tests
respectively, zero failed or skipped, and completed teardown. The SQL portal
and privileged browser artifacts matched the exact source and generated
identities, covered both locales, and recorded completed teardown. The SQL
portal proved password-only and required-MFA repair reset, restart with an
active barrier, uncertain response without replay, and Persian Redis flush
and loss. The admin aggregate recorded 29 checks across a 70-case layout
inventory in both locales and carried the same tested clean worktree revision.

The frontend job reached the standalone image CSP smoke and failed waiting
for the English public preference control to hydrate. One script failure
and one browser error were observed, with zero classified CSP errors. The
required Compose job was skipped after the frontend failure. Publication was
skipped for the task branch. The preceding implementation run passed this
smoke, and the correction changed only Go test fixtures and evidence. The
entire existing workflow was rerun to regenerate attempt-bound artifacts.

On attempt 2 the frontend CSP smoke and Compose acceptance both passed.
The exact source and generated fingerprints matched attempt 1. Integration,
race, registration, geography and SQL portal recorded the same passing
inventories and teardown on attempt 2. Of the 34 applicable jobs, 33 passed.
The portal job failed after the passing SQL browser matrix, in the distinct
T22A HTTP race command. A sign-in in
`TestT22AGrantBindingsAndReplicaRaceIntegration` returned HTTP 503 before
issuing MFA preauthentication. Subsequent privileged fault and browser
steps in that job were skipped. [Attempt 2 T22A HTTP race job](https://github.com/hatefsystems/identity/actions/runs/51510546975/job/159738108780)

The unmodified local standalone image CSP smoke also passed, including 12
English/Persian appearance combinations and completed container teardown.
The locally built image ID was
`sha256:d4c75f907d59fd51c50c53c53b39c631f5b1daf46dd04ab1879d54298b7084f4`.
Log SHA-256
`2523e6b4c52fdb065ce8514c28b6b116578f7551203f666666f8fd763caf5dad`.
A disposable loopback relay allowed the pinned image build to reach the npm
registry after the local Docker proxy failed. The relay was closed.

### SQL connection-check latency diagnosis (2026-12-26)

A temporary diagnostic build against owned PostgreSQL reproduced the exact
MFA-pending HTTP 503 and two other 503s across eight executions of the
grant-binding race test. The connection acquisition expired at about 100 ms
during live ACL or schema inspection, before the deciding transaction. The
trace kept only stage, duration, SQLSTATE and error class. Log SHA-256
`fe6ba2f3f78bfc9f2a706f39587a56e3d762a99074d1ba541df8a6439169678b`.

The sampled ACL plan spent 13.82 ms evaluating native procedure privileges
and ran the initial ACL lookup 3,254 times. The native-function check now
starts with procedure rows in `pg_init_privs`. PostgreSQL's default
function ACL already grants PUBLIC EXECUTE, so procedures without a
recorded initial ACL could never trigger this particular denial. Each
checkout checks effective EXECUTE and restricted application functions within
the 100 ms budget.
[PostgreSQL initial privileges](https://www.postgresql.org/docs/16/catalog-pg-init-privs.html)
[PostgreSQL privilege defaults](https://www.postgresql.org/docs/16/ddl-priv.html)

With the smaller scan, the sampled ACL query executed in 21.09 ms versus
32.41 ms. Four of five traced race executions passed. One still reached the
acquisition deadline under local scheduling. The full local T22A command
passed the original failing grant-binding test. It denied three expiry cases
before the intended lock and returned 503 in one UV scenario, then reached
the existing six-minute suite limit. Diagnostic builds remained disposable.
Log SHA-256 for the five targeted executions
`80caf8bdd446569845fdba0cd4b3273323f5b25bab91630f06985873308a06b0`;
full local T22A log SHA-256
`576cb4e8ea3e24218d18a5a34a2fe6123ecafc69c0c911a8a2361541a7584a21`.

The same three early expiry denials were reproduced from a clean archive of
the authorized main baseline `4cb97ae46c02c1435e0c49ac29e2e6c409f5b99c` on
the same local toolchain and owned service configuration. Baseline grant
binding and the completion-revocation group passed. Baseline teardown
completed. Log SHA-256
`bc8c4aeb3d778fdb566a99765c3a308dd01a551e38c4b2ad4c2e05b1185c9a2d`.

The corrected-source focused race run passed 13 cases, including eight
top-level tests, with zero failures or skips and completed teardown. The
selection included the exact failing grant-binding test, all six T23A
integration groups, and the primary/retention fence test. The latter certifies
that both a direct runtime-role grant and a PUBLIC grant on the restricted
native function block a warm checkout, and that revoking them restores
readiness. Log SHA-256
`7ff233b746b5fae9bdbc92ca11ba38a2c53bc970c8521afaae67c672790dc231`.

Focused unit race checks in `dbprivilege` and `session` passed 241 distinct
tests with zero failures or skips. A second Nx execution passed the same
inventory. Tagged vet, tagged lint and formatting passed.

### Checkout correction workflow and expiry fixture (2026-12-26)

Run 51866985273 attempt 1 tested head
`c509379ce7c25e233c6c4ffc29ee107b762ffbcd` at merge revision
`461d10643efc35e10c420df450ce6a8b258bf5da`, source digest
`7eaf1fa824aefc5ddd008161ef2b04c563ce8c634e8db9796dab63a2367fd2db`.
The generated fingerprints matched the earlier implementation runs.
Frontend CSP, Compose, the full portal job including its T22A HTTP race,
and the source-bound 14-package race aggregate passed. The race aggregate
recorded 1,621 tests with zero failures or skips and completed teardown.
The registration and geography browser reports recorded 36 and 22 passing
tests, respectively, with zero skips and completed teardown.
[Identity API run 51866985273](https://github.com/hatefsystems/identity/actions/runs/51866985273)

The legal, security DB and portal integration cells each failed
`TestT22AExpiryDuringCredentialAndIntentWaitIntegration` and completed
owned teardown. The integration aggregate rejected the failed inventory.
The test had reproduced the same early denials on clean main. Its fixed
request launch offset included initial HTTP admission work, which could
consume the grant lifetime before the target statement began waiting.

The corrected fixture reuses the disposable PostgreSQL statement tracer
from the existing maintenance completion test. The real request reaches the
specific credential or outbox statement and is then released into the
database lock wait. The test observes `pg_blocking_pids` for the same
backend while the original grant is live and again after it expires. It
then releases the blocker and requires denial and unchanged persisted state.
Both expiry groups and the existing post-admission revocation group passed
a focused owned-PostgreSQL race run with 13 cases, zero failures or skips,
and completed teardown. Log SHA-256
`543d829ab04e38db47f0f05da99cae9a8b3b4f6a10bd24c0d2d460d3794e838a`.

### Passing implementation workflow (2026-12-26)

Run 51872429465 attempt 1 passed all 34 applicable jobs on PR #31 head
`db117ea675868258f0b3aa30a94589049f7fd588`. Task-branch publication was
skipped. The tested merge revision was
`bc070e74021d2ed2679c74754b1c43a7016d3788`. Its verified parents were
`4cb97ae46c02c1435e0c49ac29e2e6c409f5b99c` and the pushed head. The merge tree
matched the head tree. The source digest was
`5acd1ce6548ac83e58e068578fb5db53871685894139a86039e65638371b3274`.
[Identity API run 51872429465](https://github.com/hatefsystems/identity/actions/runs/51872429465)

| Generated input | Files | SHA-256 |
| --- | ---: | --- |
| SQL | 36 | `be5c56fd24778851e284d16f8040cee90963a83d7ad287766ca7719b37925fe2` |
| Go protobuf | 4 | `75587d9200428ef0535ad7a880a20f341929b111b2be2db397629dd3118f5c2a` |
| TypeScript protobuf | 3 | `c13d5649d6d94d8a873d085c565d777ded166ae7647a5bc09c00e16f0eb90c50` |

| Gate | Observed evidence |
| --- | --- |
| Integration | Eight suites, 65 package executions and 15,236 tests. Zero failures or skips. Owned teardown completed. |
| Security race | 14 packages and 1,621 tests. Zero failures or skips. Owned teardown completed. Go 1.26.11, Linux amd64 CGO, GCC 13.3.0. |
| Registration browser | 36 tests with zero failures or skips and completed teardown. The artifact matched the exact tested API image and the downloaded archive matched its manifest checksum. |
| Geography browser | 22 tests with zero failures or skips and completed teardown. |
| SQL portal browser | `en` and `fa-IR`, two themes and five viewports per locale, 21 and 53 profile requests across the two API replicas. Both locale suites proved password-only reset, required-MFA reset, restart with an active barrier and uncertain response without replay. The Persian suite exercised Redis flush and loss. Teardown completed. |
| Admin and privileged browser | The admin aggregate recorded 29 checks and 70 layouts across both locales on the clean tested merge revision. The exact-source privileged browser evidence passed in both locales with completed teardown. |
| Hosted quality and runtime gates | Generation, backend and frontend quality checks, standalone CSP, T22A deciding-transaction HTTP race, privileged fault handling and Compose passed. |

Registration used API image
`sha256:1982f9761cfa7f19e4267b7fca2ddb1f60a3883ab6a6147039ede441d07798fc`
with archive SHA-256
`17f51ba4e864a400e8c12ca6b94d7ec3f269bc6140831c9a496e747e8c39dd29`.
The workflow reports were checked against the source, generated fingerprints,
run ID, attempt and expected inventories.

| Criterion | Status | Evidence or remaining requirement |
| --- | --- | --- |
| T23A-F01 | PASS | Fixture repair, fresh password-only admission, and required-MFA preauth and completion. |
| T23A-S01 | PASS | Implemented surfaces enforce anti-chaining, stale-proof, alternate mutation and downgrade denials. T28/T29 own their future admission paths. |
| T23A-U01 | PASS | Repair decision, exact evidence binding and preservation tests, backed by the policy transition integration matrix. |
| T23A-I01 | PASS | Restricted replica, HTTP, atomic audit and notice fixture, and exact persisted transition tests. |
| T23A-X01 | PASS | PostgreSQL lock witnesses, restart and Redis-loss scenarios, rollback, uncertain COMMIT and retention. |
| T23A-B01 | PARTIAL | Bilingual production-binary fixture journeys passed. Independent accessibility and Persian review, and real T29/T38C journeys require their own evidence. |
| T23A-D01 | PASS | CP04 transaction, state, endpoint, permission and downstream contracts are recorded. |
| T23A-C01 | PARTIAL | Automated foundation passed. Independent CP04, manual gates and real downstream repair writers remain open. |
| GATE01 | PARTIAL | Applicable automated gates passed on the implementation source. Independent criteria remain open. |
| GATE02 | PASS | Implemented runtime scope passed the exact-binding, original-deadline, fail-closed and deciding-transaction checks. |
| GATE03 | PARTIAL | Bilingual automation passed. Independent accessibility, hardware and deployed-ingress evidence remain open. |
| CP04 | PARTIAL | Design and disposable runtime checks are recorded. Independent review remains open. |

## CP04 extension for contact recovery

The [T27A development review](t27a-contact-recovery-cooldown-verification.md)
adds association checks to the existing barrier contract. Eligibility
cannot clear a barrier or replace a grant. Future ARC and repair decisions
must preserve both the captured contact generation and the exact latest
cleared repair fence. Independent CP04 acceptance remains separate.
