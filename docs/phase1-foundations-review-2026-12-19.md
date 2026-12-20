# Hatef Identity Phase 1: Consolidated Independent Review (read-only)

- **Date:** 2026-12-19
- **Reviewed revision:** `main` @ `ecc69e601630ee3333b1d093e00877f9cbd4e9cf` (tree identical to `t18a` @ `b9cb6c1181453dba71d1bd3bb3cabe8281d46485`)
- **Comparison baseline:** `10b2826f01388b5a71f95669a1f6b26d0cffdda5` (`main` before T18A)
- **Reviewers:** Reviewer A, architecture and policy (Claude Fable 5.2 Max); Reviewer B, PostgreSQL and transactions (Claude Opus 5.5 Max); Reviewer C, implementation and acceptance (GPT-6.3 Astra Max). The coordinator reconciled the three reports and verified every P1 and the material P2 findings against the source.
- **Scope:** read-only review. No source, configuration, database, CI or Git state was changed during the review.

**Short answer: do not start T22A today, but you are one small step away.** None of the three reviewers found a P0, and the PostgreSQL authority that T22A builds on is sound. Two P1 gates must be cleared first:

- **The final T18A source has never passed a complete CI run, and `main` is red.**
- **T22A has no owner authorization or dependency exception yet.**

During the review nothing was modified. HEAD stayed at `ecc69e6` with a clean tree, the three stashes were untouched, the remote refs were unchanged, and no CI run was dispatched or rerun.

## A. Executive summary

**Overall assessment.** The Phase 1 foundations are largely implemented as specified, but they are not accepted. In SQL-session mode the core (T16A, T18, T18A, T21A) follows CP02:
- transactions are owned by the caller;
- locks follow the global order;
- state is re-read after every lock wait;
- deadlines use database time;
- evidence is spent in the same commit that grants the outcome;
- Redis has no authority.

T18A applies your pre-launch decisions correctly: explicit username or verified-email selection only, no mobile identification, no identifier guessing, no legacy-email category, no T12 path, SQL NULL email preserved, and descriptor-free passkeys.

**Most important confirmed discrepancies (all P2):**
1. **Clock comparison.** Login verifier time comes from the API host clock and is compared with PostgreSQL time with zero tolerance. The clock monitor treats offsets up to 1 s as healthy, so a skew inside that tolerance can reject valid logins as `invalid_credentials` (F-04).
2. **Unknown commits on logout.** SQL logout and session revocation report an unknown commit as a plain 503 (F-05).
3. **Privileged logout.** Privileged SQL sessions return 204 on logout without being revoked. The database trigger would also block a revocation made more than 5 minutes after sign-in. This code is dormant and test-only (F-06).
4. **Recovery lane.** The default Redis-session server still mounts anonymous code-only passkey recovery. This is the known assessment item F01, not a regression (F-07).
5. **Sign-in feedback.** MFA rate limiting is shown as "expired", and a failed passkey tells the user to "use a current authenticator code" (F-08).

**Most important missing evidence:**
- No complete green run exists on the final T18A source (F-01).
- The MFA browser test does not prove a code is never resent.
- The bilingual named-passkey browser coverage is partial.
- The shared-email passkey test never tries the two owners' own authenticators (F-09).
- The SQL integration packages never run under the race detector in CI (F-10).
- Physical-device, native accessibility, qualified Persian review and deployed acceptance remain unobserved.

**Recommended immediate action.** Diagnose the two failed browser jobs on `main@ecc69e6` and get one complete green run on the final source. In parallel, record an owner decision on T22A covering authorization, a limited exception, and the target server composition.

## B. Review baseline

| Item | Value |
| --- | --- |
| Local branch / HEAD | `main` @ `ecc69e6` (merge of [PR #29](https://github.com/hatefsystems/identity/pull/29)); clean at start and end |
| `origin/main` | `ecc69e6` |
| `origin/t18a` = local `t18a` | `b9cb6c1` (PR #29 head); its tree is identical to `ecc69e6` |
| Last T18A implementation commit | `e3a19ba`; the two later commits touch only `.cursor/rules/graphify.mdc` and `graphify-out/` |
| Comparison baseline | `10b2826` (`main` before T18A); the T18A change covers 63 files |
| Uncommitted work | None. Three stashes on `t18a` contain content already committed; left untouched |
| Open PRs | None |
| Source reviewed | All three reviewers confirmed HEAD `ecc69e6` and an empty status at start and end |

**Merged PRs in scope:** [#15 T19A](https://github.com/hatefsystems/identity/pull/15), [#16 T20](https://github.com/hatefsystems/identity/pull/16), [#17 T21](https://github.com/hatefsystems/identity/pull/17), [#18 T21A](https://github.com/hatefsystems/identity/pull/18), [#19 T22](https://github.com/hatefsystems/identity/pull/19), [#20 T23](https://github.com/hatefsystems/identity/pull/20), [#21](https://github.com/hatefsystems/identity/pull/21) and [#22](https://github.com/hatefsystems/identity/pull/22) T41B, [#23 T41A](https://github.com/hatefsystems/identity/pull/23), [#24](https://github.com/hatefsystems/identity/pull/24) and [#25](https://github.com/hatefsystems/identity/pull/25) T17, [#26 T17A](https://github.com/hatefsystems/identity/pull/26), [#27 T18](https://github.com/hatefsystems/identity/pull/27), [#28 CI fixture fix](https://github.com/hatefsystems/identity/pull/28), [#29 T18A](https://github.com/hatefsystems/identity/pull/29). Earlier tasks landed in PRs #1–#14.

**CI status:**

| Run | Event and SHA | Result |
| --- | --- | --- |
| [50468841529](https://github.com/hatefsystems/identity/actions/runs/50468841529) | push `10b2826` | Success. Pre-T18A baseline |
| [50517306194](https://github.com/hatefsystems/identity/actions/runs/50517306194) | dispatch `6ced08e` | Success (34 jobs). Stale: predates the final 10-file commit |
| [50520610267](https://github.com/hatefsystems/identity/actions/runs/50520610267) attempt 1 | dispatch `e3a19ba` | **Failure.** Only the frontend CSP smoke failed; the portal and registration browser jobs passed |
| 50520610267 attempt 2 | same | Cancelled |
| [50523644811](https://github.com/hatefsystems/identity/actions/runs/50523644811) | PR #29, `b9cb6c1` | Cancelled. PR #29 was merged about 10 s after creation, with no reviews |
| [50523657849](https://github.com/hatefsystems/identity/actions/runs/50523657849) | push `ecc69e6` | **Failure.** 32 passed. Failed: portal browser (`sql-session-browser.mjs:446`) and registration browser (`registration-browser.mjs:2341`). Publish skipped |

**What the `ecc69e6` run did prove.** The integration report shows 8 suites, 14,628 tests and 0 failures. The race report shows 14 packages, 1,612 tests and 0 failures. Both are tied to `ecc69e6` (Reviewer C read the artifacts; the coordinator verified the job conclusions).

**Why the browser failures are probably flaky, but unproven.** `e3a19ba` and `ecc69e6` contain identical application code, yet opposite jobs failed in the two runs. Under the repository's rules, passing jobs from different runs cannot be combined into one verified result.

**Local versus remote.** There is no divergence. The local `t18a` history was rewritten before it was pushed, which is why two stash parents are not ancestors of `t18a`.

**Environment.** Go 1.26.5 is available locally. The pinned Node 24.18.0 is not installed, so no local frontend checks were possible.

## C. Independent reviewer results

| Reviewer | Model | P0 / P1 / P2 / P3 | T22A verdict |
| --- | --- | --- | --- |
| Reviewer A: architecture and policy (agent `24e55ceb-100a-49ef-9f78-a81cffa3467b`) | Claude Fable 5.2 Max | 0 / 0 / 4 / 7 | READY WITH EXPLICIT CONDITIONS |
| Reviewer B: PostgreSQL and transactions (agent `24341ef0-c3d9-4fff-be6d-9d6ef9c5af0c`) | Claude Opus 5.5 Max | 0 / 1 / 3 / 5 | READY WITH EXPLICIT CONDITIONS |
| Reviewer C: implementation and acceptance (agent `4209c817-7b07-4bf5-841b-e8e958c252b1`) | GPT-6.3 Astra Max | 0 / 2 / 8 / 3 | BLOCKED |

- **Fable (A)** found the SQL authority consistent with CP02 and CP03 and the pre-launch decisions applied. Its main structural point is that SQL mode mounts only sign-in and session routes, while every management consumer runs on Redis session authority. It could not read the `main` run from its sandbox and relied on the coordinator's CI facts.
- **Opus (B)** traced every SQL-mode decision path against the CP02 lock order and transaction rules and found them conformant. It raised the clock-skew comparison and the privileged-revocation gap, and confirmed the 1 s monitor tolerance with one focused Go test (PASS).
- **Astra (C)** checked tests against their claims and read the CI artifacts. It found the failed first attempt on `e3a19ba`, the sign-in user-interface discrepancies, and the test-evidence gaps.

**All three agree on:**
- no P0;
- CP02 conformance of SQL-mode decisions;
- migration 27 being a correct, forward-only policy fence whose digest matches the manifest;
- the pre-launch decisions being applied;
- the empty hardware allowlist and the T27 email-removal gate being preserved;
- the missing complete run on the final source;
- the T22 Redis session read under the account lock being unresolved and assigned to T22A;
- T23A, T27A, T24 and T28A being BLOCKED.

**Disagreements and how they were resolved:**

| Topic | Positions | Resolution |
| --- | --- | --- |
| T22A readiness | A and B: ready with conditions; C: blocked | **BLOCKED today.** The facts are the same; the difference is whether owner authorization counts as a condition or a blocker. The backlog requires "owner authorization and independently completed development dependencies", and the T22 record says T22A "is not an unconditional next executable task". |
| Missing final CI run | A: P2, rising to P1 if `main` failed; B and C: P1 | **P1.** The `main` run failed. |
| Two server compositions | A: P2 owner decision; B: P2 within T22A scope; C: part of C-01 | Merged as F-03 (P2). |
| Client issues | C: each P2 | Feedback issues stay P2 (F-08). The options-decoder and return-path issues drop to P3 (F-13): the server independently enforces user verification and descriptor absence, and the return-path loss only affects navigation. |
| Anonymous recovery lane (A only) and clock skew (B only) | Raised by one reviewer each | Both verified in source and kept at P2. |

## D. Consolidated findings

The coordinator inspected the source for every P1 and for each P2 marked as verified. Where a finding relies on a reviewer's own evidence, it says so.

### P0

None.

### P1

**F-01 · P1 · The final T18A source has never passed a complete hosted run, and `main` is red**
- **Classification and sources:** missing acceptance evidence. B-01, C-02, A-02.
- **Tasks:** T18A, plus the T18, T16A, T17A and T21A browser regressions.
- **Criteria:** GATE01 ("unperformed, skipped… different-source or uncertain gate is not passed"); T18A-B01 and T18A-C01; the task-verification rule that a final source gets one complete run and attempts cannot be mixed.
- **Location:**
  - `.github/scripts/sql-session-browser.mjs:446`: reads the named-passkey options body.
  - `.github/scripts/registration-browser.mjs:2341`: the first page load of `/register`.
  - The 10-file change after the last green run (`6ced08e..e3a19ba`), including `cmd/server/sql_sessions.go:44-47` and `passkey-login.tsx`.
- **Observed:** Covered by the CI table in section B. In addition:
  - the portal browser evidence artifact contains no `sql-session-evidence.json`;
  - the privileged fault and bilingual privileged browser steps did not run (per C).
- **Expected:** One complete passing run on the final source, followed by a green post-merge `main`.
- **Impact:**
  - T18A-B01 and T18A-C01 cannot be claimed.
  - Every new branch starts from an unverified base.
  - Publishing was correctly withheld.
- **Evidence and confidence:** High confidence in the gate status; low confidence in the root cause.
  - The coordinator's unproven hypothesis for line 446 is a harness race: the virtual authenticator completes the ceremony automatically, the page navigates, and only then does the test read the options body.
  - The registration job failed at its very first navigation.
- **Correction:**
  - Diagnose both failures with bounded, privacy-safe diagnostics and fix them minimally without weakening any assertion.
  - Rerun the whole existing workflow if the cause is infrastructure.
  - Record the SHA, run and attempt, and artifact identities in the T18A record, together with the owner's PR #29 merge decision.
- **Regression tests:** the existing bilingual SQL-session journey, the registration journey, and the privileged fault and browser steps. If the race is confirmed, read the options body before the ceremony can complete.
- **Blocks T22A:** yes; do not branch T22A from a red `main`.
- **Blocks downstream:** every branch cut from `main`, and T04B.
- **Blocks production:** yes.

**F-02 · P1 · T22A lacks owner authorization and a dependency decision; T22's session read under the account lock is unresolved**
- **Classification and sources:** incomplete upstream dependency plus owner decision. C-01 (A and B list the same facts as T22A conditions; B-04 covers the code boundary).
- **Tasks:** T22, T17A and T16A, leading into T22A.
- **Criteria:**
  - Backlog: "Planned work requires owner authorization and independently completed development dependencies" (`.github/tasks/registration-single-contract-tasks.md:48-49`).
  - T22A dependencies (`:1353`).
  - T17A-C01 requires actual hardware evidence (`:1074`).
  - T22-C01 is open on the "network-under-account-lock boundary conflict" (`docs/t22-action-proof-verification.md:205`, `:251-253`).
- **Location:** `apps/identity-api/internal/actionproof/service.go`:
  - `:208-228` takes the account advisory lock and the user row (`FOR UPDATE`);
  - it then calls `live`, which reads the session through `Sessions.LookupByID` (`:164`), backed by Redis (`internal/session/manager.go:315`).

  `cmd/server/sql_sessions.go:196` wires none of these consumers into SQL mode.
- **Observed:** T22-C01 and T17A-C01 are open, and no T22A authorization or exception exists. The T18 and T18A exceptions explicitly do not transfer.
- **Expected:** A recorded owner decision before implementation starts. It should mirror the earlier handoffs: limited exception terms, and explicit assignment of the boundary to T22A.
- **Impact:** Starting now would silently change the dependency policy the owner applied to every earlier task.
- **Evidence and confidence:** The coordinator verified both the code path and the records. High confidence.
- **Correction:** Record the authorization and exception: disposable services, synthetic data, ordinary SQL authority only, empty hardware allowlist, T27 gate enforced, T41C blocked, production unauthorized. Do not remove the existing session check to make the dependency look satisfied.
- **Regression tests (for T22A):** caller-owned consumers that commit the matching mutation, version and intents together; expiry and revocation during lock waits; unknown commits; no-op semantics.
- **Blocks T22A:** yes.
- **Blocks downstream:** T23A, T27 and so T27A, T24 and T28A.
- **Blocks production:** yes.

### P2

**F-03 · P2 · Sensitive-action consumers exist only in the Redis-session server; there is no shared SQL consumer contract**
- **Classification and sources:** owner decision plus unimplemented downstream (T22A) scope. A-01, A-04, B-04.
- **Tasks:** T16A, T22, T23, T27.
- **Criteria:**
  - The CP02 capability map: unlisted entries stay closed in SQL mode, and action owners must recheck proof in their own transaction.
  - CP02 step 3: every writer follows the global order, with no network calls under account locks.
  - The owner's pre-launch "single clean implementation" policy.
- **Location:**
  - The mode switch: `cmd/server/main.go:89-95`.
  - SQL mode registers only its own routes: `internal/server/server.go:268-271`.
  - Four separate `SessionReader` interfaces: `actionproof/service.go:50`, `mfa/service.go:60`, `passwordmanager/service.go:41`, `contactmanager/service.go:58`.
  - Plain transactions without the session-policy guard: `actionproof/service.go:349,442`; `contactmanager/service.go:775`; `mfa/service.go:754-779`.
- **Observed:** Two mutually exclusive server compositions. SQL mode has sign-in, session routes and the disposable privileged lane. Redis mode has everything else. T22, T23 and T27 evidence was earned on Redis session authority.
- **Expected:** One target composition from T22A onward, with one consumer API. It should lock in the order: username guard → session-policy guard → account → user → `LockNormalSID`, then call `ResolveNormalTx(until)`, then operation rows, then intents, and finish with `CheckDecisionDeadlineTx`.
- **Impact:** Without a decision, each downstream task is built twice or drifts. T22A would duplicate the lock preamble across six or more writers.
- **Evidence and confidence:** The coordinator verified the route wiring and the Redis read. High confidence.
- **Correction:** Decide that SQL authority is the only target for consumers and decide what happens to the Redis composition (no removal without owner approval). Make T22A's first deliverable a shared consumer API plus a CP02-level consumer inventory, including the SQL role's grant expansion (A notes the API role has no write access to user data) and how step-up is treated.
- **Regression tests:** a route-inventory test per composition, lock-order probes per consumer, and a policy-revision change during a consumer.
- **Blocks T22A:** no; this defines T22A's first step.
- **Blocks downstream:** T23A, T24, T27, T27A, T28A.
- **Blocks production:** yes.

**F-04 · P2 · Verifier time comes from the API host clock and is compared with PostgreSQL time with zero tolerance** (verified)
- **Classification and sources:** confirmed implementation behavior plus an architecture decision. B-02.
- **Tasks:** T16A, T18, T18A, T21A, T17A.
- **Criteria:** CP02 time rules (`docs/t16a-cp02-session-authority-review.md:73`): reject future times against SQL, with a 1 s monitored host-to-primary tolerance. Also truthful outcome reporting.
- **Location:**
  - Host-clock capture: `internal/login/sql.go:108`, `internal/webauthn/challenge_sql.go:229`, `internal/login/sql_mfa.go:76`, `internal/privileged/login.go:107`.
  - Zero-tolerance comparison: `internal/session/sql_authority.go:408-411`.
  - Clock monitor: `internal/session/sql_privileges.go:73-76`.
  - Mapping to `invalid_credentials` with the source rejected: `internal/login/sql.go:141-159`.
- **Observed:** The decision fails in either of two cases:
  - the API host runs ahead of the database by more than the few milliseconds between verification and decision;
  - the host runs behind by more than the Argon2 or ceremony duration.

  Either way the user sees invalid credentials and a login attempt is consumed. All tests run on one shared clock, so none would catch this.
- **Expected:** Skew within the monitored tolerance must never become a terminal "invalid credentials".
- **Impact:** Intermittent or systematic login failures in multi-host deployments.
- **Evidence and confidence:** High for the mechanism; medium for production impact, which depends on real clock skew.
- **Correction:** Either take the verification instant from the primary in a short statement right after verification, or wait a bounded time for SQL time to catch up. Never report a time-only inconsistency as wrong credentials.
- **Regression tests:** injected offsets of ±10 ms, ±100 ms and ±900 ms for password, passkey, TOTP and privileged login.
- **Blocks T22A:** no, but T22A must not copy this pattern.
- **Blocks downstream:** T23A's fresh-login reset.
- **Blocks production:** yes.

**F-05 · P2 · SQL logout and revocation report an unknown commit as a plain 503** (verified)
- **Classification and source:** confirmed discrepancy. C-03.
- **Tasks:** T16A, and the T22A consumer error contract.
- **Criteria:** SEC11, GATE02, T16A-X01, and CP02 step 6 ("primary uncertainty cannot report a committed revocation").
- **Location:** `internal/server/sql_sessions.go:260-366` sends errors through `writeBrowserSessionError` (`internal/server/browser.go:250-257`). Compare the login path, which preserves the distinction (`internal/login/sql.go:152-159`).
- **Observed:** `ErrSQLCommitUnknown` becomes `503 temporarily_unavailable`, so clients cannot tell "not done" from "maybe done". The portal partly compensates by treating any 5xx after sending a mutation as uncertain (`apps/web/app/_lib/portal/client.ts:482-511`).
- **Expected:** Return the unknown-outcome response for SQL mutations.
- **Impact:** The documented error contract is not met.
- **Evidence and confidence:** High.
- **Correction:** Map the unknown-commit error separately for mutation responses.
- **Regression tests:** a lost acknowledgement on logout and on owner revocation, both with and without a committed effect. The existing unknown-commit test covers issuance only.
- **Blocks T22A:** no.
- **Blocks downstream:** no.
- **Blocks production:** yes.
- **Related (B):** MFA completion reports some definitive rollbacks as unknown (`sql_mfa.go:68-70,119-121`). That direction is safe but less precise.

**F-06 · P2 · Privileged SQL sessions cannot be revoked per session** (verified; dormant, test-only)
- **Classification and source:** confirmed discrepancy. B-03.
- **Tasks:** T17A and the T16A revocation contract.
- **Criteria:** CP02 step 6 and T17A-X01.
- **Location:**
  - Logout returns 204 when the session is not found: `internal/server/sql_sessions.go:231-234`.
  - The resolver accepts only ordinary sessions: `db/queries/session_authority.sql:85-86`.
  - The graph trigger fires on every insert, update or delete of `browser_session`: `00014_session_authority.sql:395-396`.
  - The privileged evidence re-check requires "now < verified + 5 minutes" and a live hardware pair: `00022_privileged_enrollment.sql:778-789,873-877`.
- **Observed:**
  - Privileged logout reports success without revoking.
  - Any revocation more than 5 minutes after sign-in, or after the hardware pair is revoked, would fail at commit.
  - No test covers privileged logout.
- **Expected:** Revocation always commits, and the evidence-staleness check applies only when authority is issued.
- **Impact:**
  - The logout response is untruthful.
  - Exposure is bounded, because privileged use needs fresh user verification and account-wide version bumps still work.
  - Fixing it requires a forward-only migration.
- **Evidence and confidence:** High.
- **Correction:** Add a privileged resolve-and-revoke path, and a forward-only migration that limits the evidence re-check to issuance events.
- **Regression tests:** privileged logout at 1 minute, at 6 minutes, and after pair revocation.
- **Blocks T22A:** no.
- **Blocks downstream:** T17A-C01.
- **Blocks production:** yes, for privileged activation.

**F-07 · P2 · Anonymous code-only recovery enrolment is mounted by default in the Redis-session server** (verified)
- **Classification and source:** unimplemented downstream work (T28C, T29, T23A) plus an owner decision. A-03.
- **Criteria:** ADR 0001 rejects letting a recovery code alone enrol a passkey; SEC06 and SEC07.
- **Location:** `cmd/server/main.go:1165-1222` builds the flow with no enable switch; `internal/server/recovery.go:77-81,250-262` mounts the routes and issues the restricted session.
- **Observed:** Whenever a database is configured, `recovery/start` and `verify-recovery-code` are mounted. A saved code plus a known verified email (per A) yields a restricted session that can enrol a passkey, with no old-contact proof and no barrier. SQL mode does not mount these routes.
- **Expected:** Closed until the ARC, old-contact and barrier designs land.
- **Impact:** This is the known gap F01, not a regression. It matters only if the Redis composition is ever deployed.
- **Evidence and confidence:** High.
- **Correction:** Either add a default-off switch, or record that the Redis composition is never eligible for production (ties to F-03).
- **Regression tests:** a route-absence test with the switch off.
- **Blocks T22A:** no.
- **Blocks downstream:** it is an input to T28A's artifact-handling decision.
- **Blocks production:** yes, for that composition.

**F-08 · P2 · Sign-in feedback is misleading** (verified)
- **Classification and sources:** confirmed discrepancy. C-05, C-06.
- **Tasks:** T18, T18A, T21, T21A.
- **Criteria:** GATE03 (truthful feedback); T18-B01, T18A-B01, T21-B01.
- **Location:**
  - `apps/web/app/_lib/portal/login-coordinator.ts:129-135`: any non-retryable MFA error sets the state to `expired`.
  - `apps/web/app/_components/login.tsx:155-160,179-205`: the `rate-limited` result is hidden behind the terminal state.
  - `apps/web/app/_components/passkey-login.tsx:134`: `errorMessage(failure)` is called without `'webauthn'`.
  - `apps/web/messages/errors.ts:16-17,74-75`: the generic English and Persian messages.
- **Observed:**
  - A 429 during MFA displays "expired".
  - A failed passkey sign-in says "Use a current authenticator code", although there is no TOTP step at that point and a passkey-specific message already exists.
- **Expected:** Truthful rate-limit feedback, and passkey failures that suggest only a fresh primary attempt.
- **Impact:** Misleading guidance in both languages; no authority impact.
- **Evidence and confidence:** High.
- **Correction:**
  - Keep a distinct terminal reason for throttling.
  - Pass `'webauthn'` to the error mapper.
  - Update the browser expectations in `sql-session-browser.mjs:223-231`.
- **Regression tests:** throttling during MFA after password and after passkey, in both languages, plus passkey denial cases.
- **Blocks T22A:** no.
- **Blocks downstream:** GATE03 closure for these tasks.
- **Blocks production:** yes.

**F-09 · P2 · Tests prove less than the T18A and T21A acceptance claims**
- **Classification and source:** missing acceptance evidence. C-08, C-09, C-10.
- **Location and observed:**
  - **MFA resend check (verified):** `.github/scripts/sql-session-browser.mjs:85-97,179` counts only 204 responses. A resend answered with 401 would still pass the "MFA was retransmitted" assertion.
  - **Bilingual named passkeys:** `sql-session-browser.mjs:423-461` tests named-passkey sign-in with username only in English and email only in Persian.
  - **Shared email:** `internal/server/t18a_identification_integration_test.go:139-218` never tries the two shared-email owners' own authenticators.
- **Expected:**
  - count every MFA request, allowing only the nonce exchange;
  - test both identifier kinds in each locale;
  - add negative cases using each owner's own authenticator.
- **Impact:** The readiness record's claims outrun what the tests prove. The implementation itself has positive evidence: `emailOwner` requires exactly one owner and has its own unit tests.
- **Confidence:** High.
- **Blocks T22A:** no.
- **Blocks downstream:** T18A-C01 and T21A-C01.
- **Blocks production:** yes.

### P3

None of these block T22A, and none blocks production unless noted.

- **F-10 · Race-detector coverage gap** (A-11, B-05). The SQL authority packages (`internal/server`, `session`, `login`, `identification`, `contactadmission`) run their integration tests without `-race` and are not in the hosted race list (`.github/workflows/identity-api.yml:377-390`). Fix: add them before T22A adds consumers. Test: the extended race inventory. Confidence high.
- **F-11 · Resident-key setting drift** (A-05, verified). `internal/config/webauthn.go:156-162` still accepts `preferred` and `discouraged` outside SQL mode, but all sign-in is now descriptor-free. A passkey-only account under that non-default setting could lock itself out, and T23 would still count the credential as eligible. Fix: accept only `required`. Test: a configuration rejection test. Confidence high on mechanism, medium on impact.
- **F-12 · Policy rules defined in several places** (A-06, B-07).
  - The revision `3` appears in the Go constant, the manifest (still named `policy-v1.json`), migration 27 and the SQL literal `pol.revision=3` (`session_authority.sql:86`).
  - Mandatory username is enforced only in Go, not in the `guard_primary` trigger.
  - Some preconditions depend on caller discipline, such as calling `GuardIdentifierSourceTx` before locks and never using savepoints.
  - Several raw SQL statements bypass sqlc.

  Fix: a single source for the revision, a test that the manifest matches the constants, a future forward-only trigger check, and the statements moved into sqlc. Test: negative probes. Confidence high.
- **F-13 · Client contract hardening** (C-04 and C-07 verified; C-11).
  - `client.ts:785-791` accepts `allowCredentials: []` and does not require `userVerification: "required"`. The documentation says to "treat any server-provided credential list as an invalid response"; the server enforces both anyway.
  - `(auth)/_components/screens.tsx:15` drops the approved `returnTo` when switching to passkey.
  - Whether a typed identifier survives cancellation needs an owner decision.

  Test: decoder and navigation tests in both locales. Blocks production only for final user-interface acceptance.
- **F-14 · Admin lookup probe writes a synthetic account** (A-08, verified). `cmd/admin-legal/main.go:313-339` inserts an **active** `users` row with no username and a `lookup-probe-<uuid>@identity.invalid` email, publishes a synthetic `login.succeeded` event, and has no environment restriction. On failure it deliberately leaves the row in place. Decide: restrict it to non-production, or redesign it without a `users` row. Feeds the T04B birth-path inventory.
- **F-15 · Compatibility readers with no verified dependency** (A-07; reported by A, not individually re-checked by the coordinator). Examples: older Redis session reader formats, retired markers, `LOGIN_*` setting names after T20, and an unused `contactcode.NewRedisStore`. Fix: an owner-reviewed inventory; no removal without approval.
- **F-16 · No production refusal for ordinary SQL mode or its MFA adapter** (A-10). Privileged and admin lanes refuse production in code; ordinary SQL sign-in relies on provisioning steps and a comment. Decide whether to add a production refusal until the relevant gates close.
- **F-17 · Lock contention could amplify** (B-06; design reasoning, not measured).
  - The global preauthentication capacity lock is held while waiting for the account lock (`sql_authority.go:155-163`).
  - Anonymous named-options requests lock the target account (`challenge_sql.go:120-154`), protected only by a per-subnet budget.

  Fix: include both in the activation capacity test, and decide on an identifier-scoped limit that does not reveal whether an account exists.
- **F-18 · Decryption inside deciding transactions** (B-09). Today this is local AES. A networked key-management service would put network calls under account locks, which CP02 forbids. Fix: require local key caching before adopting one. Blocks production only if a networked service is introduced.
- **F-19 · Documentation inconsistencies** (A-09, B-08, C-12, C-13, and the coordinator):
  - The T41A record still says "Draft PR #23 awaits owner review"; PR #23 merged on 2026-12-11.
  - The inventory table still lists T16–T18 and T21–T23 as "Planned".
  - Several documents say "thirteen" race packages; there are fourteen.
  - Release gate G02 is "Planned/Blocked" and the documents still call the lock order "proposed", although CP02 was approved on 2026-12-01.
  - Comments in `users.sql` contradict the `idx_users_email` condition.
  - `api-design.md` marks shapes as "planned and not mounted" that are already mounted; `frontend-pages.md` says "empty list" where T18A requires omitting the list.
  - The T22 record still uses draft and pending language.
  - The task-verification skill omits the SQL-session browser step.
  - Comments in `webauthn.go` still refer to decoy material.
  - A test comment conflates synthetic evidence replacement with ordinary re-verification.
  - A `username.go` comment mentions "initial claims", which reads like T12.
  - Neither the T20 merge nor the T18A merge has a recorded owner merge decision.

  Fix: dated addenda.

**Already resolved or obsolete:**
- Named-passkey credential-inventory enumeration (assessment F03) is fixed at the source by T18A's descriptor-free options. The 20-population test is in the current integration report.
- The T18 post-merge `main` failure was resolved by PR #28.
- A-02's note that the run outcome was "unknown" is superseded; the run failed (now F-01).

## E. Task-by-task acceptance

"Aggregate" means the integration report tied to `ecc69e6`.

| Task | Implemented | Verified by | Missing evidence | Outstanding | Status |
| --- | --- | --- | --- | --- | --- |
| T03 | Normalization (NFC plus four folds), bounded names, policy fence | Unit tests; integration in aggregate; earlier main run on `117d015` | Hosted race run of the username integration target | T04B policy-change procedure | Accepted |
| T04A | Unique, immutable username in the database; guard before locks; no claim route | Migration 3 triggers; aggregate | — | T04B, including F-14 | Accepted; T04B open |
| T13 | SQL NULL email end to end; optional protobuf field | HTTP, gRPC and browser tests; earlier `main` | Independent accessibility; cached private-page restore | T13-C01 release gate; T41C | Implemented; release pending |
| T14 | Exact-destination evidence; invalidated on change | Dispatch 47169556083; aggregate | — | T27A eligibility (separate) | Accepted |
| T15 | Exact-byte verification; bounded hashing | Unit and race tests; SQL exact-byte integration | Real password managers | T24 and T29 evidence | Accepted (standalone) |
| T16 | Typed evidence; untyped evidence denied in SQL | Evidence matrix; dispatch 46590468213 | — | F-15 readers | Contract accepted |
| T16A | SQL session lifecycle, global order, unknown-commit handling | Aggregate (replica, unknown-commit, wait-expiry tests) | Final-source browser run (F-01); race (F-10) | F-04, F-05; C01 | Foundation verified; C01 open |
| T17 | Role writer: guards, version fence, no-op handling | Role tests in aggregate; earlier `main` run | Independent accessibility | Saved-family revocation (T28A); C01 | C01 open |
| T17A | Disposable hardware admission and backup; empty allowlist | `fe2f44b` and `fbd82ef` green; protected-operations tests in aggregate | Physical devices; privileged browser steps skipped on `ecc69e6` | F-06; C01 | Technical only; C01 open |
| T18 | SQL password and actual-UV passkey; normal session versus bounded MFA step | Primary, lock-wait, outage and unknown-commit tests in aggregate | Native and final-source browser runs | F-04, F-08; C01 | C01 open |
| T18A | Explicit username or email; binding rechecked at each decision; descriptor-free options; policy revision 3 | T18A integration test in aggregate (60 identical 147-byte responses); unit tests | F-01, F-09 | F-08, F-13; independent platform, Persian and accessibility review | **Implemented; verification incomplete** |
| T19 | Purpose-isolated, one-use codes | Purpose tests; dispatch 47203547306 | — | Future code families | Accepted |
| T19A | SQL-authoritative admission; fails closed | Cross-pool test in aggregate; separate fault suite | Fault suite runs outside the standard aggregate | — | Accepted |
| T20 | No contact-code login routes; contact evidence cannot earn a session | Retired-contact tests in aggregate | Native and Persian GATE03 checklist | C01 | C01 open |
| T21 | TOTP continuation bound to the primary sign-in | MFA tests in aggregate | Native, assistive-technology and Persian checks; F-09 | F-08; C01 | C01 open |
| T21A | Durable TOTP replay, burn and completion in SQL | SQL MFA tests in aggregate | Browser proof under uncertainty (F-09) | F-04; C01 | Ordinary path verified; C01 open |
| T22 | Six action-proof purposes; caller-owned SQL consumption | One-winner and lost-acknowledgement HTTP tests in aggregate | — | Redis read under the lock (F-02, F-03); C01 | C01 open |
| T23 | Shared resulting-state guard on every writer | Matrix and HTTP tests; accepted 2026-12-06 | — | Inherits T22's session boundary | Accepted, with that caveat |
| T27 | Present-email removal gate enforced | Contact gate tests in aggregate | Original run was historical and failed | Revised T27 depends on T22A, T23, T41A | Gate preserved; target Planned |
| T40B | Closed, metadata-only event inventory and readers | Dispatch 46630931762 | Deployed consumers | Writers gated | Accepted (in-repository readers) |
| T41A | Dormant notice writer and worker for verified recipients | Worker tests in aggregate | Provider receipt, Persian and legal review (DP-03 to DP-11) | C01; T41C blocked | Dormant; C01 open |
| T41B | Nullable attribution; transactional intent | Run 48130826146; main green | — | — | Accepted |

## F. Architecture checkpoint assessment

**CP02: conformant in SQL mode.**
- Transactions are caller-owned READ COMMITTED with fixed time budgets, and an unknown commit is never treated as a rollback.
- Locks follow the order: username guard → session policy → capacity → account → user → session rows → credentials → intents.
- State is re-read after every lock wait, deadlines use database time and deny at equality, and the earliest deadline is checked again just before commit.
- Database triggers and grants enforce the state machines independently of Go.

Deviations: F-04 and F-05, the legacy consumers outside the envelope (F-03, which is T22A's scope), and documents that still call the order "proposed" (F-19). T22A-C01 requires a CP02 review.

**CP03: technically conformant in the disposable lane.**
- The privileged lane works only in test environments, and production role grants and admin access are refused in code.
- The hardware allowlist is empty: no profile is seeded in migrations 20–26.
- Privileged action proofs are spent inside the protected transaction.

Open: F-06, physical-device evidence, and the CP03 review for saved-code families (T28A).

**CP04 prerequisites: not started.**
- The only piece in place is the inert `FreshLoginHookTx`. It is called on direct and MFA issuance, and an error from it rolls back the issuance.
- Missing: the barrier relation, repair writers, contact-association history and `recovery_eligible_at`, the transition and reset matrix, the cross-endpoint inventory, T22A itself, and the CP04 review artifact.
- B's constraint for the hook: it may lock only operation-class rows after the session rows, with no savepoints.

**Owner decisions outstanding:**
1. T22A authorization and a limited exception for T22-C01 and T17A-C01, assigning the session-boundary fix to T22A.
2. The target composition, the fate of the Redis-session server, and the recovery-lane switch (F-03, F-07).
3. A record of the PR #29 merge and the remediation of the red `main`.
4. How to handle clock skew (F-04).
5. Privileged revocation semantics and the scope of the CP03 trigger (F-06).
6. An identifier-scoped limit on named passkey options, and capacity testing (F-17).
7. Extending the race inventory (F-10).
8. A production refusal for ordinary SQL mode (F-16).
9. How to handle the untyped recovery-code pool before T28A.
10. The compatibility inventory (F-15) and the lookup probe (F-14).
11. Whether a typed identifier survives cancellation (F-13).
12. Confirming the documented residual: the username and email of one account each get their own password attempt budget, which doubles the guessing rate per account.
13. Named owners for the independent acceptance gates: hardware, Persian review, accessibility, provider receipt and deployed ingress.

## G. Dependency readiness

**T22A — BLOCKED (owner-resolvable).** It becomes READY WITH EXPLICIT CONDITIONS once decision 1 is recorded and `main` is green.
- **Dependencies:** T22, T17A and T16A are implemented; T22-C01 and T17A-C01 are open.
- **Usable foundations:**
  - `LockSQLAccountTx`, `LockNormalSID`, `ResolveNormalTx(…, until)`, `CheckDecisionDeadlineTx` and the `PrimaryDB` envelope;
  - action-proof `consumeTx`, `contactadmission.SpendTx` and the T23 guard.
- **Exceptions:** none apply; the T18 and T18A exceptions do not transfer.
- **Checkpoint:** a CP02 review plus blocked-lock negative evidence for every consumer.
- **Missing before starting:** F-01 and F-02.
- **Required during T22A:** F-03 design first, F-05's error contract, and no copy of the F-04 pattern.
- **Production activation:** blocked.

**T23A — BLOCKED.**
- **Dependencies:** T16A, T17A, T21A, T22A, T23 and T40B.
- **Missing:** T22A, the CP04 review, and the barrier relation and reset matrix; the hook is inert.
- **Owner decisions:** the exceptions that apply to the open C01s, and any barrier-related event obligations.
- **Can begin:** no. **Production activation:** blocked.

**T27A — BLOCKED.**
- **Dependencies:** T27, which is Planned and needs T22A, T23 and T41A, plus T14, T19A and T23 (all available).
- **Missing:** association history, `recovery_eligible_at`, the 24-hour cooldown, and the CP04 review. The T27 gate stays in place.
- **Can begin:** no. **Production activation:** blocked.

**T24 — BLOCKED.**
- **Dependencies:** T15 (ready), T22A, T23A, and T41A (C01 open, so a writer exception is needed). CP05 is relevant.
- **Can begin:** no. **Production activation:** blocked.

**T28A — BLOCKED.**
- **Dependencies:** T17, T23A, T27A, T22A, T41A and T40B.
- **Missing:** owner approval of how to handle the existing untyped recovery codes and their readers (including F-07), the CP03 code-issuance review, and family revocation in both role-writer variants.
- **Can begin:** no. **Production activation:** blocked.

## H. Prioritized remediation plan

1. **Required before T22A:**
   - Fix F-01: diagnose, make a minimal fix, get one complete green run on the final source, and record the evidence and the owner's merge decision.
   - Record F-02 and the F-03 composition decision.
2. **Required during T22A:**
   - Build the shared SQL consumer API and the CP02-level consumer inventory first (F-03).
   - Replace the Redis session check with `LockNormalSID` plus `ResolveNormalTx` inside the consuming transaction.
   - Take the session-policy guard, adopt the `PrimaryDB` budgets, and finish with `CheckDecisionDeadlineTx` on the minimum of the proof, idle and absolute deadlines.
   - Produce blocked-lock evidence per consumer, keep F-05's unknown-commit outcome, avoid the F-04 pattern, and extend the race inventory (F-10).
3. **Required before T23A and T27A:**
   - T22A accepted, or covered by an exception.
   - The CP04 review: barrier, reset matrix, hook constraints, and contact history and eligibility.
   - The revised T27 delivered, with a T41A writer exception.
4. **Required before T24 and T28A:**
   - T23A and T27A complete, plus a T41A writer handoff.
   - An owner decision on the untyped recovery codes, and on F-07.
   - The CP03 code-family review.
5. **Required before production launch:**
   - Every C01, the G02–G14 release gates, physical hardware and backup evidence, qualified Persian and accessibility reviews, provider receipt, deployed ingress, T04B, T41C, and CP05–CP07.
   - Fixes for F-04, F-06 (needs a migration), F-07, F-08, F-09 and F-13.
   - Decisions on F-16, F-17 and F-18.
6. **Optional:**
   - F-11, F-12, F-14, F-15 and F-19.
   - Deleting the three redundant stashes, at the owner's discretion.
   - Installing Node 24.18.0 locally so frontend checks can run on the pinned toolchain.

## I. Recommended next three days (once authorized)

- **Day 1: stabilize and decide.**
  - **GPT-6.3 Astra Max** owns F-01. It had the strongest CI and artifact evidence trail: diagnose both browser failures, make a minimal fix, and produce one complete green run.
  - **Claude Fable 5.2 Max** drafts the owner decision package: T22A authorization and exception wording, the composition decision, and the CP02-level outline for T22A.
  - **Claude Opus 5.5 Max** designs the shared SQL consumer transaction API and writes up the F-04 options.
- **Day 2: start T22A.** This begins only after the decisions are recorded and `main` is green.
  - Opus implements the shared API and the first consumer (password-change action proof), with lock-order and blocked-lock tests.
  - Astra builds the replica, lost-acknowledgement and no-op acceptance tests and runs CI.
  - Fable independently reviews against CP02 and writes the T22A documentation (consumer ownership and lock order).
- **Day 3: expand.**
  - Opus moves the contact, MFA, first-passkey and deletion consumers onto the shared API.
  - Astra handles evidence recording and closes the F-09 test gaps.
  - Fable drafts the CP04 prerequisites for T23A and T27A.
  - No model reviews code it wrote itself.

## Conclusion

**Should Hatef Identity proceed with T22A now?** No; first resolve two specific issues, neither of which is a defect in the code T22A builds on.

1. **Restore a fully green hosted run on the final T18A source.** `main@ecc69e6` failed its portal-browser and registration-browser jobs. No run has ever passed completely on `e3a19ba`/`ecc69e6`. PR #29 was merged while its checks were cancelled.
2. **Record an owner decision authorizing T22A.** It needs a limited exception for the open T22-C01 and T17A-C01 criteria. It should assign the T22 Redis-session-under-lock boundary to T22A and name SQL authority as the only consumer target.

With both done, T22A can start safely on the existing SQL authority. Its first deliverable should be the shared consumer contract, and it must not reproduce the clock pattern in F-04.

No correction has been implemented. Implementation awaits explicit owner authorization.
