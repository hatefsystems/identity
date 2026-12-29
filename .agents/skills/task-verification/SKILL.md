---
name: task-verification
description: Required completion gate for every code, configuration, or test task in this repository. Use before reporting completion or an authorized commit or push, after resolving conflicts, and when a GitHub Actions run fails. Defines the focused local pass, the workflow job for each expensive gate, and the commit, push, dispatch, and watch loop.
---

# Task Completion Verification

`AGENTS.md` holds the repository-wide CI-driven default. This skill is the only
procedure and gate map. `.github/workflows/identity-api.yml` and the resolved
Nx targets are the command and toolchain authority. Historical evidence tables
keep their original dates and results. A green workflow does not satisfy a gate
this workflow omits.

Prepare Node, npm, Go, and golangci-lint with the command-execution rules in
`AGENTS.md` before the first check. The pinned toolchain is `.nvmrc` `24.18.0`,
workflow Node `24`, `apps/identity-api/go.mod` Go `1.26.5`, workflow Go
`1.26.x`, golangci-lint `v2.12.2`, and Nx `23.1.0`. Node `24.18.0` currently
provides npm `11.21.0`; confirm the pairing before relying on it. The workflow
selects Node 24 and does not pin the npm patch. Use `GOTOOLCHAIN=local` and
confirm `go version` is 1.26.x before a local Go check. A newer host Go is a
different toolchain. Set `CI=true`, `NX_DAEMON=false`, and
`NEXT_TELEMETRY_DISABLED=1` for Nx checks.

## Final Source, One Pass

1. Finish the implementation and resolve conflicts before the completion pass.
2. Inspect `git status --short` and the combined staged, unstaged, and
   untracked diff. Review new files. Reviewing the index alone is not enough.
3. Read the workflow triggers, job conditions, and the Nx targets the change
   uses. Resolve a project with
   `npm exec -- nx show project <name> --json` when selecting a target.
4. The integrating agent runs each required gate once on the final source.
   Reuse an observed result only when its source, configuration, and toolchain
   are unchanged. Child agents do not each repeat the full hosted matrix.
5. A fix, an external edit, or conflict resolution invalidates the affected
   evidence. Rerun those gates. Freeze source and Git identity during a local
   browser acceptance run.
6. Shared databases, Compose projects, containers, files, and processes stay
   outside disposable verification ownership. Integration and browser gates use
   the allowlisted harness or the hosted job. A bare database target against an
   inherited `DATABASE_URL` is not evidence.

## Focused Local Pass

Run this pass before an authorized push. Choose the smallest existing check
that exercises the changed behavior. Leave Docker, databases, and browsers
stopped unless a row below requires them.

| Changed behavior                                                             | Local command                                                                                                                                                                                                                                                             |
| ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Documentation under `README.md`, `tasks.md`, `.github/tasks/`, or `docs/`    | `git diff --check`, then `npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/check-documentation.mjs" --references-only`                                                                                                                                        |
| `AGENTS.md`, skills, or other agent instructions                             | `git diff --check`. Compare every documented command with the workflow and `npm exec -- nx show project <name> --json`. The documentation checker does not read those files.                                                                                              |
| Go packages                                                                  | `gofmt -l` on the changed Go files must print nothing. Then `npm exec -- nx exec -p identity-api -- go -C "$PWD/apps/identity-api" test -count=1 <package>` and the same `go` invocation with `vet` for those packages.                                                   |
| Concurrent or security-sensitive Go                                          | Add `-race` to that package's `go test` only, with `CGO_ENABLED=1` and a C compiler.                                                                                                                                                                                      |
| SQL or protobuf contracts                                                    | `npm exec -- nx run identity-api:sqlc-vet --skipNxCache` for SQL, `npm exec -- nx run schemas:lint --skipNxCache` for protobuf.                                                                                                                                           |
| Web or UI types and behavior                                                 | `npm exec -- nx run web:typecheck --skipNxCache` or `npm exec -- nx run ui:typecheck --skipNxCache` for the project that changed, and that project's `test` target. Limit Jest to the changed spec when `npm exec -- nx run <project>:test --help` shows a path selector. |
| Lint-sensitive web or UI edits                                               | `npm exec -- nx run <project>:lint --skipNxCache --args='--max-warnings=0'` for the changed project.                                                                                                                                                                      |
| One CI script and its test                                                   | `npm exec -- nx exec -p schemas -- node --test "$PWD/.github/scripts/<name>.test.mjs"`                                                                                                                                                                                    |
| Formatting-sensitive files when `node_modules/prettier` is already installed | `npm exec -- prettier --check <files>`. A failure entirely outside the current diff is pre-existing; format the changed lines and leave unrelated historical tables untouched.                                                                                            |

A documentation-only change reports runtime gates as not run locally and uses
the hosted jobs below for the workflow that applies to the pushed SHA. The
live-tree documentation checker stays local: the frontend job's
`.github/scripts/*.test.mjs` run uses fixtures and does not validate the
working tree. There is no workflow step for
`check-documentation.mjs --references-only`.

`web:typecheck` is `tsc --noEmit --project apps/web/tsconfig.spec.json`. The
hosted frontend job invokes that compiler through `nx exec` because Nx 23.1.0
can skip an exec command that uses `--excludeTaskDependencies`. The local
typecheck target above is the focused check. The hosted command remains the
workflow step.

## Hosted Gates

These gates keep their assertions, package inventories, zero-skip rules,
source and generated identity, teardown, and release authority. The default
execution location is the successful job below, including its setup steps.
The command column quotes the exercising step from
`.github/workflows/identity-api.yml`.

`acceptance-inputs` generates `schemas:generate` and
`identity-api:sqlc-generate` twice, compares them, and uploads the
source-bound input artifact. Integration, race, geography, and registration
jobs restore it with
`node .github/scripts/acceptance-report.mjs restore-inputs "$RUNNER_TEMP/acceptance-inputs"`.
A cell that did not restore that artifact is not equivalent.

| Gate                                                         | Job                                                                                                                   | Command                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Full Go unit tests                                           | `quality`, step "Run fresh tests"                                                                                     | `npm exec -- nx run identity-api:test --skipNxCache`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| Full unit race detector                                      | `quality`, step "Run race detector"                                                                                   | `CGO_ENABLED=1` and `npm exec -- nx run identity-api:test-race --skipNxCache`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Go vet                                                       | `quality`, step "Run go vet"                                                                                          | `npm exec -- nx run identity-api:vet --skipNxCache`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Integration-tagged vet                                       | `quality`, step "Vet integration-tagged packages"                                                                     | `GOFLAGS=-tags=integration` and `npm exec -- nx run identity-api:vet --skipNxCache`                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Full Go lint                                                 | `quality`, step "Run golangci-lint"                                                                                   | `npm exec -- nx run identity-api:lint --skipNxCache`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| Integration-tagged Go lint                                   | `quality`, step "Lint integration-tagged packages"                                                                    | `npm exec -- nx run identity-api:lint --skipNxCache --args='--build-tags=integration'`                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| SQL vet                                                      | `quality`, step "Vet sqlc queries"                                                                                    | `npm exec -- nx run identity-api:sqlc-vet --skipNxCache`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Protobuf lint                                                | `quality`, step "Lint canonical protobuf contracts"                                                                   | `npm exec -- nx run schemas:lint --skipNxCache`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Generated-code reproducibility                               | `quality`, step "Check generated-code reproducibility"                                                                | `schemas:generate` and `identity-api:sqlc-generate`, twice, then `diff -ru`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| API, admin, geography, migrate, lifecycle, and worker builds | `quality`, the five build steps after integration-tagged lint                                                         | `npm exec -- nx run identity-api:build --skipNxCache`; `npm exec -- nx run-many -t build-admin-audit-publisher,build-admin-roles,build-admin-legal -p identity-api --skipNxCache`; `npm exec -- nx run-many -t build-geography,build-migrate -p identity-api --skipNxCache --parallel=1`; `npm exec -- nx run identity-api:build-lifecycle-publisher --skipNxCache`; `npm exec -- nx run-many -t build-audit-signer,build-purge-worker,build-security-ledger-purge,build-deletion-notifier,build-registration-cleanup,build-security-intent -p identity-api --skipNxCache --parallel=1` |
| API image and credential-free entrypoint smoke               | `quality`, steps "Build non-root runtime image" and "Smoke-test packaged maintenance entrypoints without credentials" | `docker build` of `apps/identity-api/Dockerfile`, then `node .github/scripts/smoke-image.mjs api identity-api:ci`                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Eight integration suites, including retention                | `integration-cell`                                                                                                    | `npm exec -- nx exec -p schemas -- node "$GITHUB_WORKSPACE/.github/scripts/portal-harness.mjs" --integration-target=<target>`                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Exact eight-suite inventory                                  | `security-db`                                                                                                         | `node .github/scripts/acceptance-report.mjs aggregate integration "$RUNNER_TEMP/integration-evidence" "$RUNNER_TEMP/integration-aggregate.json"`                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Fourteen owned-service race packages                         | `race-cell`                                                                                                           | `node .github/scripts/portal-harness.mjs --integration-race-package=<package>`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Exact fourteen-package race inventory                        | `security-race`                                                                                                       | `node .github/scripts/acceptance-report.mjs aggregate race "$RUNNER_TEMP/race-evidence" "$RUNNER_TEMP/race-aggregate.json"`                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| CI release and container policy tests                        | `frontend`, step "Test CI release and container policies"                                                             | `npm exec -- nx exec -p schemas -- node --test "$GITHUB_WORKSPACE"/.github/scripts/*.test.mjs`                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Web and UI lint                                              | `frontend`, step "Lint web and shared UI"                                                                             | `npm exec -- nx run-many -t lint -p web,ui --skipNxCache --args='--max-warnings=0'`                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| UI typecheck, UI tests, web tests, web build                 | `frontend`                                                                                                            | `npm exec -- nx run ui:typecheck --skipNxCache`; `npm exec -- nx run ui:test --skipNxCache --ci --runInBand --coverage`; `npm exec -- nx run web:test --skipNxCache --ci --runInBand --coverage`; `npm exec -- nx run web:build --skipNxCache`                                                                                                                                                                                                                                                                                                                    |
| Web spec typecheck                                           | `frontend`, step "Type-check web and security tests"                                                                  | `npm exec -- nx exec -p web -- tsc --project "$GITHUB_WORKSPACE/apps/web/tsconfig.spec.json" --noEmit`                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| Web image and browser CSP                                    | `frontend`, steps "Build non-root web image" and "Smoke-test standalone web image and browser CSP"                    | `docker build` of `apps/web/Dockerfile`, then `npm exec -- nx run web:test-csp-browser --skipNxCache --args='identity-web:ci'`                                                                                                                                                                                                                                                                                                                                                                                                        |
| Portal browser                                               | `portal-browser`                                                                                                      | `npm exec -- nx run web:test-portal-browser --skipNxCache`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Privileged database and Redis fault inventory                | `portal-browser`                                                                                                      | `npm exec -- nx run identity-api:test-privileged-faults --skipNxCache` |
| Bilingual privileged browser and protected operations        | `portal-browser`                                                                                                      | `npm exec -- nx run web:test-privileged-browser --skipNxCache` |
| Admin browser locale                                         | `admin-browser`                                                                                                       | `ADMIN_BROWSER_LOCALE` is `en` or `fa-IR`, then `npm exec -- nx run web:test-admin-browser --skipNxCache`                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Exact admin locale inventory                                 | `admin-browser-inventory`                                                                                             | `node .github/scripts/acceptance-report.mjs verify-admin-browser "$RUNNER_TEMP/admin-browser-evidence" "$RUNNER_TEMP/admin-browser-aggregate.json"`                                                                                                                                                                                                                                                                                                                                                                                                               |
| Geography browser                                            | `geography-browser`                                                                                                   | `npm exec -- nx run web:test-geography-browser --skipNxCache`, then `node .github/scripts/acceptance-report.mjs verify-geography`                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Registration browser on the checksum-bound API image         | `registration-browser`                                                                                                | load `acceptance-api` from the same run, then `npm exec -- nx run web:test-registration-browser --skipNxCache` and `verify-registration`                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Compose stack                                                | `compose-smoke`                                                                                                       | `docker compose build`; `npm exec -- nx exec -p schemas -- node "$GITHUB_WORKSPACE/tools/docker/smoke-compose.mjs"`; `npm exec -- nx exec -p schemas -- node "$GITHUB_WORKSPACE/tools/docker/smoke-registration-config.mjs"`                                                                                                                                                                                                                                                                                                                                      |

The integration matrix is `test-security-db`, `test-admin-integration`,
`test-retention-integration`, `test-legal-workflow-integration`,
`test-grpc-integration`, `test-lifecycle-integration`,
`test-geography-integration`, and `test-portal-integration`, with
`max-parallel: 8` and `fail-fast: false`. Each cell has its own runner. A local
harness on one Docker daemon still runs one cell at a time. The race matrix
uses the same cap and is
`./internal/recovery`, `./internal/mfa`, `./internal/oidc/clientauth`,
`./internal/adminaction`, `./internal/smsotp`, `./internal/registration`,
`./internal/audit/signer`, `./internal/geography`, `./internal/contactcode`,
`./internal/actionproof`, `./internal/passwordmanager`,
`./internal/webauthn`, `./internal/contactmanager`, and `./internal/privileged`.

The former every-task local set has this equivalent hosted coverage:

- Both Go lint commands are the two `quality` lint steps, including
  `--build-tags=integration`.
- The policy-test command is the `frontend` step, with `$GITHUB_WORKSPACE`
  standing in for the local `$PWD`.
- Retention is `integration-cell` target `test-retention-integration` through
  the same allowlisted harness. `security-db` still requires the exact
  eight-suite aggregate; one retention cell does not replace that aggregate.
- Admin browser is the `admin-browser` matrix. Each cell runs
  `npm exec -- nx run web:test-admin-browser --skipNxCache` for one
  `ADMIN_BROWSER_LOCALE`. `admin-browser-inventory` requires both `en` and
  `fa-IR`. One locale does not replace that inventory.

The move preserves the rules of each gate. Keep both lint commands, including
integration tags, and do not disable a linter or add a blanket suppression.
Policy tests keep explicit feature-environment fixtures, inactive worker-only
provisioning, and provider-free runs. Integration cells keep zero skips, the
expected package inventory, owned-service teardown, and intact safety triggers.
Migration changes still require exact lineage and forward-only recovery tests.
Admin, portal, geography, and registration browsers still cover `en` and
`fa-IR`, their required viewports and security assertions, structural privacy
masks, unchanged source identity, and complete teardown.

Registration acceptance is equivalent only in `registration-browser`, because
that job loads the checksum-bound `acceptance-api` artifact produced by
`quality`. A local run that rebuilds the API is a different procedure.

## Local, Manual, And Release Gates

Run a hosted gate locally when this environment is required, the hosted job is
missing or insufficient, or a failure needs a focused diagnosis. Use the
allowlisted harness and a fresh owned service. Record teardown.

These stay outside the workflow:

- Live-tree `check-documentation.mjs --references-only`.
- `web:check-page-gallery` and `web:page-gallery`. Formal browser evidence may
  come from the hosted browser jobs on the same source. The gallery generator
  itself has no workflow job.
- The Windows `ADMIN_BROWSER_SIGNER_IMAGE` path in `docs/devops-operations.md`.
  Linux `admin-browser` uses the job's built signer binary.
- G02–G14 in `docs/security-testing-and-readiness.md`, the localization UX
  audit gates, physical-device and provider-receipt checks, and deployed-ingress
  acceptance.
- T42 property, fuzz, abuse, failover, and independent security-review evidence.
- `publish`. It runs only for `hatefsystems/identity` on a push to `main` or a
  `v*` tag, after the acceptance jobs succeed. A task branch never treats a
  skipped `publish` job as publication.

Cache-save steps run only for a `main` push that missed the cache. Release
image export runs only when image metadata sets `publish=true`. The frontend
`npm audit` step is `continue-on-error` and is not a gate. An unexpected skip,
cancellation, missing artifact, or different source identity leaves the gate
unverified.

## Commit, Push, And Watch

For an authorized implementation task, after the focused local pass and the
diff review, commit the intended files and push the task branch. A
higher-priority session control, or a task instruction to stay local, review
only, or plan only, overrides that standing authorization. The standing pre-launch
decision in `docs/pre-launch-development-authorization.md` covers draft pull
requests for selected tasks. Merging, releasing and deploying require their own
authorization.

Preserve existing commits and uncommitted user changes. Stage named files.
Keep secrets, private fixtures, generated trees, and unrelated edits out of
the commit. Stop when an external edit conflicts with the work unless conflict
resolution is authorized. Do not force-push, delete a branch, or bypass hooks.

After the push, record the full SHA from `git rev-parse HEAD` and confirm the
remote ref with
`git ls-remote origin "refs/heads/<task-branch>"`. Continue only when that
remote SHA is the recorded SHA.

The workflow triggers are `pull_request`, `push` to `main`, tags matching
`v*`, and `workflow_dispatch`. A push to a task branch does not start it
unless an open pull request makes GitHub send `pull_request`.

- When a pull request is already open, use its automatic `pull_request` run.
  Match the workflow, repository, PR, head branch, and pushed head SHA. The
  run API's `headSha` identifies the PR head; it is not proof of the checked-out
  merge revision. The current workflow checks out the synthetic merge commit.
  Read that tested revision from the source-bound acceptance artifacts, then
  verify with `gh api repos/hatefsystems/identity/commits/<tested-revision> --jq '.parents[].sha'`
  that its parents are the expected base first and the pushed head second.
  Record both the pushed head and tested merge revision. Preserve all source,
  generated-artifact, inventory, and teardown checks.
- Allow for event-delivery delay and query existing runs again before deciding
  no automatic run exists. A queued, pending, failed, or approval-blocked run,
  missing artifacts, or the distinction between head and merge SHAs does not
  justify a duplicate manual run. Diagnose or rerun the existing run's failed
  jobs when appropriate; do not dispatch another workflow to bypass a failure
  or approval requirement.
- This workflow binds generated inputs, API images and acceptance reports to
  `github.run_attempt`. A failed-job-only retry would mix attempts or lack the
  current attempt's inputs. For a justified infrastructure retry, rerun the
  entire existing run with `gh run rerun "$RUN_ID"`; keep the same run ID and
  regenerate every dependent artifact on the new attempt. Do not rename older
  artifacts, relabel their attempt, or weaken identity checks to reuse them.
- Only when no eligible run exists and no automatic run will test the pushed
  change (for example, a task branch without an open PR), dispatch the existing
  workflow once:

```bash
gh workflow run "Identity API" --ref "<task-branch>"
```

Find the automatic run, or the fallback dispatch when required, with:

```bash
gh run list --workflow "Identity API" --branch "<task-branch>" --json databaseId,headSha,event,status,url,createdAt --limit 10
```

Watch the selected automatic `pull_request` run for the pushed head. For a
fallback `workflow_dispatch`, require its `headSha` and tested artifact
revision to equal the pushed SHA. If a dispatch response is lost, query runs
before retrying; do not submit a second dispatch blindly. Opening a pull
request only to start CI needs separate authorization. If dispatch is
unavailable, report that blocker and leave the branch unmerged.

`gh` 2.45.0 supports `--interval` and `--exit-status` and does not support
`--compact`. Check `gh run watch --help` and add `--compact` only when it is
listed. Otherwise wait with:

```bash
gh run watch "$RUN_ID" --interval 60 --exit-status
```

The wait belongs in one blocking shell or persistent terminal. If the watch
process is interrupted, run the same command again for the same run id. Let
the workflow finish when it takes 10–30 minutes or longer. Do not cancel a
run. Concurrency cancels an in-progress run only for `pull_request`.

On success, use the job conclusions and the compact acceptance artifacts
(`integration-aggregate`, `security-race-aggregate`, and the browser evidence
summaries). Do not load successful job logs. On failure, retrieve the failed
job log with `gh run view "$RUN_ID" --log-failed` and read the failing step.
Separate a code defect from an infrastructure failure. Fix the defect with the
smallest change, repeat the focused local pass, commit, push, and watch the
new SHA. Continue until every applicable job passes, or a concrete blocker
remains.

## Completion Evidence

Report implementation status separately from verification status. Mark the task
fully verified only when every applicable local, hosted, and task-specific gate
has passed on the final SHA.

For each gate, record its location, command or job URL, SHA, conclusion, and
any expected skip. Include test and package counts when the tool prints them,
skipped tests, and teardown. A gate that cannot run is not run, with the exact
missing prerequisite. Ask for explicit acceptance before treating partial
verification as complete. Leave CI and security assertions unchanged.
