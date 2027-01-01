import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { lstat, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { acceptanceIdentity, adminLocales, aggregateReports, assertAdminBrowserInventory, assertExecutedEvidence, assertGoModule, assertIdentity, assertRaceToolchain, assertRegistrationReport, exportAcceptanceImage, exportAcceptanceInputs, fingerprintFiles, identityGoModule, integrationPackages, integrationTargets, loadAcceptanceImage, racePackages, raceToolchainProfile, readReport, verifyAcceptanceInputs } from './acceptance-report.mjs';
import {
  registrationChecks,
  registrationJourneys,
  registrationLocaleChecks,
  registrationLocales,
  requiredRecoveryTests,
} from './acceptance-report.mjs';

const identity = { revision: 'a'.repeat(40), source: 'b'.repeat(64), generated: Object.fromEntries(['apps/identity-api/internal/db', 'libs/schemas/gen/go', 'libs/schemas/gen/ts'].map((path) => [path, { files: 1, sha256: 'c'.repeat(64) }])), runId: '123', runAttempt: '1' };
const toolchain = { schema: 1, profile: raceToolchainProfile,
  go: { GOOS: 'linux', GOHOSTOS: 'linux', GOARCH: 'amd64', CGO_ENABLED: '1', GOVERSION: 'go1.26.5' },
  compiler: { name: 'gcc', version: '12.2.0', target: 'x86_64-linux-gnu' } };

test('first passkey enrollment retains a separate required WebAuthn race cell', () => {
  assert.equal(racePackages.filter((name) => name === './internal/webauthn').length, 1);
  assert.equal(racePackages.filter((name) => name === './internal/privileged').length, 1);
  const cells = reports('race');
  const index = cells.findIndex((cell) => cell.results[0].target === 'identity-api:./internal/webauthn');
  const wrong = structuredClone(cells);
  wrong[index].results[0].packageEvidence[0].package = `${identityGoModule}/internal/actionproof`;
  assert.throws(() => aggregateReports(wrong, 'race', identity));
  cells.splice(index, 1);
  assert.throws(() => aggregateReports(cells, 'race', identity), /exactly the allowlisted reports/);
});

function reports(kind) {
  return (kind === 'integration' ? integrationTargets : racePackages).map((name) => {
    const packages = kind === 'integration' ? integrationPackages[name] : [name.slice(2)];
    const packageEvidence = packages.map((pkg) => ({
      package: `${identityGoModule}/${pkg}`,
      tests: ['TestExecuted', ...(requiredRecoveryTests[pkg] ?? [])],
    }));
    return {
      schema: 1,
      kind,
      scope: 'partial',
      status: 'passed',
      identity: structuredClone(identity),
      cleanup: { completed: true },
      timings: { startup: 1, cleanup: 1 },
      ...(kind === 'race' ? { toolchain: structuredClone(toolchain) } : {}),
      results: [
        {
          target: `identity-api:${name}`,
          exit: 0,
          signal: null,
          packages: packages.length,
          tests: packageEvidence.reduce((n, item) => n + item.tests.length, 0),
          failed: 0,
          skipped: 0,
          duration: 1,
          packageEvidence,
        },
      ],
    };
  });
}

test('an unrelated passing test cannot replace mandatory recovery evidence', () => {
  for (const kind of ['integration', 'race']) {
    const cells = reports(kind);
    const item = cells
      .flatMap((cell) => cell.results[0].packageEvidence)
      .find(({ package: pkg }) => pkg === `${identityGoModule}/internal/registration`);
    const index = item.tests.indexOf('TestRegistrationRestrictedBirthRollbackAndRetryIntegration');
    assert(index >= 0);
    item.tests[index] = 'TestUnrelated';
    assert.throws(() => aggregateReports(cells, kind, identity), /Missing required recovery/);
  }
});

test('contact maintenance requires its own integration inventory and race evidence', () => {
  assert.equal(integrationPackages['test-portal-integration'].filter((name) => name === 'internal/contactmanager').length, 1);
  assert.equal(racePackages.filter((name) => name === './internal/contactmanager').length, 1);
  const cells = reports('race');
  const index = cells.findIndex((cell) => cell.results[0].target === 'identity-api:./internal/contactmanager');
  const substituted = structuredClone(cells);
  substituted[index].results[0].packageEvidence[0].package = `${identityGoModule}/internal/smsotp`;
  assert.throws(() => aggregateReports(substituted, 'race', identity));
  cells.splice(index, 1);
  assert.throws(() => aggregateReports(cells, 'race', identity), /exactly the allowlisted reports/);
});

test('geography remains a distinct required integration and race cell with no substituted portal evidence', () => {
  assert.deepEqual(integrationPackages['test-geography-integration'], ['internal/geography']);
  assert(racePackages.includes('./internal/geography'));
  assert.equal(integrationTargets.length, Object.keys(integrationPackages).length);
  for (const kind of ['integration', 'race']) {
    const cells = reports(kind), name = kind === 'integration' ? 'test-geography-integration' : './internal/geography';
    const index = cells.findIndex((cell) => cell.results[0].target === `identity-api:${name}`);
    assert(index >= 0);
    for (const change of [(cell) => { cell.results[0].skipped = 1; }, (cell) => { cell.results[0].packageEvidence = []; },
      (cell) => { cell.results[0].packageEvidence[0].package = `${identityGoModule}/internal/server`; }]) {
      const invalid = structuredClone(cells); change(invalid[index]); assert.throws(() => aggregateReports(invalid, kind, identity));
    }
    cells.splice(index, 1);
    assert.throws(() => aggregateReports(cells, kind, identity), /exactly the allowlisted reports/);
  }
});

test('canonical Go package profile is bound to the current source module declaration', async () => {
  assert.equal(identityGoModule, 'github.com/hatefsystems/identity/apps/identity-api');
  assertGoModule(await readFile(new URL('../../apps/identity-api/go.mod', import.meta.url), 'utf8'));
  for (const source of ['module identity-api\n', 'module github.com/foreign/identity/apps/identity-api\n', '',
    `module ${identityGoModule}\nmodule identity-api\n`]) assert.throws(() => assertGoModule(source), /canonical package profile/);
});

for (const kind of ['integration', 'race']) {
  test(`${kind} exact-inventory aggregate is full and never substitutes another acceptance lane`, () => {
    const report = aggregateReports(reports(kind), kind, identity);
    assert.equal(report.scope, 'full');
    assert.equal(report.status, 'passed');
    assert.equal(report.results.length, (kind === 'integration' ? integrationTargets : racePackages).length);
    assert.equal(report.cleanup.completed, true);
    if (kind === 'race') assert.deepEqual(report.toolchain, toolchain);
    else assert.equal(report.toolchain, undefined);
    assert.throws(() => aggregateReports(reports(kind === 'race' ? 'integration' : 'race'), kind, identity));
  });
  for (const problem of ['missing', 'extra', 'duplicate', 'unknown', 'full-cell', 'failed-cell', 'cleanup', 'revision', 'source', 'generated', 'run', 'attempt', 'skip', 'failure', 'empty-package', 'wrong-package', 'former-module', 'wrong-module', 'empty-tests', 'duplicate-tests', 'counts', 'exit', 'signal', 'timings']) {
    test(`${kind} aggregate rejects ${problem} even when other cells passed`, () => {
      const cells = reports(kind), first = cells[0], result = first.results[0];
      if (problem === 'missing') cells.pop();
      if (problem === 'extra') cells.push(structuredClone(first));
      if (problem === 'duplicate') cells[1] = structuredClone(first);
      if (problem === 'unknown') result.target = 'identity-api:unapproved';
      if (problem === 'full-cell') first.scope = 'full';
      if (problem === 'failed-cell') first.status = 'failed';
      if (problem === 'cleanup') first.cleanup.completed = false;
      if (problem === 'revision') first.identity.revision = 'd'.repeat(40);
      if (problem === 'source') first.identity.source = 'd'.repeat(64);
      if (problem === 'generated') first.identity.generated['apps/identity-api/internal/db'].sha256 = 'd'.repeat(64);
      if (problem === 'run') first.identity.runId = '122';
      if (problem === 'attempt') first.identity.runAttempt = '2';
      if (problem === 'skip') result.skipped = 1;
      if (problem === 'failure') result.failed = 1;
      if (problem === 'empty-package') { result.packageEvidence = []; result.packages = 0; }
      if (problem === 'wrong-package') result.packageEvidence[0].package = `${identityGoModule}/foreign`;
      if (problem === 'former-module') result.packageEvidence[0].package = result.packageEvidence[0].package.replace(identityGoModule, 'identity-api');
      if (problem === 'wrong-module') result.packageEvidence[0].package = result.packageEvidence[0].package.replace(identityGoModule, 'github.com/foreign/identity/apps/identity-api');
      if (problem === 'empty-tests') result.packageEvidence[0].tests = [];
      if (problem === 'duplicate-tests') result.packageEvidence[0].tests.push('TestExecuted');
      if (problem === 'counts') result.tests++;
      if (problem === 'exit') result.exit = 1;
      if (problem === 'signal') result.signal = 'SIGTERM';
      if (problem === 'timings') delete first.timings;
      assert.throws(() => aggregateReports(cells, kind, identity));
    });
  }
}

test('race toolchain profile admits only stable supported Go and actual GCC Linux x86_64', () => {
  assertRaceToolchain(toolchain);
  for (const version of ['go1.26.6', 'go1.27.0']) assertRaceToolchain({ ...toolchain, go: { ...toolchain.go, GOVERSION: version } });
  for (const target of ['x86_64-pc-linux-gnu', 'x86_64-unknown-linux-musl']) assertRaceToolchain({ ...toolchain, compiler: { ...toolchain.compiler, target } });
  for (const invalid of [true, {}, { ...toolchain, profile: 'verified' }, { ...toolchain, verified: true },
    { ...toolchain, go: { ...toolchain.go, GOOS: 'windows' } }, { ...toolchain, go: { ...toolchain.go, GOHOSTOS: 'windows' } },
    { ...toolchain, go: { ...toolchain.go, GOARCH: 'arm64' } }, { ...toolchain, go: { ...toolchain.go, CGO_ENABLED: '0' } },
    { ...toolchain, go: { ...toolchain.go, CGO_ENABLED: true } }, { ...toolchain, go: { ...toolchain.go, path: 'PRIVATE' } },
    { ...toolchain, compiler: { ...toolchain.compiler, target: 'x86_64-w64-mingw32' } },
    { ...toolchain, compiler: { ...toolchain.compiler, target: 'aarch64-linux-gnu' } },
    { ...toolchain, compiler: { ...toolchain.compiler, target: 'x86_64-linux-gnux32' } },
    { ...toolchain, compiler: { ...toolchain.compiler, name: 'clang' } },
    { ...toolchain, compiler: { ...toolchain.compiler, version: 'PRIVATE' } },
    { ...toolchain, compiler: { ...toolchain.compiler, raw: 'PRIVATE' } },
  ]) assert.throws(() => assertRaceToolchain(invalid));
  for (const version of ['go1.25.9', 'go1.26.0', 'go1.26.4', 'go1.26.5rc1', 'devel go1.27', 'go1.27', 'go1.026.5', 'go1.26.005'])
    assert.throws(() => assertRaceToolchain({ ...toolchain, go: { ...toolchain.go, GOVERSION: version } }));
});

test('exact-inventory race aggregate requires matching toolchain proofs, never a caller boolean', () => {
  for (const change of [(cell) => delete cell.toolchain, (cell) => cell.toolchain = true,
    (cell) => cell.toolchain = { verified: true }, (cell) => cell.toolchain.go.GOHOSTOS = 'windows',
    (cell) => cell.toolchain.go.CGO_ENABLED = '0', (cell) => cell.toolchain.compiler.target = 'x86_64-w64-mingw32',
    (cell) => cell.toolchain.go.GOVERSION = 'go1.26.4', (cell) => cell.toolchain.go.GOVERSION = 'go1.26.6',
    (cell) => cell.toolchain.compiler.version = '13.3.0',
  ]) {
    const cells = reports('race'); change(cells[3]);
    assert.throws(() => aggregateReports(cells, 'race', identity));
  }
  const cells = reports('race');
  cells[0].results[0].skipped = 1;
  assert.throws(() => aggregateReports(cells, 'race', identity));
  cells[0].results[0].skipped = 0;
  cells[0].results[0].tests = 0;
  assert.throws(() => aggregateReports(cells, 'race', identity));
});

test('source fingerprint binds filenames, bytes and deletions rather than just git HEAD', async () => {
  await mkdir(resolve(tmpdir(), 'kilo'), { recursive: true });
  const directory = await mkdtemp(resolve(tmpdir(), 'kilo', 'acceptance-fingerprint-'));
  try {
    await writeFile(resolve(directory, 'a'), 'one');
    await writeFile(resolve(directory, 'b'), 'two');
    const original = await fingerprintFiles(directory, ['a', 'b']);
    assert.equal(await fingerprintFiles(directory, ['b', 'a']), original);
    await writeFile(resolve(directory, 'a'), 'changed');
    assert.notEqual(await fingerprintFiles(directory, ['a', 'b']), original);
    await rm(resolve(directory, 'a'));
    assert.notEqual(await fingerprintFiles(directory, ['a', 'b']), original);
    assert.notEqual(await fingerprintFiles(directory, ['b']), original);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('identity refuses missing and empty generated trees and stale attempts', () => {
  assertIdentity(identity);
  for (const change of [(value) => delete value.generated['libs/schemas/gen/ts'], (value) => value.generated['apps/identity-api/internal/db'].files = 0, (value) => value.source = 'not-a-hash', (value) => value.runAttempt = 'unknown']) {
    const value = structuredClone(identity); change(value); assert.throws(() => assertIdentity(value));
  }
});

test('source-bound acceptance inputs round trip and reject unsafe or stale inputs before restore', async (t) => {
  const parent = resolve(tmpdir(), 'kilo');
  await mkdir(parent, { recursive: true });
  const directory = await mkdtemp(resolve(parent, 'acceptance-inputs-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const root = resolve(directory, 'checkout');
  const env = { GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '2' };
  const roots = Object.keys(identity.generated);
  const inputs = resolve(directory, 'inputs');
  const manifestPath = resolve(inputs, 'manifest.json');
  await mkdir(resolve(root, 'apps/identity-api'), { recursive: true });
  await writeFile(resolve(root, 'apps/identity-api/go.mod'), `module ${identityGoModule}\n`);
  const git = (...args) => execFileSync('git', args, { cwd: root, stdio: 'pipe' });
  git('init');
  git('add', 'apps/identity-api/go.mod');
  git('-c', 'user.name=Acceptance Test', '-c', 'user.email=fixture@example.test', 'commit', '--no-gpg-sign', '-m', 'Fixture');
  for (const path of roots) {
    const file = resolve(root, path, 'nested', 'generated.txt');
    await mkdir(dirname(file), { recursive: true });
    await writeFile(file, path);
  }
  const expected = await acceptanceIdentity({ root, env });
  await assert.rejects(exportAcceptanceInputs(resolve(root, 'inputs'), { root, env }), /outside the checkout/);
  await exportAcceptanceInputs(inputs, { root, env });
  await verifyAcceptanceInputs(inputs, { root, env });
  const workspaceFile = resolve(root, roots[0], 'nested/generated.txt');
  await writeFile(workspaceFile, 'nonreproducible generation');
  await assert.rejects(verifyAcceptanceInputs(inputs, { root, env }), /identity mismatch/);
  for (const path of roots) await rm(resolve(root, path), { recursive: true });

  const restore = (path = inputs, attempt = env) => verifyAcceptanceInputs(path, { root, env: attempt, restore: true });
  await assert.rejects(restore(resolve(directory, 'missing')), { code: 'ENOENT' });
  await assert.rejects(restore(inputs, { ...env, GITHUB_RUN_ID: '456' }), /workflow attempt/);
  await assert.rejects(restore(inputs, { ...env, GITHUB_RUN_ATTEMPT: '3' }), /workflow attempt/);
  const manifest = await readReport(manifestPath);
  for (const change of [(value) => value.schema = 2, (value) => value.identity.revision = 'd'.repeat(40),
    (value) => value.identity.source = 'd'.repeat(64), (value) => value.identity.generated[roots[0]].files = 2,
    (value) => value.identity.generated[roots[1]].sha256 = 'd'.repeat(64),
    (value) => value.identity.generated['../outside'] = value.identity.generated[roots[0]]]) {
    const invalid = structuredClone(manifest);
    change(invalid);
    await writeFile(manifestPath, JSON.stringify(invalid));
    await assert.rejects(restore());
  }
  await writeFile(manifestPath, JSON.stringify(manifest));
  const extra = resolve(inputs, 'extra');
  await writeFile(extra, 'unexpected top-level file');
  await assert.rejects(restore(), /inventory/);
  await rm(extra);
  const bundleFile = resolve(inputs, 'db/nested/generated.txt');
  await rm(bundleFile);
  await assert.rejects(restore(), /empty directories/);
  await symlink(manifestPath, bundleFile, 'file');
  await assert.rejects(restore(), /directories and regular files/);
  await rm(bundleFile);
  await writeFile(bundleFile, 'changed');
  await assert.rejects(restore(), /payload/);
  await writeFile(bundleFile, roots[0]);
  const unexpected = resolve(inputs, 'schema-go/unexpected.txt');
  await writeFile(unexpected, 'extra generated file');
  await assert.rejects(restore(), /payload/);
  await rm(unexpected);
  const occupied = resolve(root, roots[2]);
  await mkdir(occupied, { recursive: true });
  await assert.rejects(restore(), /destination/);
  await rm(occupied, { recursive: true });
  await rm(dirname(occupied), { recursive: true });
  await symlink(inputs, dirname(occupied), 'dir');
  await assert.rejects(restore(), /destination/);
  await rm(dirname(occupied));
  await assert.rejects(lstat(resolve(root, roots[0])), { code: 'ENOENT' });
  await restore();
  assert.deepEqual(await acceptanceIdentity({ root, env }), expected);
});

test('workflow shares only verified current-attempt inputs and caches both Go modules', async () => {
  const { jobs, permissions } = parse(await readFile(new URL('../workflows/identity-api.yml', import.meta.url), 'utf8'));
  const name = 'acceptance-inputs-${{ github.run_id }}-${{ github.run_attempt }}';
  const path = '${{ runner.temp }}/acceptance-inputs';
  const producer = jobs['acceptance-inputs'];
  assert.deepEqual(permissions, { contents: 'read', actions: 'read' });
  assert.equal(producer.permissions, undefined);
  assert.equal(producer.needs, undefined);
  assert.equal(producer.steps[0].with['persist-credentials'], false);
  const generate = producer.steps.find((step) => step.run?.includes('export-inputs')).run;
  assert.match(generate, /generate_inputs\n[^\n]* export-inputs [^\n]+\nrm -rf -- [^\n]+\ngenerate_inputs\n[^\n]* compare-inputs /);
  for (const target of ['schemas:generate', 'identity-api:sqlc-generate']) assert(generate.includes(`nx run ${target} --skipNxCache`));
  const upload = producer.steps.at(-1);
  assert.match(upload.uses, /^actions\/upload-artifact@[a-f0-9]{40}$/);
  assert.equal(upload.with.name, name);
  assert.equal(upload.with.path, `${path}/`);
  assert.equal(upload.with['if-no-files-found'], 'error');
  for (const job of Object.values(jobs)) for (const step of job.steps) {
    if (step.uses?.startsWith('actions/setup-go@') && step.with?.cache !== false) {
      assert.deepEqual(step.with['cache-dependency-path']?.trim().split('\n'), ['apps/identity-api/go.sum', 'libs/schemas/go.sum']);
    }
  }
  for (const [consumer, cell, command] of [['integration-cell', null, '--integration-target='],
    ['race-cell', null, '--integration-race-package='],
    ['geography-browser', null, 'nx run web:test-geography-browser --skipNxCache'],
    ['security-race', 'race-cell', ' aggregate race '], ['security-db', 'integration-cell', ' aggregate integration ']]) {
    const job = jobs[consumer];
    assert.deepEqual(job.needs, cell ? [cell, 'acceptance-inputs'] : ['acceptance-inputs']);
    const download = job.steps.findIndex((step) => step.with?.name === name);
    assert(download > 0);
    assert.match(job.steps[download].uses, /^actions\/download-artifact@[a-f0-9]{40}$/);
    assert.deepEqual(job.steps[download].with, { name, path, 'digest-mismatch': 'error' });
    const verify = job.steps.findIndex((step) => step.run?.includes(' restore-inputs '));
    const execute = job.steps.findIndex((step) => step.run?.includes(command));
    assert(download < verify && verify < execute);
    for (const step of [job.steps[download], job.steps[verify], job.steps[execute]]) {
      assert.equal(step.if, undefined);
      assert.equal(step['continue-on-error'], undefined);
    }
    const runs = job.steps.map((step) => step.run).join('\n');
    assert.doesNotMatch(runs, /schemas:generate|sqlc-generate/);
    if (cell || consumer === 'race-cell') assert.doesNotMatch(runs, /npm /);
    const node = job.steps.find((step) => step.uses?.startsWith('actions/setup-node@'));
    assert.equal(node.with['package-manager-cache'], false);
    if (cell) {
      assert.equal(job.if, 'always()');
      assert.match(job.steps[verify].run, /needs\.acceptance-inputs\.result.*= success/);
      assert(job.steps[verify].run.includes(`needs.${cell}.result`));
      assert(!job.steps.some((step) => step.uses?.startsWith('actions/setup-go@')));
    } else if (consumer === 'integration-cell') {
      assert.match(job.steps[execute].run, /^npm exec -- nx exec -p schemas -- node "\$GITHUB_WORKSPACE\/\.github\/scripts\/portal-harness\.mjs" --integration-target=/);
    } else if (consumer === 'race-cell') {
      assert.match(job.steps[execute].run, /^node \.github\/scripts\/portal-harness\.mjs --integration-race-package=/);
    }
  }
  const registration = jobs['registration-browser'];
  assert.deepEqual(registration.needs, ['quality', 'acceptance-inputs']);
  assert(!registration.steps.some((step) => step.uses?.startsWith('actions/setup-go@')));
  const registrationDownload = registration.steps.findIndex((step) => step.with?.name === name);
  const registrationVerify = registration.steps.findIndex((step) => step.run?.includes(' restore-inputs '));
  const registrationRun = registration.steps.findIndex((step) => step.run?.includes('nx run web:test-registration-browser --skipNxCache'));
  assert(registrationDownload > 0 && registrationDownload < registrationVerify && registrationVerify < registrationRun);
  assert.deepEqual(registration.steps[registrationDownload].with, { name, path, 'digest-mismatch': 'error' });
  assert.equal(registration.steps[registrationDownload].if, undefined);
  assert.doesNotMatch(registration.steps.map((step) => step.run ?? '').join('\n'), /schemas:generate|sqlc-generate/);
  for (const id of ['integration-cell', 'geography-browser']) {
    const runs = jobs[id].steps.map((step) => step.run ?? '').join('\n');
    assert.match(runs, /postgresql-client-16/);
  }
  const qualityRuns = jobs.quality.steps.map((step) => step.run ?? '').join('\n');
  for (const target of ['schemas:generate', 'identity-api:sqlc-generate']) assert(qualityRuns.includes(`nx run ${target} --skipNxCache`));
});

test('local partial cells cannot certify an aggregate without a shared explicit run identity', () => {
  const cells = reports('integration');
  const local = { ...identity, runId: 'local' };
  for (const cell of cells) cell.identity = local;
  assert.throws(() => aggregateReports(cells, 'integration', local), /ACCEPTANCE_RUN_ID/);
});

test('passing process and one skip or absent package evidence cannot certify a race', () => {
  const result = reports('race')[0].results[0];
  assertExecutedEvidence(result, ['internal/recovery']);
  assert.throws(() => assertExecutedEvidence({ ...result, skipped: 1 }, ['internal/recovery']));
  assert.throws(() => assertExecutedEvidence({ ...result, packageEvidence: [] }, ['internal/recovery']));
});

test('registration report binds the exact publication image and source generation', () => {
  const imageId = `sha256:${'d'.repeat(64)}`;
  const manifest = { imageId, identity };
  const report = registrationReport(imageId);
  assertRegistrationReport(report, manifest);
  for (const change of [{ apiImageId: `sha256:${'e'.repeat(64)}` }, { scope: 'partial' }, { status: 'failed' }, { cleanup: { completed: false } }, { skipped: 1 }, { failed: 1 }, { tests: 0 }, { checks: [] }, { identity: { ...identity, source: 'f'.repeat(64) } }]) assert.throws(() => assertRegistrationReport({ ...report, ...change }, manifest));
});

function registrationReport(imageId = `sha256:${'d'.repeat(64)}`) {
  return { schema: 2, kind: 'registration-browser', scope: 'full', status: 'passed', identity, apiImageId: imageId,
    cleanup: { completed: true }, exit: 0, failed: 0, skipped: 0, tests: registrationChecks.length, checks: [...registrationChecks],
    localeEvidence: registrationLocales.map((locale) => ({ locale, journeys: [...registrationJourneys], checks: [...registrationLocaleChecks],
      providers: { mail: 8, sms: 5, auth: locale === 'en' ? 1 : 0, violations: 0 }, sessions: 4 })),
    providers: { mail: 16, sms: 10, auth: 1, violations: 0 } };
}

function adminLocaleReport(locale, worktree = adminWorktree()) {
  return {
    directory: locale,
    report: {
      schemaVersion: 1, locale, status: 'passed', exitStatus: 0, assertions: 'passed', teardown: 'completed', worktreeMatchesAtFinish: true,
      checks: ['controlled assertion'], layouts: 70, worktree,
      invocation: { environment: { ADMIN_BROWSER_LOCALE: locale, ADMIN_BROWSER_ARTIFACT_DIR: `/tmp/admin-browser-evidence/${locale}` } },
    },
  };
}

function adminWorktree() {
  return {
    root: '/workspace', head: 'a'.repeat(40), dirty: false,
    statusSHA256: '1'.repeat(64), stagedDiffSHA256: '2'.repeat(64),
    unstagedDiffSHA256: '3'.repeat(64), untrackedSHA256: '4'.repeat(64),
  };
}

test('admin browser inventory accepts only both locales with the same checks, layouts and worktree', () => {
  assert.deepEqual(adminLocales, ['en', 'fa-IR']);
  const found = adminLocales.map((locale) => adminLocaleReport(locale));
  const aggregate = assertAdminBrowserInventory(found);
  assert.deepEqual(aggregate.locales, ['en', 'fa-IR']);
  assert.equal(aggregate.checks, 1);
  assert.equal(aggregate.layouts, 70);
  assert.equal(aggregate.worktree.head, 'a'.repeat(40));
  assert.equal(aggregate.worktree.root, undefined);
  for (const mutate of [
    (value) => { value.pop(); },
    (value) => { value.push(adminLocaleReport('en')); },
    (value) => { value[1].directory = 'en'; },
    (value) => { value[1].report.locale = 'fa'; },
    (value) => { value[1].report.status = 'failed'; },
    (value) => { value[1].report.teardown = 'failed'; },
    (value) => { value[1].report.exitStatus = 1; },
    (value) => { value[1].report.checks.push('extra'); },
    (value) => { value[1].report.layouts = 69; },
    (value) => { value[1].report.worktree = { ...value[1].report.worktree, head: 'b'.repeat(40) }; },
    (value) => { value[1].report.invocation.environment.ADMIN_BROWSER_LOCALE = 'en'; },
    (value) => { value[0].report.checks = []; },
    (value) => { value[0].report.worktree.head = 'zz'; },
  ]) {
    const copy = structuredClone(found);
    mutate(copy);
    assert.throws(() => assertAdminBrowserInventory(copy));
  }
});

test('verify-admin-browser reads one evidence file from each locale directory', async () => {
  const directory = await mkdtemp(resolve(tmpdir(), 'admin-inventory-'));
  const output = resolve(directory, 'aggregate.json');
  const script = fileURLToPath(new URL('./acceptance-report.mjs', import.meta.url));
  try {
    for (const locale of adminLocales) {
      await mkdir(resolve(directory, locale, 'captures'), { recursive: true });
      await writeFile(resolve(directory, locale, 'admin-evidence.json'), JSON.stringify(adminLocaleReport(locale).report));
      await writeFile(resolve(directory, locale, 'captures', 'masked.png'), 'png');
    }
    execFileSync(process.execPath, [script, 'verify-admin-browser', directory, output], { stdio: 'pipe' });
    assert.deepEqual(JSON.parse(await readFile(output, 'utf8')).locales, ['en', 'fa-IR']);
    await writeFile(resolve(directory, 'en', 'admin-evidence.json'), JSON.stringify({ ...adminLocaleReport('en').report, status: 'failed' }));
    assert.throws(() => execFileSync(process.execPath, [script, 'verify-admin-browser', directory, output], { stdio: 'pipe' }));
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('bilingual registration evidence requires every isolated locale journey and measured provider deltas', () => {
  const report = registrationReport();
  const manifest = { imageId: report.apiImageId, identity };
  // A reused authenticated SMTP connection need not authenticate again in a new
  // locale. Report observed AUTH counts, not an invented authentication per send.
  assertRegistrationReport(report, manifest);
  for (const mutate of [
    (value) => { value.schema = 1; },
    (value) => { delete value.localeEvidence; },
    (value) => { value.localeEvidence.pop(); },
    (value) => { value.localeEvidence[1].locale = 'en'; },
    (value) => { value.localeEvidence[1].locale = 'ar'; },
    (value) => { value.localeEvidence[1].journeys.pop(); },
    (value) => { value.localeEvidence[1].journeys[0] = 'mobile-dark'; },
    (value) => { value.localeEvidence[1].checks.pop(); },
    (value) => { value.localeEvidence[1].checks[0] = 'unit-tests-passed'; },
    (value) => { value.localeEvidence[1].sessions = 3; },
    (value) => { value.localeEvidence[1].providers.mail = 7; },
    (value) => { value.localeEvidence[1].providers.sms = 6; },
    (value) => { value.localeEvidence[1].providers.auth = -1; },
    (value) => { value.localeEvidence[1].providers.violations = 1; },
    (value) => { value.localeEvidence[1].providers.email = 'private@example.test'; },
    (value) => { value.localeEvidence[1].private = 'opaque-proof'; },
    (value) => { value.private = 'opaque-proof'; },
    (value) => { value.providers.sms = 9; },
    (value) => { value.localeEvidence[0].providers.auth = 0; value.providers.auth = 0; },
    (value) => { value.tests++; },
    (value) => { value.checks.pop(); },
  ]) {
    const invalid = structuredClone(report);
    mutate(invalid);
    assert.throws(() => assertRegistrationReport(invalid, manifest));
  }
});

test('acceptance API export/load binds exact checksum, source and generation on nonrelease runs too', async () => {
  await mkdir(resolve(tmpdir(), 'kilo'), { recursive: true });
  const directory = await mkdtemp(resolve(tmpdir(), 'kilo', 'acceptance-api-test-'));
  const imageId = `sha256:${'d'.repeat(64)}`;
  const calls = [];
  const run = async (command, args) => {
    assert.equal(command, 'docker'); calls.push(args);
    if (args[1] === 'save') { await writeFile(args[3], 'owned-image-archive'); return ''; }
    if (args[1] === 'load') return '';
    assert.equal(args[1], 'inspect');
    return JSON.stringify([{ Id: imageId, Os: 'linux', Architecture: 'amd64', Config: { Labels: { 'org.opencontainers.image.revision': identity.revision } } }]);
  };
  try {
    const options = { identify: async () => identity, run };
    const manifest = await exportAcceptanceImage('identity-api:owned', directory, options);
    assert.equal(manifest.imageId, imageId);
    assert.deepEqual((await readReport(resolve(directory, 'acceptance-api.json'))).identity, identity);
    assert.equal((await loadAcceptanceImage(directory, options)).imageId, imageId);
    assert.deepEqual(calls.at(-1), ['image', 'inspect', imageId]);
    calls.length = 0;
    await writeFile(resolve(directory, 'acceptance-api.tar'), 'tampered-image');
    await assert.rejects(loadAcceptanceImage(directory, options), /checksum mismatch/);
    assert.equal(calls.length, 0, 'A checksum failure must never load an image');
    await writeFile(resolve(directory, 'acceptance-api.tar'), 'owned-image-archive');
    await assert.rejects(loadAcceptanceImage(directory, { ...options, identify: async () => ({ ...identity, source: 'e'.repeat(64) }) }), /identity mismatch/);
    assert.equal(calls.length, 0, 'A source/generation failure must never load an image');
  } finally { await rm(directory, { recursive: true, force: true }); }
});
