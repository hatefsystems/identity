import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { acceptanceIdentity, assertIdentity } from './acceptance-report.mjs';
import { acceptanceLifecycle, probeRaceToolchain, startPortalServices } from './portal-harness.mjs';

// These HTTP tests cross package boundaries not covered by the hosted
// package-by-package integration race inventory. Never use inherited stores.
const before = await acceptanceIdentity();
const lifecycle = acceptanceLifecycle();
const toolchain = await probeRaceToolchain(lifecycle);
const owned = await startPortalServices({ lifecycle });
const outcomes = { pass: 0, fail: 0, skip: 0 };
const tests = new Set();
const expected = [
  'TestT22APasswordActionsIntegration', 'TestT22AGrantBindingsAndReplicaRaceIntegration',
  'TestT22ARevocationAfterAdmissionIntegration', 'TestT22AExpiryDuringCredentialAndIntentWaitIntegration',
  'TestT22AIntentRollbackIntegration', 'TestT22AUnknownCommitIntegration',
  'TestT22AWebAuthnStepUpIntegration', 'TestT22AOpposingActorTargetOrder', 'TestT22ASQLPasswordChangeProofIntegration',
  'TestT22AMaintenanceConsumersIntegration', 'TestT22AMaintenanceRevocationIntegration',
  'TestT22AMaintenanceCompletionRevocationIntegration', 'TestT22AMaintenanceUnknownCommitIntegration',
  'TestT22APendingStartReplicaRaceIntegration', 'TestT22AMaintenanceCompletionExpiryIntegration',
  'TestT22AEarningUnknownCommitIntegration', 'TestT22AWebAuthnEarningLockIntegration', 'TestT22AScopedProofRevocationIntegration',
  'TestT22ATOTPEarningLockIntegration',
  'TestT22AUVPasswordActionsIntegration',
  'TestT24SQLHashTimeAuthorityIntegration', 'TestT24PasswordSavedCodeLifecycleIntegration',
  'TestT25FirstEnrollmentIntegration', 'TestT25FirstDecisionIntegration', 'TestT25FirstSlotIntegration',
  'TestT27ContactTransitionsIntegration',
  'TestT27ContentionWritersIntegration',
  'TestT27ContentionDependenciesIntegration',
  'TestT27OwnershipDecisionRollbackIntegration',
  'TestT27RemovalNoticeRollbackIntegration',
  'TestT27ScopedAuthorityAndAmbiguousSubmissionIntegration',
  'TestT27SupersessionIntegration',
  'TestT27ALastContactIntegration',
  'TestT27AWaitAndReAddIntegration',
  'TestT27AReverificationIntegration',
  'TestT27ASavedCodeFencesIntegration',
];
async function runDecisions(selector) {
  const backend = fileURLToPath(new URL('../../apps/identity-api/', import.meta.url));
  const args = ['-C', backend, 'test', '-json', '-race', '-tags=integration', '-count=1', '-timeout=6m',
    '-run',
    selector,
    './internal/server',
  ];
  const child = spawn('go', args, {
    env: {
      PATH: process.env.PATH, HOME: process.env.HOME, GOTOOLCHAIN: 'local', CGO_ENABLED: '1',
      APP_ENV: 'test', REQUIRE_PORTAL_INTEGRATION: '1', ...owned.environment,
    },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  const finished = once(child, 'close');
  for await (const line of createInterface({ input: child.stdout })) {
    const event = JSON.parse(line);
    if (event.Test && Object.hasOwn(outcomes, event.Action)) {
      outcomes[event.Action]++;
      if (!event.Test.includes('/')) tests.add(event.Test);
    }
    if (event.Output) process.stdout.write(event.Output);
  }
  assert.equal((await finished)[0], 0);
}

let cleanup;
try {
  // The combined race suite exceeded six minutes locally. Keep the original
  // group and its deadline intact, and serialize the contact group on the same services.
  await runDecisions(
    '^Test(T22A|T25|T24SQLHashTimeAuthorityIntegration$|T24PasswordSavedCodeLifecycleIntegration$)'
  );
  await runDecisions('^TestT27');
  assert.equal(outcomes.skip, 0);
  assert.equal(outcomes.fail, 0);
  assert.deepEqual([...tests].sort(), [...expected].sort(), 'Incomplete T22A race inventory');
  assert(outcomes.pass >= expected.length, 'Missing T22A race results');
} finally {
  lifecycle.beginTeardown();
  try {
    cleanup = await owned.close();
    assert(cleanup.completed, 'Incomplete T22A teardown');
  } finally {
    lifecycle.release();
  }
}
assertIdentity(await acceptanceIdentity(), before);
console.log(JSON.stringify({ identity: before, toolchain, outcomes, tests: [...tests], cleanup }));
// The preceding SQL browser step creates this directory for the existing upload.
const evidenceDir = process.env.PORTAL_BROWSER_ARTIFACT_DIR ||
  (process.env.GITHUB_ACTIONS === 'true' && process.env.RUNNER_TEMP
    ? resolve(process.env.RUNNER_TEMP, 'portal-browser-evidence')
    : undefined);
if (evidenceDir) {
  await writeFile(resolve(evidenceDir, 'sql-action-decisions.json'),
    JSON.stringify({ identity: before, outcomes, tests: [...tests], teardown: cleanup.completed }));
}
