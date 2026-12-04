import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { acceptanceIdentity, assertIdentity } from './acceptance-report.mjs';
import { acceptanceLifecycle, startPortalServices } from './portal-harness.mjs';

const lifecycle = acceptanceLifecycle();
const before = await acceptanceIdentity();
const owned = await startPortalServices({ lifecycle, contactFaults: true });
const token = randomBytes(32).toString('base64url');
const completed = [];
const plan = ['flush', 'corrupt', 'evict', 'restart', 'partition', 'failover', 'database-down', 'database-up'];
let running = false;
const control = createServer(async (req, res) => {
  const action = plan[completed.length];
  if (running || !action || req.method !== 'POST' || req.url !== `/${action}` || req.headers.authorization !== `Bearer ${token}`) {
    res.writeHead(404).end();
    return;
  }
  running = true;
  try {
    await owned.faultControl(action);
    completed.push(action);
    res.writeHead(204).end();
  } catch (err) {
    console.error(`Run-owned fault action failed: ${action}: ${err.message}`);
    res.writeHead(503).end();
  } finally {
    running = false;
  }
});
const outcomes = { pass: 0, fail: 0, skip: 0 };
let cleanup;
try {
  control.listen(0, '127.0.0.1');
  await once(control, 'listening');
  const backend = fileURLToPath(new URL('../../apps/identity-api/', import.meta.url));
  const args = ['-C', backend, 'test', '-race', '-count=1', '-tags=integration,t19a_faults', '-timeout=4m', '-json', '-run', '^TestT19AFaultsAcrossHTTPReplicas$', './internal/server'];
  const processUnderTest = spawn('go', args, { env: { ...process.env, ...owned.environment, CGO_ENABLED: '1',
    REQUIRE_PORTAL_INTEGRATION: '1', REQUIRE_SMS_INTEGRATION: '1', REQUIRE_REGISTRATION_INTEGRATION: '1',
    T19A_FAULT_CONTROL: `http://127.0.0.1:${control.address().port}`, T19A_FAULT_TOKEN: token,
  }, stdio: ['ignore', 'pipe', 'inherit'] });
  const finished = once(processUnderTest, 'close');
  const output = createInterface({ input: processUnderTest.stdout });
  for await (const line of output) {
    const event = JSON.parse(line);
    if (event.Test && Object.hasOwn(outcomes, event.Action)) outcomes[event.Action] += 1;
    if (event.Output) process.stdout.write(event.Output);
  }
  assert.equal((await finished)[0], 0, 'Disposable fault test failed');
  assert.deepEqual(outcomes, { pass: 1, fail: 0, skip: 0 });
  assert.deepEqual(completed, plan, 'Incomplete Redis and SQL fault inventory');
} finally {
  lifecycle.beginTeardown();
  try {
    if (control.listening) await new Promise((resolve) => control.close(resolve));
    cleanup = await owned.close();
    assert(cleanup.completed, 'Disposable fault teardown incomplete');
  } finally {
    lifecycle.release();
  }
}
assertIdentity(await acceptanceIdentity(), before);
console.log(JSON.stringify({ identity: before, outcomes, faults: completed, cleanup }));
