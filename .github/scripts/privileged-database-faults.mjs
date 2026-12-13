import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { acceptanceLifecycle, startPortalServices } from './portal-harness.mjs';

const require = createRequire(import.meta.url);
assert.equal(process.platform, 'linux', 'The owned Unix-socket fault fixture requires Linux');
const lifecycle = acceptanceLifecycle({ timeout: 360_000, reserve: 30_000 });
const directory = await mkdtemp(join(tmpdir(), 'identity-privileged-faults-'));
const socketPath = join(directory, 'faults.sock');
const stages = new Set();
let services;
let test;

const controller = createServer((connection) => {
  connection.setEncoding('utf8');
  connection.setTimeout(20_000, () => connection.destroy());
  let wire = '';
  connection.on('error', () => connection.destroy());
  connection.on('data', (part) => {
    wire += part;
    if (wire.length > 1024) {
      connection.destroy();
      return;
    }
    if (!wire.endsWith('\n')) return;
    connection.pause();
    try {
      const action = JSON.parse(wire);
      switch (action.stage) {
        case 'cache-foreign':
          services.sqlControl.setCache('forged', action.cookie, action.account, action.session);
          break;
        case 'cache-down':
          services.sqlControl.setCache('down');
          break;
        case 'cache-up':
          services.sqlControl.setCache('up');
          break;
        case 'database-down':
          services.sqlControl.setDatabase(false);
          break;
        case 'database-up':
          services.sqlControl.setDatabase(true);
          break;
        default:
          throw new Error('Unknown disposable fault');
      }
      stages.add(action.stage);
      connection.end('ok\n');
    } catch {
      connection.end('failed\n');
    }
  });
});

function signalOwnedTest(signal) {
  if (!test?.pid || test.exitCode !== null || test.signalCode) return;
  try {
    process.kill(-test.pid, signal);
  } catch (error) {
    if (error.code !== 'ESRCH') throw error;
  }
}

try {
  services = await startPortalServices({ lifecycle, sqlSessions: true });
  controller.listen(socketPath);
  await once(controller, 'listening');
  const workspace = resolve(import.meta.dirname, '../..');
  test = spawn(
    process.execPath,
    [
      require.resolve('nx/bin/nx.js'),
      'exec',
      '-p',
      'identity-api',
      '--',
      'go',
      '-C',
      resolve(workspace, 'apps/identity-api'),
      'test',
      '-race',
      '-tags=integration',
      '-count=1',
      '-run=^TestWitnessedEnrollmentAndInitialRoleAdmission$',
      './internal/privileged',
    ],
    {
      cwd: workspace,
      env: { ...process.env, ...services.environment, T17A_ACCEPTANCE_FAULT_SOCKET: socketPath },
      stdio: 'inherit',
      detached: true,
    }
  );
  lifecycle.signal.addEventListener('abort', () => signalOwnedTest('SIGTERM'), { once: true });
  const [code, signal] = await once(test, 'exit');
  assert.equal(signal, null, 'Disposable fault test ended on a signal');
  assert.equal(code, 0, 'Disposable fault test failed');
  assert.deepEqual([...stages].sort(), [
    'cache-down',
    'cache-foreign',
    'cache-up',
    'database-down',
    'database-up',
  ]);
  console.log(
    JSON.stringify({ scope: 't17a', databaseAndCacheFaults: [...stages], status: 'passed' })
  );
} finally {
  lifecycle.beginTeardown();
  try {
    if (test?.pid && test.exitCode === null && !test.signalCode) {
      const done = once(test, 'exit');
      signalOwnedTest('SIGTERM');
      await Promise.race([done, delay(5_000, undefined, { ref: false })]);
      if (test.exitCode === null && !test.signalCode) {
        signalOwnedTest('SIGKILL');
        await Promise.race([done, delay(5_000, undefined, { ref: false })]);
      }
      assert(test.exitCode !== null || test.signalCode, 'Owned test process did not stop');
    }
    if (controller.listening) {
      controller.close();
      await once(controller, 'close');
    }
    if (services) await services.close();
  } finally {
    await rm(directory, { recursive: true, force: true });
    lifecycle.release();
  }
  if (services) console.log(JSON.stringify({ scope: 't17a', teardown: 'completed' }));
}
