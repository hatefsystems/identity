import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import {
  access,
  copyFile,
  cp,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  writeFile,
} from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import { createServer as httpsServer } from 'node:https';
import { createServer as tcpServer } from 'node:net';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { startMailSink } from './portal-mail-sink.mjs';
import { startSMSIRSink } from './portal-sms-sink.mjs';
import { createFixtureTLS } from './provider-fixture-contract.mjs';
import { acceptanceIdentity, assertExecutedEvidence, assertIdentity, assertRaceToolchain, identityGoModule, integrationPackages, integrationTargets, racePackages, raceToolchainProfile } from './acceptance-report.mjs';
export { integrationTargets, racePackages } from './acceptance-report.mjs';

const workspace = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const backend = resolve(workspace, 'apps/identity-api');
const canonicalUUID = (value) => typeof value === 'string' &&
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value) &&
  value !== '00000000-0000-0000-0000-000000000000';

export function legalIdempotencyKey(path, method, value) {
  if (value === undefined) return;
  assert(method === 'POST' && ['/api/v1/admin/legal-holds', '/api/v1/admin/preservation-requests'].includes(path) &&
    canonicalUUID(value), 'Invalid scoped legal operation key');
  return value;
}

export function firstPasskeyActionProof(path, method, value) {
  if (value === undefined) return;
  assert(method === 'POST' && path === '/api/v1/auth/webauthn/register/generate-options' &&
    typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value) &&
    Buffer.from(value, 'base64url').toString('base64url') === value, 'Invalid scoped first-passkey proof');
  return value;
}

export function maintenanceActionProof(path, method, value) {
  if (value === undefined) return;
  if (path === '/api/v1/auth/webauthn/register/generate-options') return firstPasskeyActionProof(path, method, value);
  const allowed = (method === 'PUT' && path === '/api/v1/users/me/password') ||
    (method === 'POST' && ['/api/v1/auth/mfa/generate', '/api/v1/users/me/email/send-code', '/api/v1/users/me/phone/send-code'].includes(path)) ||
    (method === 'DELETE' && ['/api/v1/users/me/email', '/api/v1/users/me/phone'].includes(path));
  assert(allowed && typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value) && Buffer.from(value, 'base64url').toString('base64url') === value, 'Invalid scoped maintenance proof');
  return value;
}

export function legalReferenceRequest(request, secret, harness) {
  try {
    const url = new URL(request.url());
    if (url.origin !== harness.origin || url.hash || request.isNavigationRequest?.() || !canonicalUUID(secret)) return false;
    if (request.method() === 'DELETE' && harness.legalReferences?.holds.has(secret))
      return url.pathname === `/api/v1/admin/legal-holds/${secret}` && !url.href.includes('?');
    if (request.method() !== 'GET' || url.pathname !== '/api/v1/admin/legal-holds' ||
        !harness.legalReferences?.accounts.has(secret)) return false;
    if (url.searchParams.get('account_ref') !== secret) return false;
    // Only the explicitly typed filter may carry a reference. Never generalize
    // the exception to other queries, document navigation, or diagnostic paths.
    const seen = new Set();
    for (const [key, value] of url.searchParams) {
      if (seen.has(key) || !['account_ref', 'status', 'limit', 'offset'].includes(key)) return false;
      seen.add(key);
      if (key !== 'account_ref' && value.includes(secret)) return false;
      if (key === 'status' && !['active', 'released', 'all'].includes(value)) return false;
      if ((key === 'limit' || key === 'offset') && (!/^(0|[1-9][0-9]*)$/.test(value) ||
          Number(value) > 2147483647 || (key === 'limit' && value === '0'))) return false;
    }
    decodeURIComponent(url.search);
    return true;
  } catch { return false; }
}

export function legalCoordinateRequest(request, value, harness) {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,18})$/.test(value) ||
      BigInt(value) > 9223372036854775807n || !harness.legalSecrets?.has(value) ||
      request.method() !== 'GET' || request.isNavigationRequest?.() !== false) return false;
  try {
    const url = new URL(request.url());
    if (url.origin !== harness.origin || url.username || url.password || url.hash) return false;
    const logs = url.pathname === '/api/v1/admin/audit-logs';
    if (!logs && !['/api/v1/admin/audit-logs/verify', '/api/v1/admin/ledger/verify'].includes(url.pathname)) return false;
    const coordinates = logs ? ['before_seq'] : ['after_seq', 'through_seq'];
    const keys = logs ? ['before_seq', 'start_time', 'end_time', 'event_type', 'limit']
      : ['after_seq', 'through_seq', 'predecessor_hash', 'limit'];
    let matched = false;
    for (const [key, item] of url.searchParams) {
      if (!keys.includes(key) || url.searchParams.getAll(key).length !== 1 || key.includes(value)) return false;
      if (item.includes(value)) {
        if (!coordinates.includes(key) || item !== value) return false;
        matched = true;
      }
    }
    decodeURIComponent(url.search);
    return matched;
  } catch { return false; }
}

export function portalResponseBudget(path, method) {
  return (method === 'GET' && ['/api/v1/admin/audit-logs', '/api/v1/admin/legal-holds'].includes(path)) ||
    (method === 'POST' && path === '/api/v1/admin/legal-inquiry/lookup') ? 4 * 1024 * 1024 : 256 * 1024;
}

export function capturePortalJSON(response, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let failed = false;
    const fail = () => {
      failed = true;
      chunks.length = 0;
      reject(new Error('Bounded upstream response capture failed'));
    };
    const declared = response.headers['content-length'];
    if (declared !== undefined && (!/^\d+$/.test(declared) || BigInt(declared) > BigInt(limit))) fail();
    response.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) fail();
      if (!failed) chunks.push(chunk);
    });
    response.once('error', fail);
    response.once('aborted', fail);
    response.once('end', () => {
      if (failed) return;
      try {
        assert(/^application\/json\b/i.test(response.headers['content-type'] || ''));
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch { fail(); }
      finally { chunks.length = 0; }
    });
  });
}

export function lookupProbeFixture(result) {
  assert(!result.error && result.status === 0 && typeof result.stdout === 'string' &&
    Buffer.byteLength(result.stdout) <= 64 * 1024, 'Real signer lookup probe failed; private diagnostics suppressed');
  const matches = [...result.stdout.matchAll(/^ADMIN_LOOKUP_FIXTURE_ID=([^\r\n]+)\r?$/gm)];
  assert(matches.length === 1 && canonicalUUID(matches[0][1]), 'Real signer lookup probe returned no unique canonical fixture');
  return matches[0][1];
}

export function portalRoute(path) {
  // Never echo arbitrary paths: identifiers can also occupy an unknown route,
  // and query/fragment values may contain emails, narratives, or credentials.
  if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//')) return '[redacted-route]';
  const pathname = path.split(/[?#]/, 1)[0];
  for (const [pattern, template] of [
    [/^\/api\/v1\/auth\/webauthn\/keys\/[^/]+$/, '/api/v1/auth/webauthn/keys/{id}'],
    [/^\/api\/v1\/users\/me\/sessions\/[^/]+$/, '/api/v1/users/me/sessions/{id}'],
    [/^\/api\/v1\/admin\/users\/[^/]+\/status\/?$/, '/api/v1/admin/users/{id}/status'],
    [/^\/api\/v1\/admin\/users\/(?!lookup\/?$)[^/]+\/?$/, '/api/v1/admin/users/{id}'],
    [/^\/api\/v1\/admin\/legal-holds\/[^/]+\/?$/, '/api/v1/admin/legal-holds/{hold_id}'],
    [/^\/admin\/users\/[^/]+\/?$/, '/admin/users/{id}'],
  ]) {
    if (pattern.test(pathname)) return template;
  }
  if (/^\/api\/v1\/(?:admin\/(?:capabilities|users(?:\/lookup)?|audit-logs(?:\/verify)?|ledger\/verify|legal-holds|preservation-requests|legal-inquiry\/lookup)|users\/me(?:\/(?:sessions|profile|private-data|username|deletion|contacts|password|(?:email|phone)(?:\/(?:send-code|verify))?))?|auth\/(?:login(?:\/(?:code\/(?:request|verify)|mfa))?|logout|session|stepup\/(?:challenge|verify)|action-proofs\/(?:first-passkey|password-change|mfa-enrollment|contact-change|contact-removal|account-deletion)\/(?:challenge|verify)|webauthn\/(?:keys|(?:login|register)\/(?:generate-options|verify))|mfa(?:\/(?:generate|verify|totp\/(?:setup|enable|disable)))?|recovery-codes\/(?:generate|status|verify)|deletion\/reclaim(?:\/options)?))\/?$/.test(pathname) ||
      /^\/(?:admin(?:\/(?:users|audit-logs|integrity|legal))?|dashboard(?:\/(?:profile|security|sessions|privacy))?|login(?:\/webauthn)?|recover-account)$/.test(pathname)) return pathname;
  if (/^\/api\/v1\/auth\/privileged\/(?:session|(?:login|reauthentication|action-proof)\/(?:options|verify))$/.test(pathname)) return pathname;
  return '[redacted-route]';
}

export function replicaFor(path, sequence) {
  // Explicitly cross processes for portal and anonymous recovery ceremonies, including
  // nonce retries. Round-robin alone could put every successful retry on B.
  if (path === '/api/v1/auth/deletion/reclaim/options') return 0;
  if (path === '/api/v1/auth/deletion/reclaim' || path === '/api/v1/auth/deletion/reclaim/') return 1;
  if (path.startsWith('/api/v1/auth/privileged/') && path.endsWith('/options')) return 0;
  if (path.endsWith('/generate-options') || path.endsWith('/stepup/challenge')) return 0;
  if (path.endsWith('/verify')) return 1;
  return sequence % 2;
}

export function anonymousReclaim(path, method) {
  return method === 'POST' && [
    '/api/v1/auth/deletion/reclaim/options',
    '/api/v1/auth/deletion/reclaim',
    '/api/v1/auth/deletion/reclaim/',
  ].includes(path);
}

export function privateLogSummary(text, secrets) {
  const contains = (source, value) => source.includes(value) || source.includes(encodeURIComponent(value)) ||
    source.includes(JSON.stringify(value).slice(1, -1));
  // Only the generated slog clock prefix is technical data. Preserve all other
  // bytes, including duplicate fields, and never exempt nonnumeric markers.
  const clockPrefix = /^(\{"time":)"(\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d))"(,"level":"(?:DEBUG|INFO|WARN|ERROR)","msg":")/;
  const withoutClock = text.split('\n').map((line) => {
    try {
      const record = JSON.parse(line);
      if (!record || typeof record !== 'object' || Array.isArray(record)) return line;
      const match = clockPrefix.exec(line);
      if (!match) return line;
      const day = match[2].slice(0, 10);
      const date = new Date(`${day}T00:00:00Z`);
      if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== day) return line;
      return line.replace(clockPrefix, '$1"[service-clock]"$3');
    } catch { return line; }
  }).join('\n');
  const matches = [...new Set(secrets)].filter((value) => typeof value === 'string' && value &&
    contains(/^[0-9]+$/.test(value) ? withoutClock : text, value));
  const kinds = {};
  for (const value of matches) {
    const kind = /^[0-9]+$/.test(value) ? 'numeric' : canonicalUUID(value) ? 'reference'
      : /^[^\s@]+@[^\s@]+$/.test(value) ? 'identity' : 'text';
    kinds[kind] = (kinds[kind] ?? 0) + 1;
  }
  const fields = new Set();
  const known = ['time', 'timestamp', 'level', 'msg', 'message', 'error', 'seq', 'sequence', 'last_seq',
    'through_seq', 'head_seq', 'checkpoint', 'count', 'request_id', 'account_ref', 'user_id', 'subject', 'path', 'url', 'method', 'status'];
  for (const line of text.split('\n')) {
    try {
      const record = JSON.parse(line);
      for (const key of known) if (record && key in record && matches.some((value) => contains(JSON.stringify(record[key]) ?? '', value))) fields.add(key);
    } catch { /* Only fixed field labels are diagnostic; raw lines are never returned. */ }
  }
  return { matches: matches.length, kinds, fields: [...fields].sort() };
}

export function secretEnvironmentValues(environment) {
  return Object.entries(environment)
    .filter(
      ([key, value]) => /KEY|KEK|SECRET|PEPPER|PASSWORD|TOKEN/.test(key) && typeof value === 'string' && value.length >= 32
    )
    .map(([, value]) => value);
}

export function fixtureSecretValues(value) {
  if (!value || typeof value !== 'object') return [];
  return Object.entries(value).flatMap(([key, item]) => {
    if (/^(?:username|phone|preauthentication|challenge|action_proof|clientDataJSON|attestationObject|rawId|USERNAME_LOOKUP_KEY)$/.test(key))
      return typeof item === 'string' && item ? [item] : [];
    if (key === 'database_url' && typeof item === 'string') {
      try {
        return [item, decodeURIComponent(new URL(item).password)].filter(Boolean);
      } catch {
        return [item];
      }
    }
    if (/(?:^id$|_id$|(?:^|_)account_ref$|^actor_spiffe_id$|^credentialId$|^userHandle$|^code$|^secret$|^totp_secret$|^otpauth_url$|^privateKey$|^key$|email$|^recipient$|token$|^link$|^recovery_url$|(?:^|_)database_url$|^password$|^given_name$|^family_name$|^birthday$|^gregorian$|^jalali$|^date$|reason|narrative|payload|^identifier$|^requesting_authority$|^legal_basis$|^case_reference$|^purpose$|cursor$|^seq$|^through_seq$|^client_ip$|^ip_subnet$|^user_agent$|^device_fingerprint$)/i.test(key)) {
      if (item && typeof item === 'object') return [JSON.stringify(item), ...fixtureSecretValues(item)];
      return typeof item === 'string' && item ? [item] : [];
    }
    if (key === 'codes' && Array.isArray(item)) {
      return item.filter((code) => typeof code === 'string' && code);
    }
    return fixtureSecretValues(item);
  });
}

export function fixtureRouteReferences(value) {
  if (!value || typeof value !== 'object') return [];
  return Object.entries(value).flatMap(([key, item]) =>
    ['user_id', 'session_id', 'credentialId'].includes(key) && typeof item === 'string'
      ? [item] : fixtureRouteReferences(item)
  );
}

export function redactFixtureSecrets(text, secrets) {
  const values = [...new Set(secrets)]
    .filter((value) => typeof value === 'string' && value)
    .sort((a, b) => b.length - a.length);
  for (const value of values) {
    text = text.replaceAll(value, '[fixture redacted]');
    text = text.replaceAll(JSON.stringify(value).slice(1, -1), '[fixture redacted]');
  }
  return text;
}

export function failureCategories(output) {
  if (typeof output !== 'string') return [];
  const categories = [];
  for (const [category, pattern] of [
    ['go-build-cache', /build cache is required|GOCACHE.*not defined|LOCALAPPDATA.*not defined/i],
    ['go-test-timeout', /^panic: test timed out after /m],
    ['configuration', /\bconfig:/i],
    ['governance', /governance|baseline/i],
    ['key-material', /missing.*key|key.*required|OIDC.*KEY/i],
    ['timeout', /timeout|deadline exceeded|context canceled/i],
    ['connection', /connection refused|unable to connect|failed to connect/i],
    ['chain-data', /canonical|invalid envelope|payload.*invalid/i],
    ['stream-setup', /create or update stream/i],
    ['consumer-setup', /create or update consumer/i],
    ['connection-config', /parse.*config|parse.*dsn/i],
    ['transport', /TRANSPORT|unsupported/i],
    ['admin-retention-config', /requires explicit origins and approved context/],
    ['admin-window-config', /admin window must/],
    ['admin-origin-config', /admin origins require HTTPS/],
    ['durable-head', /invalid durable ledger state|read .* chain head|read .* head: no rows/i],
    ['legal-fixture-signing', /real signer did not index owned legal evidence|owned legal signing interrupted|cannot inspect real owned legal signing/],
    ['legal-fixture-subject', /cannot (?:create|remove signed|prepare soft-deleted) owned legal subject|cannot prepare soft-deleted legal subject/],
    ['legal-fixture-publication', /owned legal publication was not acknowledged|cannot connect owned legal producer/],
  ]) if (pattern.test(output)) categories.push(category);
  for (const setting of ['APP_ENV', 'PORT', 'PORTAL_ORIGIN', 'GRPC_PORT', 'AUDIT_BATCH_SIZE', 'AUDIT_FLUSH_INTERVAL', 'AUDIT_ACK_WAIT', 'AUDIT_SUBJECT', 'NATS_URL', 'SECURITY_LEDGER_RETENTION', 'ADMIN_GOVERNANCE_POLICY_ID', 'ADMIN_ALLOWED_ORIGINS', 'ADMIN_PAGE_SIZE_DEFAULT', 'ADMIN_PAGE_SIZE_MAX', 'ADMIN_CHAIN_VERIFY_MAX_LIMIT']) {
    if (new RegExp(`(^|[^A-Z0-9_])${setting}($|[^A-Z0-9_])`).test(output)) categories.push(`setting-${setting}`);
  }
  return [...categories, ...new Set([...output.matchAll(/\bSQLSTATE[ :]+([0-9A-Z]{5})/g)].map((match) => `sqlstate-${match[1]}`))].slice(0, 12);
}

export function disposableServiceFailure(service, state, output) {
  assert(['postgres', 'redis', 'redis-replica', 'nats'].includes(service), 'Unknown disposable service');
  const categories = [
    ['resource', /out of memory|cannot allocate memory|resource temporarily unavailable|no space left on device|failed to create.*thread/i],
    ['permission', /permission denied|operation not permitted/i],
    ['port', /address already in use|bind.*failed/i],
    ['configuration', /error parsing|parse error|invalid.*config|unknown.*option/i],
    ['storage', /read-only file system|could not (?:open|write|create)|unable to (?:open|write|create)/i],
    ['initialization', /initdb: error|database files are incompatible|database system identifier differs/i],
  ].filter(([, pattern]) => typeof output === 'string' && pattern.test(output)).map(([category]) => category);
  return { check: 'disposable-service-startup', service,
    status: ['created', 'running', 'paused', 'restarting', 'removing', 'exited', 'dead'].includes(state?.Status) ? state.Status : 'unknown',
    exitCode: Number.isInteger(state?.ExitCode) && state.ExitCode >= 0 && state.ExitCode <= 255 ? state.ExitCode : null,
    oomKilled: typeof state?.OOMKilled === 'boolean' ? state.OOMKilled : null,
    logs: typeof output === 'string' ? 'available' : 'unavailable', categories };
}

export function browserFailure(error, stage = 'unknown') {
  const kind = error?.name === 'AssertionError' ? 'assertion' : 'operation';
  const location =
    typeof error?.stack === 'string'
      ? error.stack.match(
          /(?:web-(?:portal|admin|csp)\.browser|portal-harness|browser-localization|sql-session-browser|sql-session-actions|login-browser|privileged-browser-ui|geography-(?:browser|harness))\.mjs:\d+:\d+/
        )?.[0]
      : undefined;
  const checkpoint = /^[a-zA-Z-]{1,64}$/.test(stage) ? stage : 'unknown';
  // Browser exception messages can embed full Cookie/DPoP/grant headers or DOM
  // values. Source coordinates and a fixed checkpoint are enough to investigate.
  return `Portal browser ${kind} failed during ${checkpoint}${location ? ` at ${location}` : ''}; sensitive exception details suppressed.`;
}

export function guardBrowserFailures(close) {
  let failed = false;
  const fail = () => {
    if (failed) return;
    failed = true;
    process.exitCode = 1;
    console.error('Browser callback failed; sensitive exception details suppressed.');
    void Promise.resolve().then(close)
      .catch(() => console.error('Disposable browser cleanup did not complete.'))
      .finally(() => process.exit(1));
  };
  process.on('unhandledRejection', fail);
  process.on('uncaughtException', fail);
  return () => {
    process.off('unhandledRejection', fail);
    process.off('uncaughtException', fail);
  };
}

export function assertLocalOrigin(value) {
  const origin = new URL(value);
  assert.equal(origin.protocol, 'https:', 'Portal browser tests require HTTPS');
  assert.equal(origin.hostname, 'localhost', 'Portal tests must not target a deployed service');
  assert(origin.port && origin.origin === value, 'Expected an exact ephemeral localhost origin');
  return origin;
}

function docker(args, allowFailure = false, lifecycle, teardown = false) {
  lifecycle?.check(teardown);
  const result = spawnSync('docker', args, {
    encoding: 'utf8',
    timeout: lifecycle ? Math.max(1, Math.min(120_000, lifecycle.remaining(teardown))) : 120_000,
    maxBuffer: 1024 * 1024,
    windowsHide: true,
  });
  if (result.error || (!allowFailure && result.status !== 0)) {
    throw new Error(`Disposable Docker ${args[0]} failed; sensitive process diagnostics suppressed`);
  }
  return result;
}

export function acceptanceLifecycle({ timeout = 60 * 60_000, reserve = 120_000 } = {}) {
  assert(Number.isInteger(timeout) && timeout > reserve && timeout <= 60 * 60_000 && reserve >= 10_000, 'Invalid lifecycle deadline');
  const started = Date.now(), deadline = started + timeout;
  const controller = new AbortController();
  const interrupt = () => controller.abort(new Error('Acceptance interrupted'));
  process.on('SIGINT', interrupt);
  process.on('SIGTERM', interrupt);
  const timer = setTimeout(() => controller.abort(new Error('Acceptance deadline exceeded')), timeout - reserve);
  return { started, deadline, signal: controller.signal,
    remaining: (teardown = false) => deadline - Date.now() - (teardown ? 0 : reserve),
    check(teardown = false) {
      if (!teardown) controller.signal.throwIfAborted();
      assert(deadline - Date.now() - (teardown ? 0 : reserve) > 0, 'Integration runner deadline exceeded');
    },
    beginTeardown() { clearTimeout(timer); },
    release() { clearTimeout(timer); process.off('SIGINT', interrupt); process.off('SIGTERM', interrupt); },
  };
}

export function createOwnedDockerResource(kind, args, runID, lifecycle) {
  assert(['container', 'network'].includes(kind) && /^[a-f0-9]{32}$/.test(runID), 'Invalid Docker resource ownership');
  // Create, not run: a failed start still leaves an owned resource to retire. A
  // rejected name is never registered for cleanup, even if it already exists.
  const result = docker(kind === 'network' ? ['network', 'create', '--label', `ldp.run=${runID}`, ...args]
    : ['create', '--label', `ldp.run=${runID}`, ...args], false, lifecycle);
  const id = result.stdout.trim();
  assert(/^[a-f0-9]{64}$/.test(id), 'Docker creation returned no immutable owned ID');
  return { kind, id, runID };
}

export function removeOwnedDockerResource(resource, lifecycle) {
  const { kind, id, runID } = resource;
  assert(['container', 'network'].includes(kind) && /^[a-f0-9]{64}$/.test(id) && /^[a-f0-9]{32}$/.test(runID), 'Invalid Docker resource record');
  const operation = (args) => docker(args, false, lifecycle, true);
  const ids = () => operation(kind === 'network' ? ['network', 'ls', '--no-trunc', '--format', '{{.ID}}'] : ['container', 'ls', '--all', '--no-trunc', '--format', '{{.ID}}']).stdout.trim().split(/\r?\n/);
  if (!ids().includes(id)) return;
  const [state] = JSON.parse(operation(kind === 'network' ? ['network', 'inspect', id] : ['inspect', id]).stdout);
  assert.equal(state.Id, id, 'Docker ownership ID changed');
  assert.equal((kind === 'network' ? state.Labels : state.Config.Labels)['ldp.run'], runID, 'Refusing foreign Docker cleanup');
  let failure;
  try { operation(kind === 'network' ? ['network', 'rm', id] : ['rm', '--force', '--volumes', id]); }
  catch (error) { failure = error; }
  const absent = !ids().includes(id);
  assert(!failure && absent, 'Owned Docker resource removal/absence was not confirmed');
}

export function portalCleanup(resources) {
  let closing;
  // Cache before running any disposer, including concurrent or reentrant close.
  return () => closing ||= Promise.resolve().then(async () => {
    let failed = false;
    while (resources.length) {
      const dispose = resources.pop();
      try { await dispose(); } catch { failed = true; }
    }
    if (failed) throw new Error('Disposable portal cleanup did not complete; sensitive exception details suppressed.');
    return { completed: true };
  });
}

async function waitFor(check, description, timeout = 60_000, lifecycle) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    lifecycle?.check();
    if (await check()) return;
    await delay(200, undefined, lifecycle ? { signal: lifecycle.signal } : undefined);
  }
  throw new Error(`Timed out waiting for ${description}`);
}

export async function freePorts(count) {
  assert(Number.isInteger(count) && count > 0 && count <= 8, 'Invalid fixture port group');
  const servers = [], ports = [];
  try {
    // Hold every listener until the whole group exists, so the kernel cannot
    // immediately return a released port to another replica in the same run.
    for (let index = 0; index < count; index++) {
      const server = tcpServer();
      server.listen(0, '127.0.0.1');
      await once(server, 'listening');
      servers.push(server);
      ports.push(server.address().port);
    }
    return ports;
  } finally {
    await Promise.all(servers.map((server) => new Promise((resolve) => server.close(resolve))));
  }
}

function cleanEnvironment() {
  // Do not inherit a developer's DATABASE_URL, signing keys, admin/gRPC flags,
  // proxy settings, peppers, or credential state into acceptance fixtures.
  // Go requires LOCALAPPDATA to locate its default build cache on Windows.
  return { ...Object.fromEntries(
    Object.entries(process.env).filter(([key]) =>
      /^(?:path|systemroot|windir|comspec|pathext|temp|tmp|home|userprofile|localappdata|lang|lc_all)$/i.test(
        key
      )
    )
  ), GOTOOLCHAIN: 'local' };
}

export async function probeRaceToolchain(lifecycle) {
  const outputs = [];
  for (const [command, args] of [
    ['go', ['env', '-json', 'GOOS', 'GOHOSTOS', 'GOARCH', 'CGO_ENABLED', 'GOVERSION']],
    ['gcc', ['--version']],
    ['gcc', ['-dumpmachine']],
  ]) {
    lifecycle.check();
    // Only fixed words reach cmd.exe. /d disables AutoRun, and no caller can
    // supply a shell command, selector, executable or capability assertion.
    const windows = process.platform === 'win32';
    const result = spawnSync(windows ? 'cmd.exe' : command,
      windows ? ['/d', '/s', '/c', [command, ...args].join(' ')] : args, {
        cwd: workspace, encoding: 'utf8', env: { ...cleanEnvironment(), CGO_ENABLED: '1' },
        stdio: ['ignore', 'pipe', 'pipe'], shell: false, windowsVerbatimArguments: windows, windowsHide: true,
        timeout: Math.max(1, Math.min(10_000, lifecycle.remaining())), maxBuffer: 16 * 1024,
      });
    assert(!result.error && result.status === 0 && result.signal === null &&
      typeof result.stdout === 'string' && Buffer.byteLength(result.stdout) <= 16 * 1024 &&
      typeof result.stderr === 'string' && result.stderr.trim() === '', 'Race toolchain probe failed; private diagnostics suppressed');
    outputs.push(result.stdout);
    await delay(0, undefined, { signal: lifecycle.signal });
    lifecycle.check();
  }
  let go;
  try {
    go = JSON.parse(outputs[0]);
    const keys = [...outputs[0].matchAll(/"(GOOS|GOHOSTOS|GOARCH|CGO_ENABLED|GOVERSION)"\s*:/g)];
    assert(keys.length === 5 && new Set(keys.map((match) => match[1])).size === 5);
  } catch { throw new Error('Race Go capability output is invalid; private diagnostics suppressed'); }
  const version = outputs[1].split(/\r?\n/, 1)[0].match(/^(?:gcc|x86_64-(?:[a-z0-9_]+-)*gcc)\s+\([^\r\n]{1,512}\)\s+(\d{1,3}\.\d{1,3}\.\d{1,3})$/)?.[1];
  const toolchain = { schema: 1, profile: raceToolchainProfile, go,
    compiler: { name: 'gcc', version, target: outputs[2].trim() } };
  assertRaceToolchain(toolchain);
  return toolchain;
}

async function confirmNoDetachedDescendants(child, lifecycle) {
  if (process.platform === 'win32' || !child.pid) return;
  const alive = () => {
    try { process.kill(-child.pid, 0); return true; }
    catch (error) { assert.equal(error.code, 'ESRCH', 'Cannot inspect owned process group'); return false; }
  };
  if (!alive()) return;
  // close is not descendant-exit evidence when grandchildren discard the pipes.
  process.kill(-child.pid, 'SIGKILL');
  const end = Math.min(Date.now() + 10_000, lifecycle?.deadline ?? Infinity);
  while (alive() && Date.now() < end) await delay(100);
  assert(!alive(), 'Owned descendants survived process-group teardown');
  throw new Error('Owned descendants outlived the integration runner');
}

export async function startPortalServices({ integration = false, lifecycle, internal = false, sqlSessions = false, contactAdmission = false, contactFaults = false } = {}) {
  assert(!(internal && integration), 'Private browser services cannot use the restartable integration broker');
  assert(!contactFaults || (lifecycle && !internal && !integration), 'Contact faults require an isolated host-bound run');
  const runID = randomBytes(16).toString('hex');
  const name = `portal-browser-${runID}`;
  const database = `portal_browser_${runID}`;
  const password = randomBytes(24).toString('hex');
  const cleanup = [];
  const close = portalCleanup(cleanup);
  const operation = (args, allowFailure = false) => docker(args, allowFailure, lifecycle);
  try {
    // The registration gateway/API reserve addresses with --ip. Docker rejects
    // those reservations on automatically allocated pools, even when inspect
    // reports a subnet. Declare a run-scoped private /24 for internal services;
    // a subnet collision fails acquisition without adopting another network.
    const privateSubnet = `10.${128 + (parseInt(runID.slice(0, 2), 16) % 64)}.${parseInt(runID.slice(2, 4), 16)}.0/24`;
    const network = createOwnedDockerResource('network', ['--label', 'ldp.task=7.5', ...(internal ? ['--internal', '--subnet', privateSubnet] : []), name], runID, lifecycle);
    cleanup.push(() => removeOwnedDockerResource(network, lifecycle));
    const container = async (suffix, ports, image, args = [], environment = {}, files = []) => {
      // The existing lifecycle restart test admits only this explicit broker
      // name/label. Never reuse it, or register cleanup before creation succeeds.
      const restartBroker = integration && suffix === 'nats';
      const id = restartBroker ? 'admin-test-nats' : `${name}-${suffix}`;
      // Docker reassigns automatic host bindings on restart. Explicit bindings
      // must be owned via create before a potentially failing port-binding start.
      const hostPorts = (restartBroker || sqlSessions || contactFaults) ? await freePorts(ports.length) : ports.map(() => '');
      if (restartBroker) assert.equal(new Set(hostPorts).size, ports.length, 'Disposable broker ports overlapped');
      const owned = createOwnedDockerResource('container', ['--name', id, '--network', name,
        '--label', restartBroker ? 'ldp.task=6.3' : 'ldp.task=7.5',
        ...(internal ? [] : ports.flatMap((port, index) => ['--publish', `127.0.0.1:${hostPorts[index]}:${port}`])),
        ...Object.entries(environment).flatMap(([key, value]) => ['--env', `${key}=${value}`]), image, ...args], runID, lifecycle);
      cleanup.push(() => removeOwnedDockerResource(owned, lifecycle));
      for (const [source, destination] of files) operation(['cp', source, `${owned.id}:${destination}`]);
      operation(['start', owned.id]);
      // Internal-only Docker networks need no host bindings; Docker Desktop may
      // report null even if a caller attempts --publish. Use only private handles.
      // A successful start can precede publication of the inspect port mapping.
      // Poll only this owned ID; never replace a failed service or relax binding
      // validation while waiting for Docker's network state to become visible.
      let state;
      await waitFor(() => {
        [state] = JSON.parse(operation(['inspect', owned.id]).stdout);
        assert.equal(state.Id, owned.id, 'Docker startup ownership ID changed');
        if (!state.State || ['exited', 'dead', 'removing'].includes(state.State.Status)) {
          let output;
          try {
            const logs = operation(['logs', '--tail', '40', owned.id], true);
            if (logs.status === 0) output = logs.stdout + logs.stderr;
          } catch { /* Unknown logs remain unavailable; never emit raw Docker errors. */ }
          const summary = disposableServiceFailure(suffix, state.State, output);
          console.error(JSON.stringify(summary));
          assert.fail(`Disposable ${suffix} stopped before publishing ports`);
        }
        if (!state.State.Running) return false;
        return internal || ports.every((port) => {
          const bindings = state.NetworkSettings?.Ports?.[`${port}/tcp`];
          if (bindings == null) return false;
          assert(Array.isArray(bindings), 'Invalid disposable port bindings');
          return bindings.length > 0;
        });
      }, `disposable ${suffix} port bindings`, 10_000, lifecycle);
      const exposed = internal ? {} : Object.fromEntries(ports.map((port, index) => {
        const bindings = state.NetworkSettings.Ports[`${port}/tcp`];
        assert.equal(bindings.length, 1, 'Disposable port has multiple bindings');
        const [binding] = bindings;
        assert.equal(binding.HostIp, '127.0.0.1');
        assert(/^\d+$/.test(binding.HostPort) && Number(binding.HostPort) > 0 &&
          Number(binding.HostPort) <= 65535, 'Invalid disposable host port');
        if (hostPorts[index]) assert.equal(Number(binding.HostPort), hostPorts[index]);
        return [port, Number(binding.HostPort)];
      }));
      return { id, containerID: owned.id, ports: exposed };
    };
    const postgres = await container('postgres', [5432], 'postgres:16-alpine', ['postgres', '-c', 'cluster_name=identity-acceptance'], {
      POSTGRES_USER: 'portal', POSTGRES_PASSWORD: password, POSTGRES_DB: database,
    });
    const redis = await container('redis', [6379], 'redis:7-alpine', [
      'redis-server', '--save', '', '--appendonly', 'no', '--maxmemory', '96mb', '--maxmemory-policy', 'noeviction',
    ]);
    const redisReplica = contactFaults ? await container('redis-replica', [6379], 'redis:7-alpine', [
      'redis-server', '--save', '', '--appendonly', 'no', '--replicaof', redis.id, '6379',
    ]) : undefined;
    // Synthetic workload credentials exist only on this owned integration broker.
    // Existing integration controllers keep their anonymous fixture access; the
    // explicitly authenticated publisher has only one audit subject and replies.
    let natsFiles = [], natsArgs = ['-js', '-sd', '/data', '-m', '8222'];
    // NATS parses environment substitutions as configuration values. Bare hex
    // can be interpreted as a number (for example, a leading digit and "e").
    // Keep all 192 random bits and force a string token with a fixed prefix.
    const intentPassword = integration ? `fixture_${randomBytes(24).toString('hex')}` : undefined;
    if (integration) {
      const directory = await mkdtemp(resolve(tmpdir(), 'identity-intent-broker-'));
      cleanup.push(() => rm(directory, { recursive: true, force: true }));
      const filename = resolve(directory, 'nats.conf');
      await writeFile(filename, `no_auth_user: controller
authorization {
  users: [
    { user: controller }
    { user: security_publisher, password: $NATS_INTENT_PASSWORD, permissions: {
      publish: { allow: ["identity.audit.logs"] }
      subscribe: { allow: ["_INBOX.>"] }
    } }
  ]
}
`, { mode: 0o644 });
      natsFiles = [[filename, '/intent-test.conf']];
      natsArgs = [...natsArgs, '-c', '/intent-test.conf'];
    }
    const nats = await container('nats', [4222, 8222], 'nats:2.10-alpine', natsArgs,
      integration ? { NATS_INTENT_PASSWORD: intentPassword } : {}, natsFiles);
    await waitFor(() => operation(['exec', postgres.id, 'pg_isready', '-h', '127.0.0.1', '-U', 'portal', '-d', database], true).status === 0, 'disposable PostgreSQL', 60_000, lifecycle);
    await waitFor(() => operation(['exec', redis.id, 'redis-cli', 'ping'], true).stdout.trim() === 'PONG', 'disposable Redis', 60_000, lifecycle);
    await waitFor(async () => {
      if (internal) return operation(['exec', nats.id, '/bin/busybox', 'wget', '-Y', 'off', '-q', '-O', '-',
        'http://127.0.0.1:8222/healthz?js-enabled-only=true'], true).status === 0;
      try {
        const response = await fetch(`http://127.0.0.1:${nats.ports[8222]}/healthz?js-enabled-only=true`, { signal: AbortSignal.timeout(1000), redirect: 'error' });
        return response.ok;
      } catch { return false; }
    }, 'disposable JetStream', 60_000, lifecycle);
    lifecycle?.check();
    const internalEnvironment = {
      DATABASE_URL: `postgres://portal:${password}@${postgres.id}:5432/${database}?sslmode=disable`,
      REDIS_URL: `redis://${redis.id}:6379/0`,
      NATS_URL: `nats://${nats.id}:4222`,
    };
    if (internal) return { runID, close, network: name, internalEnvironment, environment: null,
      privateServices: Object.fromEntries([['postgres', postgres, 5432], ['redis', redis, 6379], ['nats', nats, 4222]]
        .map(([kind, value, port]) => [kind, { id: value.containerID, hostname: value.id, port }])) };
    // These controls only exist for this run's freshly created containers.
    // The test runner never accepts a database DSN or Docker ID from a caller.
    const query = (input) => {
      lifecycle.check();
      const result = spawnSync('docker', ['exec','-i',postgres.containerID,'psql','-XqAt','-v','ON_ERROR_STOP=1','-U','portal','-d',database],
        {input, encoding:'utf8',timeout:15000,maxBuffer:16384});
      assert(!result.error && result.status===0,'Disposable database operation failed');
      return result.stdout.trim();
    };
    // Docker recreates the host veth on start. IPv6 duplicate address detection
    // can finish after API readiness, cancelling Chromium loads with ERR_NETWORK_CHANGED.
    async function waitForBrowserNetwork() {
      if (process.platform !== 'linux') return;
      const bridge = `br-${network.id.slice(0, 12)}`;
      const IFA_F_TENTATIVE = 0x40;
      try {
        const interfaces = [bridge, ...(await readdir(`/sys/class/net/${bridge}/brif`))];
        await waitFor(
          async () => {
            const addresses = await readFile('/proc/net/if_inet6', 'utf8');
            return !addresses.split('\n').some((line) => {
              const [, , , , flags, name] = line.trim().split(/\s+/);
              return interfaces.includes(name) && (parseInt(flags, 16) & IFA_F_TENTATIVE) !== 0;
            });
          },
          'owned browser network readiness',
          10_000,
          lifecycle
        );
      } catch (error) {
        // Docker Desktop can have no local bridge, and IPv6 may be disabled.
        if (error.code !== 'ENOENT') throw error;
      }
    }
    const sqlControl = sqlSessions ? {
      query,
      waitForBrowserNetwork,
      setCache(state, token, subject, sid) {
        if (state==='forged') {
          assert(/^[A-Za-z0-9_-]{43}$/.test(token) && canonicalUUID(subject) && canonicalUUID(sid));
          const digest=createHash('sha256').update(token).digest('base64url');
          operation(['exec',redis.containerID,'redis-cli','HSET','identity:session:v1:token:'+digest,
            'id',sid,'user_id',subject,'kind','normal']);
        }
        else if (state==='flush') operation(['exec',redis.containerID,'redis-cli','FLUSHDB']);
        else if (state==='down') operation(['stop',redis.containerID]);
        else if (state==='up') operation(['start',redis.containerID]);
        else throw new Error('Unknown run-owned cache operation');
      },
      async restoreFixtureCacheOwner() {
        await waitFor(() => operation(['exec', redis.containerID, 'redis-cli', 'ping'], true).stdout.trim() === 'PONG',
          'owned fixture cache restart', 10_000, lifecycle);
        await waitForBrowserNetwork();
        const cli = (...args) => operation(['exec', redis.containerID, 'redis-cli', '--raw', ...args]).stdout.trim();
        const owner = cli('GET', 'portal-fixture:owner');
        if (owner === runID) return;
        assert(owner === '' && cli('DBSIZE') === '0', 'Owned fixture cache must restart empty');
        assert.equal(cli('SET', 'portal-fixture:owner', runID, 'EX', '3600', 'NX'), 'OK');
      },
      setDatabase(up) {
        assert.equal(typeof up,'boolean');
        operation([up?'start':'stop',postgres.containerID]);
      },
    } : undefined;
    const faultControl = redisReplica ? async (action) => {
      const redisCommand = (node, ...args) => operation(['exec', node.containerID, 'redis-cli', '--raw', ...args]).stdout.trim();
      const marker = 't19a-fault-scope';
      lifecycle.check();
      switch (action) {
        case 'flush':
          assert.equal(redisCommand(redis, 'FLUSHDB'), 'OK');
          assert.equal(redisCommand(redis, 'DBSIZE'), '0');
          break;
        case 'corrupt':
          assert.equal(redisCommand(redis, 'SET', 'rate:otp:global:1d', 'fixture_wrong_type'), 'OK');
          redisCommand(redis, 'HSET', 'otp:sms:secret:{fixture}', 'purpose', 'signup', 'attempts', '0', 'active', '1');
          assert.equal(redisCommand(redis, 'HGET', 'otp:sms:secret:{fixture}', 'active'), '1');
          break;
        case 'evict': {
          const stat = (name, field) => Number(redisCommand(redis, 'INFO', name).match(new RegExp(`(?:^|\\n)${field}:(\\d+)`))?.[1]);
          const evicted = stat('stats', 'evicted_keys');
          const memory = stat('memory', 'used_memory');
          assert(Number.isSafeInteger(evicted) && Number.isSafeInteger(memory));
          assert.equal(redisCommand(redis, 'CONFIG', 'SET', 'maxmemory-policy', 'allkeys-lru'), 'OK');
          assert.equal(redisCommand(redis, 'CONFIG', 'SET', 'maxmemory', String(memory + 524288)), 'OK');
          for (let i = 0; i < 32; i += 1) redisCommand(redis, 'EVAL', "return redis.call('SET',KEYS[1],string.rep('x',65536))", '1', `${marker}:${i}`);
          assert(stat('stats', 'evicted_keys') > evicted, 'No actual Redis eviction observed');
          assert.equal(redisCommand(redis, 'CONFIG', 'SET', 'maxmemory', '96mb'), 'OK');
          assert.equal(redisCommand(redis, 'CONFIG', 'SET', 'maxmemory-policy', 'noeviction'), 'OK');
          break;
        }
        case 'restart':
          assert.equal(redisCommand(redis, 'SET', marker, 'before_restart'), 'OK');
          operation(['restart', '--time', '1', redis.containerID]);
          await waitFor(() => operation(['exec', redis.containerID, 'redis-cli', 'ping'], true).stdout.trim() === 'PONG', 'Redis restart', 10_000, lifecycle);
          assert.equal(redisCommand(redis, 'GET', marker), '');
          break;
        case 'partition':
          assert.equal(redisCommand(redis, 'SET', marker, 'before_partition'), 'OK');
          await waitFor(() => redisCommand(redisReplica, 'GET', marker) === 'before_partition', 'owned Redis replication', 20_000, lifecycle);
          operation(['network', 'disconnect', name, redis.containerID]);
          assert.equal(redisCommand(redis, 'SET', marker, 'isolated_primary_write'), 'OK');
          break;
        case 'failover':
          operation(['stop', '--time', '1', redis.containerID]);
          assert.equal(redisCommand(redisReplica, 'REPLICAOF', 'NO', 'ONE'), 'OK');
          assert(redisCommand(redisReplica, 'INFO', 'replication').includes('role:master'));
          assert.equal(redisCommand(redisReplica, 'GET', marker), 'before_partition');
          break;
        case 'database-down':
          operation(['stop', '--time', '1', postgres.containerID]);
          break;
        case 'database-up':
          operation(['start', postgres.containerID]);
          await waitFor(() => operation(['exec', postgres.id, 'pg_isready', '-h', '127.0.0.1', '-U', 'portal', '-d', database], true).status === 0, 'owned PostgreSQL recovery', 30_000, lifecycle);
          break;
        default:
          throw new Error('Unknown contact fault');
      }
    } : undefined;
    return { runID, close, sqlControl, faultControl, ...(contactAdmission ? { contactAdmissionSQL: query } : {}), network: name, internalEnvironment, environment: {
      DATABASE_URL: `postgres://portal:${password}@127.0.0.1:${postgres.ports[5432]}/${database}?sslmode=disable`,
      REDIS_URL: `redis://127.0.0.1:${redis.ports[6379]}/0`,
      ...(redisReplica ? { T19A_REDIS_PROMOTED_URL: `redis://127.0.0.1:${redisReplica.ports[6379]}/0` } : {}),
      NATS_URL: `nats://127.0.0.1:${nats.ports[4222]}`,
      LIFECYCLE_TEST_NATS_CONTAINER: nats.id,
      ...(integration ? { SECURITY_INTENT_TEST_NATS_URL: `nats://security_publisher:${intentPassword}@127.0.0.1:${nats.ports[4222]}` } : {}),
    } };
  } catch (error) {
    await close();
    throw error;
  }
}

export async function runPortalIntegrationTarget(target, environment, timeout = 30 * 60_000, lifecycle) {
  const race = racePackages.includes(target);
  assert(integrationTargets.includes(target) || race, 'Unknown required integration suite');
  const expectedPackages = race ? [target.slice(2)] : integrationPackages[target];
  const expectedGoPackages = expectedPackages.map((name) => `${identityGoModule}/${name}`);
  assert(Number.isInteger(timeout) && timeout > 0 && timeout <= 30 * 60_000, 'Invalid integration deadline');
  lifecycle?.check();
  const started = Date.now();
  const args = race ? ['-C', backend, 'test', '-json', '-tags=integration', '-race', '-count=1', '-p=1', '-timeout=20m', target]
    : [createRequire(resolve(workspace, 'package.json')).resolve('nx/bin/nx.js'), 'run', `identity-api:${target}`, '--skipNxCache', '--outputStyle=stream-without-prefixes'];
  const child = spawn(race ? 'go' : process.execPath,
    args, {
      cwd: workspace, env: {
        ...cleanEnvironment(), ...environment, NX_DAEMON: 'false', NX_ISOLATE_PLUGINS: 'false', CI: 'true', FORCE_COLOR: '0',
        GOFLAGS: '-v', GOMAXPROCS: '2', REQUIRE_ADMIN_AUDIT_INTEGRATION: '1', REQUIRE_RETENTION_INTEGRATION: '1',
        REQUIRE_LIFECYCLE_INTEGRATION: '1', REQUIRE_PORTAL_INTEGRATION: '1',
        REQUIRE_PROFILE_INTEGRATION: '1', REQUIRE_GRPC_INTEGRATION: '1', REQUIRE_LEGAL_WORKFLOW_INTEGRATION: '1',
        REQUIRE_PHASE2_INTEGRATION: '1', REQUIRE_SMS_INTEGRATION: '1', REQUIRE_REGISTRATION_INTEGRATION: '1',
         REQUIRE_LEGALHOLD_DUMP_RESTORE: '1', REQUIRE_GEOGRAPHY_INTEGRATION: '1',
        APP_ENV: 'test', SMS_ENABLED: 'false', REGISTRATION_ENABLED: 'false', ...(race ? { CGO_ENABLED: '1' } : {}),
      },
      stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, detached: true,
    });
  // Keep streams separate and retain only bounded partial lines and fixed summaries.
  const outcomes = { packages: 0, tests: 0, failed: 0, skipped: 0 };
  const packageEvidence = [], passedTests = [], jsonPackages = new Map();
  const testIdentity = (name) => name.includes('/') ? name.split('/')[0] + '/' + createHash('sha256').update(name).digest('hex') : name;
  const locations = new Set(), failures = new Set(), categories = new Set();
  const pending = { stdout: '', stderr: '' };
  const record = (stream, chunk) => {
    const lines = (pending[stream] + String(chunk)).split('\n');
    pending[stream] = lines.pop();
    if (pending[stream].length > 64 * 1024) { pending[stream] = ''; outcomes.failed++; }
    for (const line of lines) {
      for (const category of failureCategories(line)) if (categories.size < 12) categories.add(category);
      if (race && stream === 'stdout' && line.startsWith('{')) {
        try {
          const event = JSON.parse(line);
          assert(expectedGoPackages.includes(event.Package) && ['start', 'run', 'pause', 'cont', 'output', 'pass', 'fail', 'skip', 'build-output', 'build-fail'].includes(event.Action));
          let item = jsonPackages.get(event.Package);
          if (!item) { item = { package: event.Package, tests: [], terminal: false }; jsonPackages.set(event.Package, item); }
          if (['pass', 'fail', 'skip'].includes(event.Action)) {
            if (event.Test) {
              if (event.Action === 'pass') { item.tests.push(testIdentity(event.Test)); outcomes.tests++; }
            } else { assert(!item.terminal); item.terminal = true; if (event.Action === 'pass') outcomes.packages++; }
            if (event.Action === 'fail') outcomes.failed++;
            if (event.Action === 'skip') outcomes.skipped++;
          }
        } catch { outcomes.failed++; }
      } else if (!race) {
        const packageName = line.match(/^ok\s+([^\s]+)\s/)?.[1];
        if (packageName) {
          if (expectedGoPackages.includes(packageName)) { outcomes.packages++; packageEvidence.push({ package: packageName, tests: passedTests.splice(0) }); }
          else outcomes.failed++;
        }
        const passed = line.match(/^\s*--- PASS: ((?:Test|Example|Fuzz)[^\s]*)/)?.[1];
        if (passed) { outcomes.tests++; passedTests.push(testIdentity(passed)); }
        if (/^\s*--- FAIL:/.test(line)) outcomes.failed++;
        if (/^\s*--- SKIP:/.test(line)) outcomes.skipped++;
      }
      if (passedTests.length > 50_000 || jsonPackages.size > 32) outcomes.failed++;
      const test = line.match(/^\s*--- FAIL: (Test[A-Za-z0-9_]+)/)?.[1];
      if (test && failures.size < 30) failures.add(test);
      const source = line.match(/(?:^|\s)([a-zA-Z0-9_]+\.go:\d+(?::\d+)?):/)?.[1];
      if (source && locations.size < 30) locations.add(source);
    }
  };
  child.stdout.on('data', (chunk) => record('stdout', chunk));
  child.stderr.on('data', (chunk) => record('stderr', chunk));
  let closed = false, timer, teardownTimer, forceTimer, runnerFailure;
  const completion = new Promise((resolve) => child.once('close', (code, signal) => {
    closed = true;
    resolve([code, signal]);
  }));
  let interrupt;
  const stopped = new Promise((_, reject) => {
    const fail = (category) => {
      runnerFailure ||= category;
      reject(new Error('Integration process stopped; sensitive diagnostics suppressed'));
    };
    child.once('error', () => fail('process-start'));
    interrupt = () => fail('interrupted');
    timer = setTimeout(() => fail('deadline'), timeout);
  });
  process.on('SIGINT', interrupt);
  process.on('SIGTERM', interrupt);
  lifecycle?.signal.addEventListener('abort', interrupt, { once: true });
  try {
    const [code, signal] = await Promise.race([completion, stopped]);
    await confirmNoDetachedDescendants(child, lifecycle);
    record('stdout', '\n');
    record('stderr', '\n');
    console.log(JSON.stringify({ target: `identity-api:${target}`, exit: code, signal, ...outcomes,
      ...(code !== 0 ? { failures: [...failures], locations: [...locations], categories: [...categories] } : {}),
    }));
    assert.equal(code, 0, `Required ${target} failed; sensitive test diagnostics suppressed`);
    assert(outcomes.packages > 0 && outcomes.tests > 0, 'Integration suite produced no test evidence');
    assert.equal(outcomes.skipped, 0, 'Required integration suite skipped a test');
    assert.equal(outcomes.failed, 0, 'Required integration suite reported a failed test');
    const result = { target: `identity-api:${target}`, exit: code, signal, ...outcomes,
      packageEvidence: race ? [...jsonPackages.values()].filter((item) => item.terminal).map(({ package: name, tests }) => ({ package: name, tests })) : packageEvidence,
      duration: Date.now() - started };
    assertExecutedEvidence(result, expectedPackages);
    return result;
  } catch (error) {
    if (!closed && child.pid) {
      // Stop the exact owned tree while its root is alive, before removing services.
      if (process.platform === 'win32') {
        const killed = spawnSync('taskkill.exe', ['/PID', String(child.pid), '/T', '/F'], {
          stdio: 'ignore', timeout: 10_000, windowsHide: true,
        });
        assert(!killed.error && killed.status === 0, 'Integration process-tree teardown failed');
       } else {
         // Signal the detached group, not only Nx: a child with closed output
         // pipes must not keep writing to the services after its parent exits.
         try { process.kill(-child.pid, 'SIGTERM'); } catch (error) {
           assert.equal(error.code, 'ESRCH', 'Integration process-group teardown failed');
         }
         forceTimer = setTimeout(() => {
           try { process.kill(-child.pid, 'SIGKILL'); } catch { /* The owned group may already be gone. */ }
         }, 5000);
      }
       await Promise.race([completion, new Promise((_, reject) => {
         teardownTimer = setTimeout(() => reject(new Error('Integration process-tree teardown was not confirmed')), 10_000);
       })]);
       if (process.platform !== 'win32') {
         try { process.kill(-child.pid, 'SIGKILL'); } catch (error) {
           assert.equal(error.code, 'ESRCH', 'Integration process-group teardown failed');
         }
       }
    }
    if (runnerFailure) {
      record('stdout', '\n');
      record('stderr', '\n');
      console.log(JSON.stringify({ target, check: 'integration-runner', category: runnerFailure, ...outcomes,
        failures: [...failures], locations: [...locations], categories: [...categories],
      }));
      throw new Error(`Required ${target} ${runnerFailure}; sensitive process diagnostics suppressed`);
    }
    throw error;
  } finally {
    clearTimeout(timer);
    clearTimeout(teardownTimer);
    clearTimeout(forceTimer);
    process.off('SIGINT', interrupt);
    process.off('SIGTERM', interrupt);
    lifecycle?.signal.removeEventListener('abort', interrupt);
    pending.stdout = pending.stderr = '';
    if (closed) await confirmNoDetachedDescendants(child, lifecycle);
  }
}

export function integrationInvocation(args) {
  assert(args.length === 1, 'Expected one allowlisted integration mode');
  if (args[0] === '--integration') return { kind: 'integration', scope: 'full', targets: integrationTargets };
  const target = args[0].match(/^--integration-target=(.+)$/)?.[1];
  if (integrationTargets.includes(target)) return { kind: 'integration', scope: 'partial', targets: [target] };
  const packageName = args[0].match(/^--integration-race-package=(.+)$/)?.[1];
  assert(racePackages.includes(packageName), 'Unknown integration target/race package');
  return { kind: 'race', scope: 'partial', targets: [packageName] };
}

export async function runPortalIntegrationSuites({ invocation = integrationInvocation(['--integration']), directory = process.env.INTEGRATION_ARTIFACT_DIR,
  identify = acceptanceIdentity, startServices = startPortalServices, lifecycle = acceptanceLifecycle() } = {}) {
  assert.deepEqual(invocation, integrationInvocation([invocation.scope === 'full' ? '--integration' : invocation.kind === 'race'
    ? `--integration-race-package=${invocation.targets[0]}` : `--integration-target=${invocation.targets[0]}`]));
  const report = { schema: 1, kind: invocation.kind, scope: invocation.scope, status: 'failed', results: [], cleanup: { completed: false }, timings: { startup: 0, cleanup: 0 } };
  const filename = invocation.scope === 'full' ? 'integration-full.json' : `${invocation.kind}-${invocation.targets[0].replaceAll(/[^a-z0-9-]/g, '-')}.json`;
  let services, failure;
  try {
    if (directory) { await mkdir(directory, { recursive: true }); await rm(resolve(directory, filename), { force: true }); }
    report.identity = await identify();
    lifecycle.check();
    const started = Date.now();
    if (invocation.kind === 'race') {
      report.toolchain = await probeRaceToolchain(lifecycle);
    }
    services = await startServices({ integration: true, lifecycle });
    report.timings.startup = Date.now() - started;
    // Schema resets and broker outages must never overlap, even with Nx parallelism.
    for (const target of invocation.targets) {
      console.log(`Running identity-api:${target} on run-owned disposable services`);
      lifecycle.check();
      report.results.push(await runPortalIntegrationTarget(target, services.environment, Math.min(30 * 60_000, lifecycle.remaining()), lifecycle));
    }
  } catch (error) {
    if (!services) report.timings.startup = Date.now() - lifecycle.started;
    failure = error;
  }
  finally {
    const started = Date.now();
    lifecycle.beginTeardown();
    try {
      if (services) report.cleanup = await services.close();
      else report.cleanup = { completed: false };
      assert.equal(report.cleanup?.completed, true, 'Integration service teardown was not confirmed');
      lifecycle.check(true);
      lifecycle.signal.throwIfAborted();
      assertIdentity(await identify(), report.identity);
      console.log(JSON.stringify({ check: 'serial-integration-teardown', completed: true }));
    } catch (error) { failure ||= error; }
    report.timings.cleanup = Date.now() - started;
    report.status = failure ? 'failed' : 'passed';
    lifecycle.release();
    if (directory && report.identity) await writeFile(resolve(directory, filename), JSON.stringify(report) + '\n');
  }
  if (failure) throw failure;
  return report;
}

const redisRegressionTag = 'redisbrowserregression';

function serverBuild(binary, expectedTag, lifecycle) {
  lifecycle.check();
  const result = spawnSync('go', ['version', '-m', '-json', binary], {
    cwd: backend, env: cleanEnvironment(), encoding: 'utf8', windowsHide: true,
    timeout: Math.max(1, Math.min(15_000, lifecycle.remaining())),
  });
  assert(!result.error && result.status === 0, 'Could not verify portal API build');
  const info = JSON.parse(result.stdout);
  assert.equal(info.Path, `${identityGoModule}/cmd/server`);
  const settings = new Map(info.Settings.map(({ Key, Value }) => [Key, Value]));
  assert.equal(settings.get('-tags'), expectedTag, 'Unexpected portal API build tags');
  return { go: info.GoVersion, revision: settings.get('vcs.revision'), modified: settings.get('vcs.modified') };
}

async function buildRedisRegression(production, cleanup, lifecycle) {
  lifecycle.check();
  const directory = await mkdtemp(resolve(tmpdir(), 'portal-redis-regression-'));
  cleanup.push(() => rm(directory, { recursive: true, force: true }));
  const binary = resolve(directory, process.platform === 'win32' ? 'regression.exe' : 'regression');
  const result = spawnSync('go', ['build', '-mod=readonly', '-tags', redisRegressionTag, '-o', binary, './cmd/server'], {
    cwd: backend, env: { ...cleanEnvironment(), GOENV: 'off' }, windowsHide: true,
    timeout: Math.max(1, Math.min(120_000, lifecycle.remaining())),
  });
  assert(!result.error && result.status === 0, 'Disposable Redis browser regression build failed');
  assert.deepEqual(serverBuild(binary, redisRegressionTag, lifecycle), production,
    'Redis browser regression and production API builds disagree');
  return binary;
}

// A protected handler returning 401/403 is still mounted. Require actual route
// absence, including direct completions and slash spellings. DELETE /users/me
// alone shares a path with the live profile GET/PATCH and must return 405.
export async function verifyRedisClosure(port, origin) {
  assertLocalOrigin(origin);
  assert(Number.isInteger(port) && port > 0 && port <= 65535);
  const check = async (method, path, expected) => {
    const response = await fetch(`http://127.0.0.1:${port}/api/v1/${path}`, {
      method, headers: { Origin: origin }, redirect: 'error', signal: AbortSignal.timeout(5000),
    });
    await response.arrayBuffer();
    assert.equal(response.status, expected, `Production Redis route check: ${method} ${path}`);
    assert.equal(response.headers.get('cache-control'), 'private, no-store');
    assert(!response.headers.has('set-cookie') && !response.headers.has('dpop-nonce'));
  };
  // Positive controls: a live profile/session guard and login MFA validator,
  // not an empty router, proxy error, disabled API or invalid Origin.
  for (const path of ['users/me', 'users/me/contacts', 'auth/webauthn/keys', 'auth/recovery-codes/status'])
    await check('GET', path, 401);
  await check('POST', 'auth/login/mfa', 400);

  const id = '00000000-0000-4000-8000-000000000001';
  const closed = {
    GET: [
      'admin/capabilities', 'admin/users', `admin/users/${id}`, 'admin/audit-logs', 'admin/audit-logs/verify',
      'admin/ledger/verify', 'admin/legal-holds', 'admin/legal-cases', `admin/legal-cases/${id}`, 'admin/legal-reviews',
      `admin/legal-holds/${id}/reviews`, 'admin/legal-transparency/monthly', `admin/legal-transparency/reports/${id}`,
    ],
    PATCH: [`auth/webauthn/keys/${id}`, `admin/users/${id}/status`],
    PUT: ['users/me/password'],
    DELETE: ['users/me', 'users/me/password', 'users/me/email', 'users/me/phone', 'auth/mfa',
      `auth/webauthn/keys/${id}`, `admin/legal-holds/${id}`],
    POST: [
      'auth/stepup/challenge', 'auth/stepup/verify', 'auth/mfa/generate', 'auth/mfa/verify',
      ...['account-deletion', 'password-change', 'first-passkey', 'mfa-enrollment', 'contact-change', 'contact-removal']
        .flatMap((purpose) => ['challenge', 'verify'].map((stage) => `auth/action-proofs/${purpose}/${stage}`)),
      'auth/webauthn/register/generate-options', 'auth/webauthn/register/verify',
      'auth/enrollment/webauthn/register/generate-options', 'auth/enrollment/webauthn/register/verify',
      'auth/recovery/start', 'auth/mfa/verify-recovery-code', 'auth/recovery-codes/generate',
      'auth/deletion/reclaim/options', 'auth/deletion/reclaim',
      'users/me/phone/send-code', 'users/me/phone/verify', 'users/me/email/send-code', 'users/me/email/verify',
      'auth/privileged/session',
      ...['login', 'reauthentication', 'action-proof'].flatMap((purpose) =>
        ['options', 'verify'].map((stage) => `auth/privileged/${purpose}/${stage}`)),
      ...['redeem', 'options', 'register', 'assert'].map((stage) => `auth/privileged/enrollment/${stage}`),
      ...['options', 'commit', 'receipt'].map((stage) => `auth/privileged/replacement/${stage}`),
      'admin/users/lookup', 'admin/legal-holds', 'admin/preservation-requests', 'admin/legal-inquiry/lookup',
      'admin/legal-cases', `admin/legal-holds/${id}/reviews`, 'admin/legal-transparency/reports',
      ...['revisions', 'reviews', 'close', 'response', 'response/approve', 'response/delivery']
        .map((stage) => `admin/legal-cases/${id}/${stage}`),
      ...['approve', 'download'].map((stage) => `admin/legal-transparency/reports/${id}/${stage}`),
    ],
  };
  for (const [method, paths] of Object.entries(closed)) {
    for (const path of paths) {
      await check(method, path, path === 'users/me' ? 405 : 404);
      await check(method, `${path}/`, 404);
    }
  }
}

export async function startPortalHarness({ admin = false, login = false, firstPasskey = false, sqlSessions = false, privileged = false, sqlSMS = false } = {}) {
  assert(!sqlSMS || sqlSessions && !privileged, 'SMS ownership fixture requires ordinary SQL actions');
  assert.equal(typeof sqlSessions, 'boolean', 'SQL harness mode must be explicit');
  assert.equal(typeof privileged, 'boolean', 'Privileged harness mode must be explicit');
  assert.equal(typeof admin, 'boolean', 'Admin harness mode must be explicit');
  assert.equal(typeof login, 'boolean', 'Login harness mode must be explicit');
  assert.equal(typeof firstPasskey, 'boolean', 'First-passkey harness mode must be explicit');
  assert(!firstPasskey || login && !admin, 'First-passkey probe requires an isolated password-login harness');
  assert(!privileged || (sqlSessions && admin && !login && !firstPasskey), 'Privileged browser requires isolated SQL admin mode');
  assert(!sqlSessions || privileged || (login && !admin && !firstPasskey), 'SQL browser requires a dedicated login harness');
  let apiBinary = resolve(backend, 'bin/identity-api');
  let fixtureBinary = resolve(backend, 'bin/portal-fixture');
  let notifierBinary = resolve(backend, 'bin/deletion-notifier');
  let signerBinary = resolve(backend, 'bin/audit-signer');
  let publisherBinary = resolve(backend, 'bin/admin-audit-publisher');
  let legalBinary = resolve(backend, 'bin/admin-legal');
  await Promise.all([
    access(apiBinary),
    access(fixtureBinary),
    access(notifierBinary),
    ...(admin ? [access(signerBinary), access(publisherBinary), access(legalBinary)] : []),
    access(resolve(workspace, 'apps/web/.next/BUILD_ID')),
    ...(privileged ? [access(resolve(workspace, 'apps/web/.next/standalone/apps/web/server.js'))] : []),
  ]).catch(() => {
    throw new Error(
      'Build web, identity-api, fixture, deletion-notifier, and (for admin mode) audit-signer/admin-audit-publisher/admin-legal before this suite'
    );
  });

  const cleanup = [];
  const children = [];
  const lifecycle = acceptanceLifecycle();
  const waitForPortal = (check, description, timeout) => waitFor(check, description, timeout, lifecycle);
  const responseCounts = new Map();
  const proxyFailures = new Map();
  const secrets = [];
  const routeReferences = new Set();
  const legalReferences = { accounts: new Set(), holds: new Set() };
  const legalSecrets = new Set();
  const rememberLegal = (value) => {
    const values = fixtureSecretValues(value);
    if (value?.metadata) values.push(...Object.values(value.metadata));
    for (const item of value?.items || []) if (typeof item.scope === 'string') values.push(item.scope);
    for (const item of values) legalSecrets.add(item);
    secrets.push(...values);
  };
  const dispose = portalCleanup(cleanup);
  let closing, starting = true;
  const close = () => closing ||= Promise.resolve().then(async () => {
    lifecycle.beginTeardown();
    try {
      const result = await dispose();
      lifecycle.check(true);
      lifecycle.signal.throwIfAborted();
      return result;
    } finally { lifecycle.release(); }
  });
  lifecycle.signal.addEventListener('abort', () => {
    process.exitCode = 1;
    // Startup owns its unwind until its awaited allocators have registered their
    // resources. Draining early could miss a resource still being allocated.
    if (!starting) void close().catch(() => console.error('Disposable portal interrupted; cleanup did not certify success.'));
  }, { once: true });
  const diagnostics = () => {
    console.error(JSON.stringify({ check: 'owned-proxy-failures', counts: Object.fromEntries(proxyFailures) }));
    console.error('Public API response counts:', redactFixtureSecrets(JSON.stringify(Object.fromEntries(responseCounts)), secrets));
    for (const { label, child, output } of children) {
      // Unknown server errors can include narratives, SQL parameters or headers
      // that no fixture-secret allowlist can predict. Never print child output.
      const entries = output.join('').split('\n').flatMap((line) => { try { return [JSON.parse(line)]; } catch { return []; } });
      const errors = entries.filter((entry) => entry.level === 'ERROR').map((entry) => typeof entry.error === 'string' ? entry.error : '').join('\n');
      const categories = failureCategories(errors);
      console.error(JSON.stringify({ process: label, exit: child.exitCode, signal: child.signalCode, categories }));
    }
  };
  const start = (label, command, args, env, cwd = workspace) => {
    lifecycle.check();
    const child = spawn(command, args, {
      cwd,
      env: { ...cleanEnvironment(), ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    const output = [];
    const record = (chunk) => {
      output.push(String(chunk));
      while (output.join('').length > 65_536) output.shift();
    };
    child.stdout.on('data', record);
    child.stderr.on('data', record);
    child.on('error', (error) => record(`process error: ${error.code}`));
    children.push({ label, child, output });
    cleanup.push(async () => {
      if (!child.pid || child.exitCode !== null || child.signalCode !== null) return;
      const exit = once(child, 'exit').catch(() => {});
      child.kill('SIGTERM');
      await Promise.race([exit, delay(10_000, undefined, { ref: false })]);
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL');
        await Promise.race([exit, delay(10_000, undefined, { ref: false })]);
      }
      assert(child.exitCode !== null || child.signalCode !== null, 'A disposable portal process did not stop');
    });
    return child;
  };

  try {
    if (process.platform === 'win32') {
      // Existing Nx Go targets intentionally use extensionless Linux artifact
      // names. Windows CreateProcess needs .exe; do not rename shared build output.
      const parent = resolve(tmpdir(), 'kilo');
      await mkdir(parent, { recursive: true });
      const temporary = await mkdtemp(resolve(parent, 'portal-browser-binaries-'));
      cleanup.push(() => rm(temporary, { recursive: true, force: true }));
      const apiExecutable = resolve(temporary, 'identity-api.exe');
      const fixtureExecutable = resolve(temporary, 'portal-fixture.exe');
      const notifierExecutable = resolve(temporary, 'deletion-notifier.exe');
      const signerExecutable = resolve(temporary, 'audit-signer.exe');
      const publisherExecutable = resolve(temporary, 'admin-audit-publisher.exe');
      const legalExecutable = resolve(temporary, 'admin-legal.exe');
      await Promise.all([copyFile(apiBinary, apiExecutable), copyFile(fixtureBinary, fixtureExecutable), copyFile(notifierBinary, notifierExecutable),
        ...(admin ? [copyFile(signerBinary, signerExecutable), copyFile(publisherBinary, publisherExecutable), copyFile(legalBinary, legalExecutable)] : [])]);
      apiBinary = apiExecutable;
      fixtureBinary = fixtureExecutable;
      notifierBinary = notifierExecutable;
      signerBinary = signerExecutable;
      publisherBinary = publisherExecutable;
      legalBinary = legalExecutable;
    }
    // Only the historical portal (including gallery), first-key and admin
    // journeys need the retired Redis capabilities. Never replace bin/identity-api.
    const production = serverBuild(apiBinary, undefined, lifecycle);
    const historicalRedis = !sqlSessions && !privileged && (!login || firstPasskey || admin);
    const browserBinary = historicalRedis ? await buildRedisRegression(production, cleanup, lifecycle) : apiBinary;
    const contactAdmission = login && !sqlSessions;
    const services = await startPortalServices({ lifecycle, sqlSessions, contactAdmission });
    cleanup.push(services.close);
    const { runID } = services;
    const storeEnv = {
      ...services.environment,
      AUDIT_STREAM_NAME: `PORTAL_BROWSER_AUDIT_${runID}`,
      ...(admin ? { AUDIT_SUBJECT: 'identity.audit.logs' } : {}),
      ENVELOPE_MASTER_KEK: randomBytes(32).toString('base64'),
      ENVELOPE_MASTER_KEK_VERSION: '1',
      ENVELOPE_BLIND_INDEX_PEPPER: randomBytes(32).toString('base64'),
    };
    secrets.push(...secretEnvironmentValues(storeEnv));
    secrets.push(...fixtureSecretValues({ database_url: storeEnv.DATABASE_URL }));
    const fixture = (action, input = {}) => {
      lifecycle.check();
      secrets.push(...fixtureSecretValues(input));
      for (const value of fixtureRouteReferences(input)) routeReferences.add(value);
      const result = spawnSync(fixtureBinary, [action], {
        cwd: backend,
        env: {
          ...cleanEnvironment(),
          ...storeEnv,
          APP_ENV: 'test',
          PORTAL_FIXTURE_ALLOW: '1',
          PORTAL_FIXTURE_RUN_ID: runID,
          PORTAL_FIXTURE_ADMIN: admin ? '1' : '0',
        },
        input: JSON.stringify(input),
        encoding: 'utf8',
        timeout: Math.max(1, Math.min(120_000, lifecycle.remaining())),
        maxBuffer: 128 * 1024,
        windowsHide: true,
      });
      if (result.error || result.status !== 0) console.error(JSON.stringify({
        process: 'Owned portal fixture', exit: result.status, categories: failureCategories(result.stderr),
      }));
      assert(!result.error && result.status === 0,
        `Test-only fixture ${action} failed: ${result.error?.code || `exit ${result.status}`}`);
      let value;
      try {
        value = JSON.parse(result.stdout);
      } catch {
        throw new Error(`Test-only fixture ${action} did not return bounded JSON`);
      }
      secrets.push(...fixtureSecretValues(value));
      for (const reference of fixtureRouteReferences(value)) routeReferences.add(reference);
      if (action.startsWith('admin-legal-')) {
        rememberLegal(value);
        const remember = (object) => {
          if (!object || typeof object !== 'object') return;
          for (const [key, item] of Object.entries(object)) {
            if (/(?:^|_)account_ref$/.test(key) && canonicalUUID(item)) legalReferences.accounts.add(item);
            else if (key === 'hold_id' && canonicalUUID(item)) legalReferences.holds.add(item);
            else remember(item);
          }
        };
        remember(value);
      }
      return value;
    };
    const waitForNoticeCleanup = async (userID, accepted) => {
      let state;
      await waitForPortal(() => {
        state = fixture('deletion-state', { user_id: userID });
        return state.accepted === accepted && state.payloads === 0;
      }, 'relay acceptance bookkeeping and ciphertext cleanup', 15_000);
      return state;
    };
    fixture('migrate');
    Object.assign(storeEnv, fixture('login-policy'));
    secrets.push(...secretEnvironmentValues(storeEnv));
    const adminPolicy = admin ? fixture('admin-policy') : undefined;
    const tls = fixture('tls');
    secrets.push(tls.key);
    const tlsSPKI = createHash('sha256')
      .update(new X509Certificate(tls.cert).publicKey.export({ type: 'spki', format: 'der' }))
      .digest('base64');
    const [apiA, apiB, nextPort] = await freePorts(3);
    const apiPorts = [apiA, apiB];
    let sequence = 0;
    let sessionProbe = 0;
    const routeEvidence = new Map();
    const originEvidence = { unsafe: 0, anonymous: 0, mismatched: 0, referrers: 0, admin: 0, legal: 0 };
    const captures = new Map();
    // Observe the real upstream body before Chromium discards a completed,
    // cancelled fetch. Nothing is replayed, changed, or written to an artifact.
    const captureJSON = (path, method, status) => {
      const key = `${method} ${path}`;
      const adminRead = admin && ((method === 'GET' && [
        '/api/v1/admin/users', '/api/v1/admin/audit-logs', '/api/v1/admin/audit-logs/verify', '/api/v1/admin/ledger/verify', '/api/v1/admin/legal-holds',
      ].includes(path)) || (method === 'GET' && /^\/api\/v1\/admin\/users\/[0-9a-f-]{36}$/.test(path)) ||
        (method === 'POST' && ['/api/v1/admin/users/lookup', '/api/v1/admin/legal-inquiry/lookup',
          '/api/v1/admin/legal-holds', '/api/v1/admin/preservation-requests'].includes(path)) ||
        (method === 'DELETE' && /^\/api\/v1\/admin\/legal-holds\/[0-9a-f-]{36}$/.test(path) && status === 503));
      const sqlSessionRead = sqlSessions && method === 'GET' && path === '/api/v1/users/me' && status === 200;
      const sqlPasskeyOptions = sqlSessions && method === 'POST' && path === '/api/v1/auth/webauthn/login/generate-options' && status === 200;
      assert(adminRead || sqlSessionRead || sqlPasskeyOptions || [
        'POST /api/v1/auth/recovery-codes/generate',
        'POST /api/v1/auth/webauthn/register/verify',
        'POST /api/v1/auth/stepup/verify',
        'POST /api/v1/auth/deletion/reclaim/options',
        'POST /api/v1/auth/deletion/reclaim/',
        'POST /api/v1/auth/login',
        'POST /api/v1/auth/webauthn/login/verify',
      ].includes(key), 'Unsupported response capture');
      assert(!captures.has(key), 'Response capture already armed');
      let timer;
      let finish;
      let settled = false;
      const promise = new Promise((resolve, reject) => {
        finish = (error, value) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          captures.delete(key);
          if (error) reject(new Error('Bounded upstream response capture failed'));
          else resolve(value);
        };
      });
      void promise.catch(() => {});
      timer = setTimeout(() => finish(true), 20_000);
      timer.unref();
      captures.set(key, { status, finish, limit: portalResponseBudget(path, method) });
      return promise;
    };
    cleanup.push(() => {
      for (const capture of captures.values()) capture.finish(true);
    });
    let origin;
    const ingress = httpsServer({ ...tls, minVersion: 'TLSv1.2' }, (request, response) => {
      if (!origin || request.headers.host !== new URL(origin).host) {
        response.writeHead(421).end();
        return;
      }
      const path = new URL(request.url, origin).pathname;
      const api = path === '/api' || path.startsWith('/api/');
      if (path.startsWith('/api/v1/admin/') && request.headers.dpop) {
        originEvidence.admin++;
        if (/^\/api\/v1\/admin\/(?:legal-holds(?:\/[^/]+)?|preservation-requests|legal-inquiry\/lookup)$/.test(path))
          originEvidence.legal++;
        // Chromium omits Origin on same-origin GETs. When present it must be
        // exact; unsafe requests below always require it, matching the real API.
        if (request.headers.origin && request.headers.origin !== origin) originEvidence.mismatched++;
        if (request.headers.referer) originEvidence.referrers++;
      }
      if (api && (request.headers.dpop || anonymousReclaim(path, request.method)) && !['GET', 'HEAD', 'OPTIONS'].includes(request.method)) {
        originEvidence.unsafe++;
        if (anonymousReclaim(path, request.method)) originEvidence.anonymous++;
        if (request.headers.origin !== origin) originEvidence.mismatched++;
        if (request.headers.referer) originEvidence.referrers++;
      }
      const replica = privileged && path === '/api/v1/auth/privileged/session' && request.headers.dpop
        ? sessionProbe % 2 : replicaFor(path, sequence++);
      const upstream = httpRequest(
        {
          hostname: '127.0.0.1',
          port: api ? apiPorts[replica] : nextPort,
          // Don't reuse a potentially stale Next socket for a cold page's bootstrap scripts.
          agent: sqlSessions && path.startsWith('/_next/static/') ? false : undefined,
          method: request.method,
          path: request.url,
          headers: {
            ...request.headers,
            host: new URL(origin).host,
            'x-forwarded-for': request.socket.remoteAddress,
            'x-forwarded-proto': 'https',
            'x-forwarded-host': new URL(origin).host,
          },
          timeout: 15_000,
        },
        (result) => {
          if (!api && path.startsWith('/_next/') && result.statusCode >= 400) {
            const kind = `next-resource-http-${[400,401,403,404,500,502,503,504].includes(result.statusCode) ? result.statusCode : 'other'}`;
            proxyFailures.set(kind, (proxyFailures.get(kind) || 0) + 1);
          }
          if (api) {
            const summary = `${request.method} ${portalRoute(path)} ${result.statusCode}`;
            responseCounts.set(summary, (responseCounts.get(summary) || 0) + 1);
          }
          const key = `${request.method} ${path}`;
          const capture = captures.get(key);
          if (capture && result.statusCode === capture.status) {
            void capturePortalJSON(result, capture.limit).then((value) => {
              if (['/api/v1/admin/legal-holds', '/api/v1/admin/preservation-requests', '/api/v1/admin/legal-inquiry/lookup'].includes(path))
                rememberLegal(value);
              if (path === '/api/v1/admin/legal-holds' || path === '/api/v1/admin/preservation-requests') {
                for (const hold of value.items || [value.hold || value])
                  if (canonicalUUID(hold.id)) legalReferences.holds.add(hold.id);
              }
              capture.finish(false, value);
            }, () => capture.finish(true));
          }
          if (api && result.statusCode >= 200 && result.statusCode < 300) {
            const key = `${request.method} ${portalRoute(path)}`;
            const hits = routeEvidence.get(key) || [0, 0];
            hits[replica]++;
            if (privileged && path === '/api/v1/auth/privileged/session') sessionProbe++;
            routeEvidence.set(key, hits);
          }
          response.writeHead(result.statusCode, result.headers);
          result.pipe(response);
        }
      );
      upstream.on('timeout', () => upstream.destroy());
      upstream.on('error', (error) => {
        const scope = api ? 'api' : path.startsWith('/_next/') ? 'next-resource' : 'next-document';
        const code = ['ECONNRESET','ECONNREFUSED','EPIPE','ETIMEDOUT'].includes(error?.code) ? error.code : 'other';
        const kind = `${scope}-${code}`;
        proxyFailures.set(kind, (proxyFailures.get(kind) || 0) + 1);
        if (!response.headersSent)
          response.writeHead(502, { 'Cache-Control': 'private, no-store' });
        response.end();
      });
      request.on('aborted', () => upstream.destroy());
      request.pipe(upstream);
    });
    ingress.listen(0, '127.0.0.1');
    await once(ingress, 'listening');
    cleanup.push(
      () =>
        new Promise((resolve, reject) => {
          ingress.close((error) => error ? reject(error) : resolve());
          ingress.closeAllConnections();
        })
    );
    origin = `https://localhost:${ingress.address().port}`;
    assertLocalOrigin(origin);
    const mailParent = resolve(tmpdir(), 'kilo');
    await mkdir(mailParent, { recursive: true });
    const temporary = await mkdtemp(resolve(mailParent, 'portal-browser-mail-'));
    cleanup.push(() => rm(temporary, { recursive: true, force: true }));
    const caBundle = resolve(temporary, 'ca.pem');
    // Only the ephemeral public CA is written. Mail, bearer tokens, credentials,
    // private TLS keys, and browser traces never become filesystem artifacts.
    await writeFile(caBundle, tls.ca, { mode: 0o600 });
    const smtpUsername = randomBytes(24).toString('hex');
    const smtpPassword = randomBytes(32).toString('hex');
    const smtpFrom = `notices@${runID}.example.test`;
    secrets.push(smtpUsername, smtpPassword);
    const mail = await startMailSink({
      ...tls, username: smtpUsername, password: smtpPassword, from: smtpFrom,
      runID, origin, acceptFirstPasskey: firstPasskey || sqlSessions && !privileged, acceptMaintenance: sqlSessions && !privileged, onSecrets: (values) => secrets.push(...values),
    });
    cleanup.push(() => mail.close());
    const workerDatabase = fixture('notifier-role');
    const notifierEnvironment = {
      ...storeEnv,
      DATABASE_URL: '',
      APP_ENV: admin ? 'test' : 'production',
      DELETION_NOTIFIER_DATABASE_URL: workerDatabase.database_url,
      DELETION_SMTP_HOST: '127.0.0.1',
      DELETION_SMTP_PORT: String(mail.port),
      DELETION_SMTP_TLS_MODE: 'implicit',
      DELETION_SMTP_USERNAME: smtpUsername,
      DELETION_SMTP_PASSWORD: smtpPassword,
      DELETION_SMTP_FROM: smtpFrom,
      DELETION_SMTP_PUBLIC_ORIGIN: origin,
      PORTAL_ORIGIN: origin,
      DELETION_SMTP_CA_BUNDLE: caBundle,
      DELETION_SMTP_TIMEOUT: '2s',
      DELETION_NOTIFIER_POLL_INTERVAL: '1s',
      DELETION_NOTIFIER_RETRY_BASE: '1s',
      DELETION_NOTIFIER_RETRY_MAX: '2s',
      GDPR_GRACE_PERIOD: '720h',
    };
    secrets.push(...secretEnvironmentValues(notifierEnvironment));
    let notifier;
    const startNotifier = () => {
      assert(!notifier || notifier.exitCode !== null || notifier.signalCode !== null,
        'A notifier process is already running');
      notifier = start('Deletion notifier', notifierBinary, ['run'], notifierEnvironment, backend);
    };
    const stopNotifier = async () => {
      if (!notifier || notifier.exitCode !== null || notifier.signalCode !== null) return;
      const exited = once(notifier, 'exit');
      notifier.kill('SIGTERM');
      await Promise.race([exited, delay(10_000, undefined, { ref: false }).then(() => { throw new Error('Notifier did not stop'); })]);
    };
    const signingKey = () =>
      generateKeyPairSync('ec', { namedCurve: 'P-256' })
        .privateKey.export({ type: 'pkcs8', format: 'pem' })
        .toString();
    const apiEnvironment = {
      ...storeEnv,
      APP_ENV: 'production',
      HOST: '127.0.0.1',
      PORTAL_ORIGIN: origin,
      OIDC_ISSUER: origin,
      OIDC_SIGNING_KEY_ACTIVE_PEM: signingKey(),
      OIDC_SIGNING_KEY_NEXT_PEM: signingKey(),
      OIDC_CLIENTS_JSON: JSON.stringify([
        {
          client_id: 'portal-browser-fixture',
          redirect_uris: [`${origin}/callback`],
          token_endpoint_auth_method: 'none',
          allowed_scopes: ['openid', 'profile'],
        },
      ]),
      WEBAUTHN_RP_ID: 'localhost',
      WEBAUTHN_RP_ORIGINS: origin,
      WEBAUTHN_RP_DISPLAY_NAME: 'Portal Browser Test',
      WEBAUTHN_USER_VERIFICATION: 'required',
      WEBAUTHN_RESIDENT_KEY: 'required',
      WEBAUTHN_MOCK_CHALLENGE_KEY: randomBytes(32).toString('base64'),
      STEPUP_REPLAY_HMAC_KEY: randomBytes(32).toString('base64'),
      SMS_ENABLED: 'false',
      REGISTRATION_ENABLED: 'false',
      LOGIN_ENABLED: login ? 'true' : 'false',
      FIRST_PASSKEY_PROOFS_ENABLED: firstPasskey ? 'true' : 'false',
      FIRST_PASSKEY_PROOFS_EMAIL_ENABLED: firstPasskey ? 'true' : 'false',
      FIRST_PASSKEY_PROOFS_SMS_ENABLED: 'false',
      ...(firstPasskey ? { FIRST_PASSKEY_PROOFS_BINDING_KEY: randomBytes(32).toString('base64') } : {}),
      // First-passkey ownership proofs retain their admitted delivery settings.
      // Password login itself requires no contact-code sender.
      ...(firstPasskey ? {
        LOGIN_CODE_HMAC_KEY: randomBytes(32).toString('base64'),
        LOGIN_SMTP_HOST: '127.0.0.1', LOGIN_SMTP_PORT: String(mail.port),
        LOGIN_SMTP_TLS_MODE: 'implicit', LOGIN_SMTP_USERNAME: smtpUsername,
        LOGIN_SMTP_PASSWORD: smtpPassword, LOGIN_SMTP_FROM: smtpFrom,
        LOGIN_SMTP_CA_BUNDLE: caBundle,
      } : {}),
      ...(contactAdmission ? { CONTACT_ADMISSION_HMAC_KEY: randomBytes(32).toString('base64') } : {}),
      SESSION_COOKIE_NAME: '__Host-session',
      SESSION_COOKIE_SECURE: 'true',
      SESSION_ABSOLUTE_TTL: '2h',
      SESSION_IDLE_TTL: '30m',
      TRUSTED_PROXY_CIDRS: '127.0.0.1/32',
      ADMIN_ENABLED: 'false',
      LEGAL_WORKFLOW_ENABLED: 'false',
      GRPC_ENABLED: 'false',
      GDPR_DELETION_ENABLED: 'true',
      GDPR_GRACE_PERIOD: '720h',
      ...(admin ? {
        APP_ENV: 'test', ADMIN_ENABLED: 'true',
        ADMIN_GOVERNANCE_POLICY_ID: adminPolicy.policy_id,
        ADMIN_ALLOWED_ORIGINS: origin, ADMIN_CONTEXT_RETENTION: '1h', ADMIN_LEGAL_RELEASED_RETENTION: '1h',
        ADMIN_PAGE_SIZE_DEFAULT: '5', ADMIN_PAGE_SIZE_MAX: '20', ADMIN_CHAIN_VERIFY_MAX_LIMIT: '5',
        STEPUP_TOKEN_TTL: '20s',
      } : {}),
    };
    if (contactAdmission) {
      const password = randomBytes(32).toString('hex');
      const grants = (await Promise.all(['contact_admission', 'contact_recovery'].map(
        (name) => readFile(resolve(backend, 'db/roles/' + name + '.sql'), 'utf8')
      ))).join('\n');
      services.contactAdmissionSQL(`CREATE ROLE portal_contact_fixture_api LOGIN NOINHERIT PASSWORD '${password}';
        CREATE ROLE portal_contact_fixture_cleanup NOLOGIN NOINHERIT;
        GRANT USAGE ON SCHEMA public TO portal_contact_fixture_api;
        GRANT SELECT ON public.roles,public.permissions,public.role_permissions,public.user_roles,
          public.username_policy_artifacts,public.username_lookup_keys,public.username_active_policy,
          public.geography_catalogs,public.geography_catalog_state,public.geography_places,
          public.geography_place_versions,public.geography_types,public.legal_holds TO portal_contact_fixture_api;
        GRANT UPDATE(guard) ON public.username_active_policy TO portal_contact_fixture_api;
        GRANT SELECT,UPDATE ON public.users TO portal_contact_fixture_api;
        GRANT SELECT,INSERT,UPDATE,DELETE ON public.webauthn_credentials,public.recovery_codes,public.mfa_totp_enrollments,
          public.private_profile,public.contact_verification_evidence,public.deletion_requests,
          public.deletion_notifications,public.first_passkey_enrollment_action_proofs TO portal_contact_fixture_api;
        GRANT SELECT,INSERT ON public.event_outbox TO portal_contact_fixture_api;
        GRANT EXECUTE ON FUNCTION public.enqueue_security_change(uuid,text,text,timestamptz),public.security_enqueue_ready(text) TO portal_contact_fixture_api;
        INSERT INTO public.security_intent_access(role_name,subject,capability) VALUES('portal_contact_fixture_api','${storeEnv.AUDIT_SUBJECT || 'identity.audit.logs'}','enqueue');
        GRANT USAGE,SELECT ON SEQUENCE public.account_auth_epoch_seq TO portal_contact_fixture_api;
        ${admin ? `GRANT SELECT ON public.legal_governance_baseline,public.legal_governance_policies,
          public.audit_log_chain,public.audit_log_head,public.mvp_audit_logs,public.security_ledger_chain,
          public.security_ledger_head,public.security_event_ledger,public.security_ledger_erasures TO portal_contact_fixture_api;
        GRANT INSERT (id,account_ref,applied_by,review_at,request_kind,idempotency_key,details_encrypted),
          UPDATE (is_active,released_at,released_by) ON public.legal_holds TO portal_contact_fixture_api;
        GRANT INSERT ON public.admin_action_contexts TO portal_contact_fixture_api;
        CREATE POLICY portal_api_admin_receipt_append ON public.event_outbox FOR INSERT TO portal_contact_fixture_api
          WITH CHECK (admin_action AND subject='${storeEnv.AUDIT_SUBJECT}');
        CREATE POLICY portal_api_moderation_lifecycle_append ON public.event_outbox FOR INSERT TO portal_contact_fixture_api
          WITH CHECK (NOT admin_action AND lifecycle_user_id IS NOT NULL
            AND subject IN ('identity.user.suspended','identity.user.updated'));` : ''}
        ${grants.replaceAll(':"api_role"', 'portal_contact_fixture_api').replaceAll(':"cleanup_role"', 'portal_contact_fixture_cleanup')}`);
      const fixtureDB = new URL(storeEnv.DATABASE_URL);
      fixtureDB.username = 'portal_contact_fixture_api';
      fixtureDB.password = password;
      apiEnvironment.DATABASE_URL = fixtureDB.href;
      secrets.push(password, fixtureDB.href);
    }
    let sms;
    if (sqlSessions) {
      const fixtureDB = new URL(storeEnv.DATABASE_URL);
      const database = fixtureDB.pathname.slice(1);
      assert.equal(database, 'portal_browser_'+runID);
      const password = randomBytes(32).toString('hex');
      const fence = randomBytes(32).toString('hex');
      const mount = resolve(temporary,'session-fence');
      await writeFile(mount, fence+'\n', {mode:0o400,flag:'wx'});
      Object.assign(apiEnvironment, {
        SESSION_AUTHORITY_MODE:'sql', SESSION_AUTHORITY_CLUSTER:'identity-acceptance',
        SESSION_AUTHORITY_DATABASE: database, SESSION_AUTHORITY_ROLE:'session_fixture_api',
        SESSION_AUTHORITY_FENCE_ID:fence, SESSION_AUTHORITY_FENCE_FILE:mount,
        SESSION_AUTHORITY_SCOPE_KEY:randomBytes(32).toString('base64url'),
        SESSION_AUTHORITY_CODE_KEY:randomBytes(32).toString('base64url'), SESSION_AUTHORITY_CODE_VERSION:'1',
        SESSION_ABSOLUTE_TTL:'24h',SESSION_IDLE_TTL:'2h',
      });
      if (privileged) Object.assign(apiEnvironment, { T17A_DISPOSABLE_PRIVILEGED_LOGIN: 'true', GOMAXPROCS: '2' });
      else {
        if (sqlSMS) {
          const smsTLS = createFixtureTLS(runID);
          const smsCA = resolve(temporary, 'sms-ca.pem');
          await writeFile(smsCA, smsTLS.ca, { mode: 0o400, flag: 'wx' });
          const smsKey = randomBytes(32).toString('hex');
          const templateId = 1793984;
          secrets.push(smsKey, smsTLS.key);
          sms = await startSMSIRSink({ tls: smsTLS, apiKey: smsKey, templateId, parameter: 'OTP', onSecrets: (values) => secrets.push(...values) });
          cleanup.push(sms.close);
          Object.assign(apiEnvironment, {
            SMS_ENABLED: 'true', SMS_PROVIDER: 'smsir', SMS_IR_KEY_MODE: 'sandbox', SMS_GATEWAY_API_KEY: smsKey,
            SMS_IR_TEMPLATE_ID: String(templateId), SMS_IR_CODE_PARAMETER: 'OTP', SMS_OTP_HASH_PEPPER: randomBytes(32).toString('base64'),
            HTTPS_PROXY: sms.proxyURL, SSL_CERT_FILE: smsCA, NO_PROXY: '127.0.0.1,localhost',
          });
        }
        Object.assign(apiEnvironment, { APP_ENV: 'test', T22A_DISPOSABLE_ACTIONS: 'true',
          CONTACT_ADMISSION_HMAC_KEY: randomBytes(32).toString('base64'),
          LOGIN_CODE_HMAC_KEY: randomBytes(32).toString('base64'),
          LOGIN_SMTP_HOST: '127.0.0.1', LOGIN_SMTP_PORT: String(mail.port), LOGIN_SMTP_TLS_MODE: 'implicit',
          LOGIN_SMTP_USERNAME: smtpUsername, LOGIN_SMTP_PASSWORD: smtpPassword, LOGIN_SMTP_FROM: smtpFrom, LOGIN_SMTP_CA_BUNDLE: caBundle,
          CONTACT_MANAGEMENT_EMAIL_OWNERSHIP_ENABLED: 'true', CONTACT_MANAGEMENT_PROOFS_ENABLED: 'true', CONTACT_MANAGEMENT_PROOFS_EMAIL_ENABLED: 'true',
          CONTACT_MANAGEMENT_BINDING_KEY: randomBytes(32).toString('base64'),
        });
        for (const purpose of ['PASSWORD_CHANGE', 'FIRST_PASSKEY', 'MFA_ENROLLMENT']) {
          apiEnvironment[`${purpose}_PROOFS_ENABLED`] = 'true';
          apiEnvironment[`${purpose}_PROOFS_EMAIL_ENABLED`] = 'true';
          apiEnvironment[`${purpose}_PROOFS_SMS_ENABLED`] = 'false';
          apiEnvironment[`${purpose}_PROOFS_BINDING_KEY`] = randomBytes(32).toString('base64');
        }
      }
      const digest = spawnSync(apiBinary,[],{cwd:backend, env:{...cleanEnvironment(),...apiEnvironment,SESSION_AUTHORITY_MODE:'sql-fingerprint'},
        encoding:'utf8',timeout:10000,maxBuffer:8192});
      assert(digest.status===0 && /^[a-f0-9]{64}\n$/.test(digest.stdout),'Invalid replica configuration fingerprint');
      const grants = await readFile(resolve(backend,'db/roles/session.sql'),'utf8');
      const actions = privileged ? '' : await readFile(resolve(backend,'db/roles/session_actions.sql'),'utf8');
      services.sqlControl.query(`CREATE ROLE session_fixture_api LOGIN NOINHERIT PASSWORD '${password}';
        CREATE ROLE session_fixture_cleanup LOGIN NOINHERIT;
        ALTER DATABASE "${database}" SET identity.session_configuration_v1='${digest.stdout.trim()}';
        ${grants.replaceAll(':"api_role"','session_fixture_api').replaceAll(':"cleanup_role"','session_fixture_cleanup')}
        ${actions.replaceAll(':"api_role"','session_fixture_api')}`);
      services.sqlControl.query("INSERT INTO public.security_intent_access(role_name,subject,capability) VALUES('session_fixture_api','identity.audit.logs','enqueue')");
      if (!privileged) services.sqlControl.query("INSERT INTO public.security_notice_policies(revision,admit_new) VALUES(1,true)");
      if (privileged) {
        const adminPassword = randomBytes(32).toString('hex');
        const enrollmentGrants = await readFile(resolve(backend, 'db/roles/privileged_enrollment.sql'), 'utf8');
        const adminGrants = await readFile(resolve(backend, 'db/roles/privileged_admin.sql'), 'utf8');
        const containmentGrants = await readFile(resolve(backend, 'db/roles/privileged_containment.sql'), 'utf8');
        services.sqlControl.query(`CREATE ROLE portal_fixture_privileged_admin LOGIN NOINHERIT PASSWORD '${adminPassword}';
          CREATE ROLE portal_fixture_containment NOLOGIN NOINHERIT;
          CREATE ROLE portal_fixture_enrollment_operator NOLOGIN NOINHERIT;
          CREATE ROLE portal_fixture_enrollment_verifier NOLOGIN NOINHERIT;
          CREATE ROLE portal_fixture_enrollment_ceremony NOLOGIN NOINHERIT;
          ${enrollmentGrants.replaceAll(':"session_login"', 'session_fixture_api')
            .replaceAll(':"operator_login"', 'portal_fixture_enrollment_operator')
            .replaceAll(':"verifier_login"', 'portal_fixture_enrollment_verifier')
            .replaceAll(':"ceremony_login"', 'portal_fixture_enrollment_ceremony')}
          ${adminGrants.replaceAll(':"admin_login"', 'portal_fixture_privileged_admin')}
          ${containmentGrants.replaceAll(':"containment_role"', 'portal_fixture_containment')}
          CREATE POLICY portal_privileged_admin_receipt_append ON public.event_outbox
            FOR INSERT TO portal_fixture_privileged_admin
            WITH CHECK (admin_action AND subject='identity.audit.logs');
          CREATE POLICY portal_privileged_moderation_lifecycle_append ON public.event_outbox
            FOR INSERT TO portal_fixture_privileged_admin
            WITH CHECK (NOT admin_action AND lifecycle_user_id IS NOT NULL
              AND subject IN ('identity.user.suspended','identity.user.updated'));
          INSERT INTO public.operator_role_notice_binding(login,actor_id,actor_spiffe_id,audit_subject)
          VALUES ('portal_fixture_containment','${randomUUID()}','spiffe://identity.test/operator/browser','identity.audit.logs');`);
        const adminDB = new URL(fixtureDB);
        adminDB.username = 'portal_fixture_privileged_admin';
        adminDB.password = adminPassword;
        apiEnvironment.T17A_ADMIN_DB_ROLE = adminDB.username;
        apiEnvironment.T17A_ADMIN_DATABASE_URL = adminDB.href;
        secrets.push(adminPassword, adminDB.href);
      }
      fixtureDB.username='session_fixture_api'; fixtureDB.password=password;
      apiEnvironment.DATABASE_URL=fixtureDB.href;
      secrets.push(password,fence,fixtureDB.href);
    }
    secrets.push(...secretEnvironmentValues(apiEnvironment));
    let lookupFixture;
    let signer;
    let signerContainer;
    if (admin) {
      const auditEnvironment = { ...apiEnvironment, PORT: '8080', AUDIT_BATCH_SIZE: '20', AUDIT_FLUSH_INTERVAL: '1s' };
      const workers = fixture('admin-worker-roles');
      secrets.push(...fixtureSecretValues({ database_url: workers.signer_database_url }),
        ...fixtureSecretValues({ database_url: workers.publisher_database_url }));
      if (process.platform === 'win32') {
        const image = process.env.ADMIN_BROWSER_SIGNER_IMAGE;
        assert(/^sha256:[0-9a-f]{64}$/.test(image ?? ''),
          'Windows admin acceptance requires a fresh immutable production signer image');
        signerContainer = `portal-signer-${runID}`;
        const database = new URL(workers.signer_database_url);
        const internalDatabase = new URL(services.internalEnvironment.DATABASE_URL);
        database.host = internalDatabase.host;
        const environment = { ...auditEnvironment, DATABASE_URL: database.href,
          NATS_URL: services.internalEnvironment.NATS_URL };
        secrets.push(...fixtureSecretValues({ database_url: database.href }));
        const ownedSigner = createOwnedDockerResource('container', ['--name', signerContainer, '--network', services.network,
          '--entrypoint', '/usr/local/bin/audit-signer',
          ...Object.entries(environment).flatMap(([key, value]) => ['--env', `${key}=${value}`]), image], runID, lifecycle);
        cleanup.push(() => removeOwnedDockerResource(ownedSigner, lifecycle));
        signer = start('Audit signer', 'docker', ['start', '--attach', signerContainer], cleanEnvironment(), backend);
      } else {
        signer = start('Audit signer', signerBinary, [], { ...auditEnvironment, DATABASE_URL: workers.signer_database_url }, backend);
      }
      start('Admin audit publisher', publisherBinary, [], { ...auditEnvironment, DATABASE_URL: workers.publisher_database_url }, backend);
      // The operator creates and erases its synthetic user on the owned fixture DB;
      // API replicas only verify the signed marker. Probe output stays in memory.
      lookupFixture = lookupProbeFixture(spawnSync(legalBinary, ['--operation=lookup-probe'], {
        cwd: backend, env: { ...cleanEnvironment(), ...auditEnvironment, DATABASE_URL: storeEnv.DATABASE_URL }, encoding: 'utf8',
        timeout: 60_000, maxBuffer: 64 * 1024, windowsHide: true,
      }));
      secrets.push(lookupFixture);
      const verification = fixture('admin-legal-probe', { fixture_id: lookupFixture });
      assert(verification.verified && verification.account_deleted && verification.missing_rejected &&
        verification.wrong_rejected && verification.mismatched_key_rejected, 'Real lookup prerequisite checks failed');
      apiEnvironment.ADMIN_LOOKUP_FIXTURE_ID = lookupFixture;
      // The production binary must fail closed with a mismatching fixture, not
      // merely return false from a fake LookupEnabled dependency.
      const rejected = spawnSync(apiBinary, [], {
        cwd: backend, env: { ...cleanEnvironment(), ...apiEnvironment, PORT: String(apiPorts[0]), ADMIN_LOOKUP_FIXTURE_ID: randomUUID() },
        encoding: 'utf8', timeout: 15_000, maxBuffer: 64 * 1024, windowsHide: true,
      });
      assert(!rejected.error && rejected.status !== null && rejected.status !== 0,
        'API accepted an unverified signer fixture or failed to stop');
    }
    const retired = new Set();
    const assertHealthy = () => assert(children.every(({ child }) => retired.has(child) ||
      (child.exitCode === null && child.signalCode === null)), 'A supervised portal process exited');
    if (historicalRedis) {
      const probeEnvironment = { ...apiEnvironment, PORT: String(apiA) };
      // Exercise all six proof issuers with their switches ON against the
      // owned SMTPUTF8 sink. Do not change the historical replicas' settings.
      if (firstPasskey) {
        for (const purpose of ['ACCOUNT_DELETION', 'PASSWORD_CHANGE', 'MFA_ENROLLMENT', 'CONTACT_MANAGEMENT']) {
          probeEnvironment[`${purpose}_PROOFS_ENABLED`] = 'true';
          probeEnvironment[`${purpose}_PROOFS_EMAIL_ENABLED`] = 'true';
          probeEnvironment[purpose === 'CONTACT_MANAGEMENT' ? 'CONTACT_MANAGEMENT_BINDING_KEY' : `${purpose}_PROOFS_BINDING_KEY`] =
            randomBytes(32).toString('base64');
        }
        probeEnvironment.CONTACT_MANAGEMENT_EMAIL_OWNERSHIP_ENABLED = 'true';
        secrets.push(...secretEnvironmentValues(probeEnvironment));
      }
      const probe = start('Production Redis closure', apiBinary, [], probeEnvironment, backend);
      await waitForPortal(async () => {
        assertHealthy();
        try {
          const response = await fetch(`http://127.0.0.1:${apiA}/healthz`, { redirect: 'error', signal: AbortSignal.timeout(1000) });
          return response.ok && (await response.json()).service === 'identity-api';
        } catch { return false; }
      }, 'production Redis API');
      await verifyRedisClosure(apiA, origin);
      assertHealthy();
      const exit = once(probe, 'exit');
      assert(probe.kill('SIGTERM'), 'Production Redis probe did not accept shutdown');
      const [code, signal] = await Promise.race([exit,
        delay(15_000, undefined, { ref: false }).then(() => { throw new Error('Production Redis probe did not stop'); })]);
      assert(process.platform === 'win32' ? signal === 'SIGTERM' : code === 0 && signal === null,
        'Production Redis probe did not shut down cleanly');
      retired.add(probe);
      console.log('Production Redis route closures verified; starting isolated historical Redis browser regressions');
    }
    const apiChildren = [];
    const startAPIs = () => {
      for (const [index, port] of apiPorts.entries()) {
        apiChildren[index] = start(
          `API replica ${index + 1}`,
          browserBinary,
          [],
          { ...apiEnvironment, PORT: String(port) },
          backend
        );
      }
    };
    startAPIs();
    if (!sqlSessions) startNotifier();
    if (privileged) {
      const standalone = resolve(temporary, 'next');
      await cp(resolve(workspace, 'apps/web/.next/standalone'), standalone, { recursive: true });
      const app = resolve(standalone, 'apps/web');
      await cp(resolve(workspace, 'apps/web/.next/static'), resolve(app, '.next/static'), { recursive: true });
      await cp(resolve(workspace, 'apps/web/public'), resolve(app, 'public'), { recursive: true });
      start('Next standalone', process.execPath, [resolve(app, 'server.js')], {
        IDENTITY_T17A_DISPOSABLE_BROWSER: 'true', NODE_ENV: 'production', NEXT_TELEMETRY_DISABLED: '1', HOSTNAME: '127.0.0.1', PORT: String(nextPort),
      }, app);
    } else {
      start(
        'Next production',
        process.execPath,
        [
          resolve(workspace, 'node_modules/next/dist/bin/next'),
          'start',
          '--hostname',
          '127.0.0.1',
          '--port',
          String(nextPort),
        ],
        { NODE_ENV: 'production', NEXT_TELEMETRY_DISABLED: '1' },
        resolve(workspace, 'apps/web')
      );
    }
    for (const [label, port, path] of [
      ['API A', apiPorts[0], privileged ? '/readyz' : '/healthz'],
      ['API B', apiPorts[1], privileged ? '/readyz' : '/healthz'],
      ['production Next', nextPort, '/login'],
    ]) {
      await waitForPortal(async () => {
        assertHealthy();
        try {
          const result = await fetch(`http://127.0.0.1:${port}${path}`, {
            signal: AbortSignal.timeout(1000),
            redirect: 'error',
          });
          await result.arrayBuffer();
          return result.ok;
        } catch {
          return false;
        }
      }, label);
    }
    const stopSignerForDestructiveFixtures = async () => {
      assert(admin && signer && !retired.has(signer), 'No live owned signer to retire');
      assertHealthy();
      const exited = once(signer, 'exit');
      if (signerContainer) docker(['stop', '--time', '10', signerContainer]);
      else assert(signer.kill('SIGTERM'), 'Owned signer did not accept graceful shutdown');
      const [code, signal] = await Promise.race([exited,
        delay(10_000, undefined, { ref: false }).then(() => { throw new Error('Owned signer did not stop'); })]);
      assert(code === 0 && signal === null, 'Owned signer did not exit cleanly');
      retired.add(signer);
    };
    const waitForAPIs = async () => {
      for (const port of apiPorts) await waitForPortal(async () => {
        assertHealthy();
        try {
          const response = await fetch(`http://127.0.0.1:${port}${sqlSessions ? '/readyz' : '/healthz'}`, { signal: AbortSignal.timeout(1000), redirect: 'error' });
          await response.arrayBuffer();
          return response.ok;
        } catch { return false; }
      }, 'owned API configuration');
      await services.sqlControl?.waitForBrowserNetwork();
    };
    const restartAPIs = async () => {
      for (const child of apiChildren) {
        retired.add(child);
        const exited = once(child, 'exit');
        child.kill('SIGTERM');
        await Promise.race([exited, delay(10_000, undefined, { ref: false }).then(() => { throw new Error('Owned API did not stop'); })]);
      }
      startAPIs();
      await waitForAPIs();
    };
    const setLegalLookup = async (enabled) => {
      assert(admin && typeof enabled === 'boolean' && canonicalUUID(lookupFixture), 'Invalid owned legal startup scenario');
      if (enabled) apiEnvironment.ADMIN_LOOKUP_FIXTURE_ID = lookupFixture;
      else delete apiEnvironment.ADMIN_LOOKUP_FIXTURE_ID;
      await restartAPIs();
    };
    const assertPrivateLogs = () => {
      for (const { label, output } of children) {
        const summary = privateLogSummary(output.join(''), secrets);
        if (summary.matches) console.error(JSON.stringify({ check: 'supervised-log-privacy', process: label, ...summary }));
        assert(summary.matches === 0, 'Private fixture material entered supervised process logs');
      }
    };
    const waitForAdminDelivery = async () => {
      assert(admin, 'Admin delivery requires explicit harness mode');
      let state;
      await waitForPortal(() => {
        assertHealthy();
        state = fixture('admin-delivery');
        return state.pending === 0 && state.signed > 0;
      }, 'real admin outbox delivery and canonical-v2 signing', 30_000);
      return state;
    };
    await services.sqlControl?.waitForBrowserNetwork();
    lifecycle.check();
    starting = false;
    return { runID, origin, tlsSPKI, fixture, mail, sms, captureJSON, sqlSessions, sqlControl:services.sqlControl, restartAPIs, waitForAPIs, startNotifier, stopNotifier, waitForNoticeCleanup, waitForAdminDelivery, assertHealthy, assertPrivateLogs, setLegalLookup, stopSignerForDestructiveFixtures, routeEvidence, originEvidence, close, diagnostics, secrets, routeReferences, legalReferences, legalSecrets };
  } catch (error) {
    try { diagnostics(); } finally { await close(); }
    throw error;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try { await runPortalIntegrationSuites({ invocation: integrationInvocation(process.argv.slice(2)) }); }
  catch (error) { console.error(browserFailure(error, 'serial-integration')); process.exitCode = 1; }
}
