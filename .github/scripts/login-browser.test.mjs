import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { fixtureSecretValues, portalRoute, replicaFor } from './portal-harness.mjs';
import { assertLoginChallenge, loginJourneys } from './login-browser.mjs';

const expires = '2026-11-20T16:30:00.123456789Z';

test('bound MFA challenge contains no destination, session or unexpected authority', () => {
  const value = { status: 'mfa_required', preauthentication: randomBytes(32).toString('base64url'), expires_at: expires };
  assert.equal(assertLoginChallenge(value), value);
  for (const field of ['email', 'username', 'session', 'password', 'challenge'])
    assert.throws(() => assertLoginChallenge({ ...value, [field]: 'private' }));
  assert.throws(() => assertLoginChallenge({ ...value, preauthentication: 'invalid' }));
  assert.throws(() => assertLoginChallenge({ status: 'code_requested', challenge: value.preauthentication, expires_at: expires }));
});

test('credential matrix keeps every explicit primary and bound MFA journey with no delivered-code success', () => {
  assert.deepEqual(loginJourneys, [
    { credentials: 'password-only', method: 'password', mfa: false, role: 'ordinary' },
    { credentials: 'passkey-only', method: 'passkey', mfa: true, role: 'support' },
    { credentials: 'dual', method: 'password', mfa: true, role: 'support' },
  ]);
});

test('login capabilities and credential fixture values stay private but routes remain sanitized', () => {
  const values = { username: 'private-account', phone: '+989123456789', password: 'private password',
    preauthentication: 'private-preauth', challenge: 'private-challenge', code: '012345', expires_at: expires };
  const secrets = fixtureSecretValues(values);
  for (const field of ['username', 'phone', 'password', 'preauthentication', 'challenge', 'code']) assert(secrets.includes(values[field]));
  assert(!secrets.includes(expires));
  for (const path of ['/api/v1/auth/login', '/api/v1/auth/login/code/request', '/api/v1/auth/login/code/verify', '/api/v1/auth/login/mfa']) {
    assert.equal(portalRoute(path + '?private=secret'), path);
    assert(!portalRoute(path + '/private-capability').includes('private-capability'));
  }
  assert.equal(replicaFor('/api/v1/auth/login/code/verify', 0), 1);
});
