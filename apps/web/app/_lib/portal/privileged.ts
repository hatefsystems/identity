import { nonzeroUUID } from '../admin/validation';
import { browserKey, signProof, type BrowserKey } from './dpop';
import { PortalError, throwIfAborted } from './errors';
import { emptyResponse, readResponse } from './json-response';
import { boolean, identifier, record, timestamp } from './validation';
import { assertionOptions, creationOptions, createPasskey, usePasskey } from './webauthn';

const base = '/api/v1/auth/privileged';
const ceremonyWindow = 5 * 60 * 1000;
type Route =
  | 'login/options' | 'login/verify' | 'session'
  | 'reauthentication/options' | 'reauthentication/verify'
  | 'enrollment/redeem' | 'enrollment/options' | 'enrollment/register' | 'enrollment/assert'
  | 'replacement/options' | 'replacement/commit' | 'replacement/receipt';
type Operation = { account: string; operation: string };
export type HardwareSlot = 1 | 2;
type LoginResult = { kind: 'session' } | { kind: 'mfa'; deadline: string };
type Exchange = { wire: unknown; response: Response };

function exact(wire: unknown, keys: string[]) {
  const data = record(wire);
  if (Object.keys(data).length !== keys.length || keys.some((key) => !Object.hasOwn(data, key)))
    throw new PortalError('invalid_response');
  return data;
}

function noContent(exchange: Exchange) {
  if (exchange.response.status !== 204) throw new PortalError('invalid_response');
  emptyResponse(exchange.wire);
}

function ceremonyDeadline(value: unknown, requestedAt: number) {
  const now = Date.now();
  const wall = Math.min(Date.parse(timestamp(value)), requestedAt + ceremonyWindow);
  const monotonic = performance.now() + wall - now;
  const remaining = () => Math.min(wall - Date.now(), monotonic - performance.now());
  if (remaining() < 1) throw new PortalError('challenge_invalid');
  return remaining;
}

async function signedHardware(wire: unknown, deadline: unknown, requestedAt: number, signal: AbortSignal, create = false) {
  const remaining = ceremonyDeadline(deadline, requestedAt);
  const envelope = { publicKey: wire };
  const controller = new AbortController();
  const cancel = () => controller.abort();
  const timer = window.setTimeout(cancel, Math.floor(remaining()));
  signal.addEventListener('abort', cancel, { once: true });
  try {
    throwIfAborted(signal);
    const host = window.location.hostname;
    let result;
    if (create) {
      const options = creationOptions(envelope);
      if (options.rp.id !== host || options.attestation !== 'direct' ||
        options.authenticatorSelection?.userVerification !== 'required' || options.user.id.byteLength !== 16)
        throw new PortalError('invalid_response');
      options.timeout = Math.min(options.timeout ?? ceremonyWindow, Math.floor(remaining()));
      result = await createPasskey(options, controller.signal);
    } else {
      const options = assertionOptions(envelope, true);
      const raw = record(wire);
      if (options.rpId !== host || raw.userVerification !== 'required' || options.allowCredentials?.length !== 1)
        throw new PortalError('invalid_response');
      result = await usePasskey(envelope, controller.signal, false, true);
    }
    if (remaining() < 1) throw new PortalError('challenge_invalid');
    throwIfAborted(signal);
    return result;
  } catch (error) {
    throwIfAborted(signal);
    if (remaining() < 1) throw new PortalError('challenge_invalid');
    throw error;
  } finally {
    clearTimeout(timer);
    signal.removeEventListener('abort', cancel);
  }
}

// This coordinator holds only a privileged parent and preauth in document
// memory. The ordinary portal cannot use either as its own session binding.
export class PrivilegedCeremonyClient {
  #key?: BrowserKey;
  #parent?: { account: string; sid: string };
  #mfa?: { account: string; handle: string; deadline: string; validFor: () => number };

  clearAuthority(): void {
    this.#parent = undefined;
    this.#mfa = undefined;
    this.#key = undefined;
  }

  async #post(path: Route | 'mfa', body: object, signal: AbortSignal, sid?: string): Promise<Exchange> {
    const key = this.#key ?? await browserKey(true, signal);
    throwIfAborted(signal);
    this.#key = key;
    const url = window.location.origin + (path === 'mfa' ? '/api/v1/auth/login/mfa' : `${base}/${path}`);
    const payload = JSON.stringify(body);
    const send = async (nonce?: string) => {
      const proof = await signProof(key, 'POST', url, nonce);
      throwIfAborted(signal);
      try {
        return await fetch(url, {
          method: 'POST', credentials: 'same-origin', redirect: 'error', cache: 'no-store', signal,
          headers: {
            'Content-Type': 'application/json', DPoP: proof,
            ...(sid ? { 'X-Portal-Session': sid } : {}),
          },
          body: payload,
        });
      } catch {
        throwIfAborted(signal);
        throw new PortalError('network_error', 0, true);
      }
    };
    let response = await send();
    let wire = await readResponse(response, signal);
    if (response.status === 401 && wire && record(wire).error === 'use_dpop_nonce') {
      const nonce = identifier(response.headers.get('DPoP-Nonce'), 256);
      response = await send(nonce);
      wire = await readResponse(response, signal);
    }
    if (!response.ok) {
      const error = wire ? record(wire).error : undefined;
      if (response.status === 403 || response.status === 401)
        throw new PortalError('privileged_authority_denied', response.status);
      throw new PortalError(error === 'outcome_unknown' ? 'outcome_unknown' : 'temporarily_unavailable', response.status, response.status >= 500);
    }
    throwIfAborted(signal);
    return { response, wire };
  }

  async login(account: string, device: string, signal: AbortSignal): Promise<LoginResult> {
    this.clearAuthority();
    const requestedAt = Date.now();
    const options = exact((await this.#post('login/options', { account, device }, signal)).wire, ['attempt', 'assertion', 'deadline']);
    const response = await signedHardware(options.assertion, options.deadline, requestedAt, signal);
    const completed = await this.#post('login/verify', { account, operation: nonzeroUUID(options.attempt), response }, signal);
    if (completed.response.status === 200) {
      const pending = exact(completed.wire, ['status', 'preauthentication', 'expires_at']);
      if (pending.status !== 'mfa_required') throw new PortalError('invalid_response');
      const deadline = timestamp(pending.expires_at);
      this.#mfa = { account, deadline, handle: identifier(pending.preauthentication, 1024), validFor: ceremonyDeadline(deadline, requestedAt) };
      return { kind: 'mfa', deadline };
    }
    await this.#completeLogin(account, completed, signal);
    return { kind: 'session' };
  }

  async finishMFA(code: string, signal: AbortSignal): Promise<void> {
    const mfa = this.#mfa;
    this.#mfa = undefined;
    if (!mfa || mfa.validFor() < 1) throw new PortalError('challenge_invalid');
    if (!/^\d{6}$/.test(code)) throw new PortalError('invalid_request');
    const completed = await this.#post('mfa', { preauthentication: mfa.handle, code }, signal);
    await this.#completeLogin(mfa.account, completed, signal);
  }

  async #completeLogin(account: string, completed: Exchange, signal: AbortSignal) {
    noContent(completed);
    const sid = nonzeroUUID(completed.response.headers.get('X-Portal-Session'));
    if (completed.response.headers.get('X-Portal-Subject') !== account) throw new PortalError('invalid_response');
    const state = exact((await this.#post('session', { account }, signal, sid)).wire, ['session_id', 'authenticated_at', 'expires_at']);
    if (state.session_id !== sid || Date.parse(timestamp(state.authenticated_at)) >= Date.parse(timestamp(state.expires_at)) ||
      Date.parse(timestamp(state.expires_at)) <= Date.now()) throw new PortalError('invalid_response');
    this.#parent = { account, sid };
  }

  async reauthenticate(signal: AbortSignal): Promise<void> {
    const parent = this.#parent;
    if (!parent) throw new PortalError('privileged_authority_denied');
    const { account, sid } = parent;
    const requestedAt = Date.now();
    const options = exact((await this.#post('reauthentication/options', { account }, signal, sid)).wire, ['attempt', 'assertion', 'deadline']);
    const response = await signedHardware(options.assertion, options.deadline, requestedAt, signal);
    noContent(await this.#post('reauthentication/verify', { account, operation: nonzeroUUID(options.attempt), response }, signal, sid));
  }

  async redeem(scope: Operation, authorization: string, signal: AbortSignal): Promise<void> {
    noContent(await this.#post('enrollment/redeem', { ...scope, authorization }, signal));
  }

  async register(scope: Operation, slot: HardwareSlot, profile: string, signal: AbortSignal): Promise<string> {
    const requestedAt = Date.now();
    const options = exact((await this.#post('enrollment/options', { ...scope, slot, purpose: 'register' }, signal)).wire, ['creation', 'deadline']);
    const response = await signedHardware(options.creation, options.deadline, requestedAt, signal, true);
    return nonzeroUUID(exact((await this.#post('enrollment/register', { ...scope, profile, response }, signal)).wire, ['device']).device);
  }

  async assert(scope: Operation, slot: HardwareSlot, purpose: 'possess' | 'grant', signal: AbortSignal): Promise<void> {
    const requestedAt = Date.now();
    const options = exact((await this.#post('enrollment/options', { ...scope, slot, purpose }, signal)).wire, ['assertion', 'deadline']);
    const response = await signedHardware(options.assertion, options.deadline, requestedAt, signal);
    noContent(await this.#post('enrollment/assert', { ...scope, purpose, response }, signal));
  }

  async authorizeReplacement(scope: Operation, device: string, signal: AbortSignal): Promise<HardwareSlot> {
    const requestedAt = Date.now();
    const options = exact((await this.#post('replacement/options', { ...scope, device }, signal)).wire, ['slot', 'assertion', 'deadline']);
    if (options.slot !== 1 && options.slot !== 2) throw new PortalError('invalid_response');
    const response = await signedHardware(options.assertion, options.deadline, requestedAt, signal);
    noContent(await this.#post('enrollment/assert', { ...scope, purpose: 'survivor', response }, signal));
    return options.slot;
  }

  async commitReplacement(scope: Operation, signal: AbortSignal): Promise<void> {
    noContent(await this.#post('replacement/commit', scope, signal));
    this.clearAuthority();
  }

  async replacementCommitted(scope: Operation, signal: AbortSignal): Promise<boolean> {
    const confirmed = boolean(exact((await this.#post('replacement/receipt', scope, signal)).wire, ['committed']).committed);
    if (confirmed) this.clearAuthority();
    return confirmed;
  }
}
