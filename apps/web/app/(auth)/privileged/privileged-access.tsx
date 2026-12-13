'use client';

import { Button, Input } from '@hatef/ui';
import { useTranslations } from 'next-intl';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { nonzeroUUID } from '../../_lib/admin/validation';
import { normalizeNumericInput } from '../../_lib/numeric-input';
import { PortalError, throwIfAborted } from '../../_lib/portal/errors';
import {
  clearSensitiveViews,
  invalidateOtherTabs,
  onOtherTabInvalidation,
} from '../../_lib/portal/invalidation';
import { PrivilegedCeremonyClient, type HardwareSlot } from '../../_lib/portal/privileged';

type Scope = { account: string; operation: string };
type Mode = 'home' | 'login' | 'enroll' | 'replace' | 'lost' | 'mfa' | 'session';
type EnrollmentStage = 'primaryRegister' | 'primaryPossess' | 'backupRegister' | 'backupPossess' | 'primaryGrant' | 'backupGrant';
type ReplacementStage = 'replacementRegister' | 'replacementPossess' | 'replacementCommit' | 'receipt';
type Step =
  | { stage: Mode }
  | { stage: EnrollmentStage; scope: Scope }
  | { stage: ReplacementStage; scope: Scope; slot: HardwareSlot };
type Status = 'working' | 'cancelled' | 'invalid' | 'expired' | 'denied' | 'unconfirmed' |
  'admitted' | 'fresh' | 'withdrawn' | 'grantPending' | 'noReceipt' | 'replaced';
type Field = 'account' | 'device' | 'operation' | 'authorization' | 'profile' | 'code';

const actions = ['login', 'enroll', 'replace', 'lost'] as const;
const inputs: Partial<Record<Step['stage'], Field[]>> = {
  login: ['account', 'device'],
  enroll: ['account', 'operation', 'authorization'],
  replace: ['account', 'device'],
  mfa: ['code'],
  primaryRegister: ['profile'],
  backupRegister: ['profile'],
  replacementRegister: ['profile'],
};
const enrollmentSteps: Record<EnrollmentStage, [HardwareSlot, 'register' | 'possess' | 'grant', EnrollmentStage | null]> = {
  primaryRegister: [1, 'register', 'primaryPossess'],
  primaryPossess: [1, 'possess', 'backupRegister'],
  backupRegister: [2, 'register', 'backupPossess'],
  backupPossess: [2, 'possess', 'primaryGrant'],
  primaryGrant: [1, 'grant', 'backupGrant'],
  backupGrant: [2, 'grant', null],
};
const buttonClass = 'h-auto min-h-11 w-full whitespace-normal';

function field(data: FormData, name: Field): string {
  const value = data.get(name);
  if (typeof value !== 'string') throw new PortalError('invalid_request');
  try {
    if (name === 'authorization') {
      if (/^[A-Za-z0-9_-]{43}$/.test(value)) return value;
    } else if (name === 'code') {
      const code = normalizeNumericInput(value);
      if (/^\d{6}$/.test(code)) return code;
    } else return nonzeroUUID(value);
  } catch {
    throw new PortalError('invalid_request');
  }
  throw new PortalError('invalid_request');
}

export function PrivilegedAccess() {
  const t = useTranslations('privileged');
  const [hydrated, setHydrated] = useState(false);
  const [step, setStep] = useState<Step>({ stage: 'home' });
  const [status, setStatus] = useState<{ key: Status }>();
  const [staged, setStaged] = useState<Partial<Record<HardwareSlot, string>>>({});
  const [busy, setBusy] = useState(false);
  const client = useRef(new PrivilegedCeremonyClient());
  const active = useRef<AbortController | null>(null);
  const form = useRef<HTMLFormElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const initialButton = useRef<HTMLButtonElement>(null);
  const mfaExpiry = useRef<number | undefined>(undefined);
  const moved = useRef(false);

  function clear(message?: Status) {
    active.current?.abort();
    active.current = null;
    client.current.clearAuthority();
    window.clearTimeout(mfaExpiry.current);
    form.current?.reset();
    setBusy(false);
    setStep({ stage: 'home' });
    setStaged({});
    setStatus(message ? { key: message } : undefined);
    clearSensitiveViews();
  }

  useEffect(() => {
    setHydrated(true);
    const installed = client.current;
    const withdraw = () => clear('withdrawn');
    const unsubscribe = onOtherTabInvalidation(withdraw);
    const clearCode = () => {
      if (document.hidden && form.current?.elements.namedItem('code')) form.current.reset();
    };
    window.addEventListener('pagehide', withdraw);
    document.addEventListener('visibilitychange', clearCode);
    return () => {
      active.current?.abort();
      installed.clearAuthority();
      clearTimeout(mfaExpiry.current);
      unsubscribe();
      window.removeEventListener('pagehide', withdraw);
      document.removeEventListener('visibilitychange', clearCode);
    };
  }, []);

  useEffect(() => {
    if (moved.current) {
      if (step.stage === 'home') initialButton.current?.focus();
      else heading.current?.focus();
    }
  }, [step.stage]);

  async function advance(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (active.current) return;
    const data = new FormData(event.currentTarget);
    event.currentTarget.reset();
    const controller = new AbortController();
    const { signal } = controller;
    active.current = controller;
    setBusy(true);
    setStatus({ key: 'working' });
    const flow = client.current;
    let next: Step = step;
    let message: Status | undefined;
    try {
      if (step.stage === 'login') {
        const signed = await flow.login(field(data, 'account'), field(data, 'device'), signal);
        throwIfAborted(signal);
        if (signed.kind === 'mfa') {
          next = { stage: 'mfa' };
          mfaExpiry.current = window.setTimeout(() => clear('expired'), Math.max(0, Date.parse(signed.deadline) - Date.now()));
        } else {
          invalidateOtherTabs();
          next = { stage: 'session' };
          message = 'admitted';
        }
      } else if (step.stage === 'mfa') {
        await flow.finishMFA(field(data, 'code'), signal);
        throwIfAborted(signal);
        window.clearTimeout(mfaExpiry.current);
        invalidateOtherTabs();
        next = { stage: 'session' };
        message = 'admitted';
      } else if (step.stage === 'session') {
        await flow.reauthenticate(signal);
        message = 'fresh';
      } else if (step.stage === 'enroll') {
        const scope = { account: field(data, 'account'), operation: field(data, 'operation') };
        await flow.redeem(scope, field(data, 'authorization'), signal);
        next = { stage: 'primaryRegister', scope };
      } else if (step.stage === 'replace') {
        const scope = { account: field(data, 'account'), operation: crypto.randomUUID() };
        const slot = await flow.authorizeReplacement(scope, field(data, 'device'), signal);
        next = { stage: 'replacementRegister', scope, slot };
      } else if ('scope' in step) {
        const { stage, scope } = step;
        if (stage === 'receipt' || stage === 'replacementCommit') {
          if (stage === 'receipt' && !await flow.replacementCommitted(scope, signal)) {
            message = 'noReceipt';
          } else {
            if (stage === 'replacementCommit') await flow.commitReplacement(scope, signal);
            throwIfAborted(signal);
            invalidateOtherTabs();
            clearSensitiveViews();
            next = { stage: 'home' };
            message = 'replaced';
          }
        } else if (stage === 'replacementRegister' || stage === 'replacementPossess') {
          const { slot } = step;
          if (stage === 'replacementRegister') {
            const device = await flow.register(scope, slot, field(data, 'profile'), signal);
            throwIfAborted(signal);
            setStaged({ [slot]: device });
            next = { stage: 'replacementPossess', scope, slot };
          } else {
            await flow.assert(scope, slot, 'possess', signal);
            next = { stage: 'replacementCommit', scope, slot };
          }
        } else {
          const [slot, purpose, after] = enrollmentSteps[stage];
          if (purpose === 'register') {
            const device = await flow.register(scope, slot, field(data, 'profile'), signal);
            throwIfAborted(signal);
            setStaged((current) => ({ ...current, [slot]: device }));
          }
          else await flow.assert(scope, slot, purpose, signal);
          next = after ? { stage: after, scope } : { stage: 'home' };
          if (!after) message = 'grantPending';
        }
      }
    } catch (failure) {
      if (signal.aborted) return;
      const error = failure instanceof PortalError ? failure : new PortalError('temporarily_unavailable', 0, true);
      if (error.code === 'invalid_request') message = 'invalid';
      else if (error.code === 'challenge_invalid') message = 'expired';
      else if (error.code === 'cancelled') message = 'cancelled';
      else if (error.uncertain) message = 'unconfirmed';
      else message = 'denied';
      if (step.stage === 'replacementCommit' && error.uncertain) {
        next = { ...step, stage: 'receipt' };
      } else if (step.stage === 'session' || step.stage === 'mfa') {
        if (step.stage === 'session' || error.code !== 'invalid_request') {
          clear(message);
          return;
        }
      }
    } finally {
      if (active.current === controller) {
        active.current = null;
        setBusy(false);
      }
    }
    if (!signal.aborted) {
      setStep(next);
      setStatus(message ? { key: message } : undefined);
      if (next.stage === 'home') setStaged({});
    }
  }

  if (!hydrated) return null;
  const stage = step.stage;
  const prompt = stage === 'replace' ? 'survivor' : stage === 'session' ? 'admitted' : stage === 'home' ? 'title' : stage;
  const refs = ([1, 2] as const).filter((slot) => staged[slot]);
  return (
    <div className="space-y-4">
      {stage === 'home' ? (
        <div className="grid gap-3">
          {actions.map((action) => (
            <Button key={action} type="button" ref={action === 'login' ? initialButton : undefined}
              className={buttonClass} variant="outline" onClick={() => {
                moved.current = true;
                setStatus(undefined);
                setStep({ stage: action });
              }}>
              {t(action)}
            </Button>
          ))}
        </div>
      ) : (
        <>
          <h2 ref={heading} tabIndex={-1} className="text-base font-semibold outline-none">{t(prompt)}</h2>
          {stage === 'lost' ? (
            <>
              <p>{t('hardwareLoss')}</p>
              <p>{t('totalLoss')}</p>
              <Button type="button" className={buttonClass} onClick={() => setStep({ stage: 'replace' })}>{t('replace')}</Button>
            </>
          ) : (
            <form ref={form} method="post" aria-label={t(prompt)} className="space-y-4" onSubmit={(event) => void advance(event)}>
              {stage === 'enroll' && <p>{t('independence')}</p>}
              {inputs[stage]?.map((name) => (
                <label key={name} className="block space-y-1 text-sm font-medium">
                  <span>{t(name)}</span>
                  <Input name={name} dir="ltr" maxLength={name === 'authorization' ? 43 : name === 'code' ? 6 : 36} required
                    type={name === 'authorization' || name === 'code' ? 'password' : 'text'}
                    inputMode={name === 'code' ? 'numeric' : 'text'} autoComplete="off" spellCheck={false} />
                </label>
              ))}
              <Button className={buttonClass} type="submit" disabled={busy}>
                {t(stage === 'session' ? 'reauthenticate' : stage === 'receipt' ? 'receipt' : 'continue')}
              </Button>
            </form>
          )}
          {'scope' in step && refs.length > 0 && (
            <details className="space-y-2 rounded-md border px-3 py-2 text-sm">
              <summary className="min-h-11 cursor-pointer py-3">{t('witnessReferences')}</summary>
              <dl className="space-y-1">
                <dt>{t('operation')}</dt>
                <dd className="break-all"><bdi dir="ltr">{step.scope.operation}</bdi></dd>
                {refs.map((slot) => (
                  <div key={slot}>
                    <dt>{t('slot' in step ? 'replacementReference' : slot === 1 ? 'primaryReference' : 'backupReference')}</dt>
                    <dd className="break-all"><bdi dir="ltr">{staged[slot]}</bdi></dd>
                  </div>
                ))}
              </dl>
            </details>
          )}
          <Button className={buttonClass} type="button" variant="outline" onClick={() => {
            if (active.current && step.stage === 'replacementCommit') {
              active.current.abort();
              active.current = null;
              setBusy(false);
              setStep({ ...step, stage: 'receipt' });
              setStatus({ key: 'unconfirmed' });
            } else clear(busy ? 'cancelled' : undefined);
          }}>
            {t(stage === 'lost' ? 'back' : 'cancel')}
          </Button>
        </>
      )}
      <p role="status" aria-live="polite" aria-atomic="true" className="text-sm text-muted-foreground">
          {status ? t(status.key) : ''}
      </p>
    </div>
  );
}
