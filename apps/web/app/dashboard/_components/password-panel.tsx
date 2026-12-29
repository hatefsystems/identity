'use client';

import { Button, Input, Label } from '@hatef/ui';
import { useTranslations } from 'next-intl';
import { useId, useRef, useState } from 'react';
import type { Message } from '../../../i18n/messages';
import type { PasswordOperation } from '../../_lib/portal/client';
import type { StepUpGrant } from '../../_lib/portal/contracts';
import { errorMessage, PortalError, throwIfAborted } from '../../_lib/portal/errors';
import { useDisplayPreferences } from '../../../i18n/provider';
import { controlClass, Feedback, inputClass, Panel } from './controls';
import { usePortal } from './portal-provider';
import { StepUpDialog } from './step-up-dialog';

export function PasswordPanel() {
  const t = useTranslations('security.password');
  const { client, profile, updateProfile } = usePortal();
  const { locale } = useDisplayPreferences();
  const [action, setAction] = useState<PasswordOperation | null>(null);
  const [blocked, setBlocked] = useState(false);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<Message>('');
  const [status, setStatus] = useState<Message>('');
  const pending = useRef<PasswordOperation | null>(null);
  const confirmation = useRef<((password: string) => void) | null>(null);
  const form = useRef<HTMLFormElement>(null);
  const id = useId();

  if (profile.password_configured === undefined) return null;
  const choices: PasswordOperation[] = profile.password_configured ? ['change', 'remove'] : ['add'];

  function open(operation: PasswordOperation) {
    if (pending.current || blocked) return;
    pending.current = operation;
    setError('');
    setStatus('');
    setAction(operation);
  }

  function close() {
    form.current?.reset();
    pending.current = null;
    setAction(null);
  }

  async function authorize(grant: StepUpGrant, signal: AbortSignal) {
    const operation = pending.current;
    if (!operation || operation !== action) throw new PortalError('session_changed', 409);
    throwIfAborted(signal);
    const password = await new Promise<string>((resolve, reject) => {
      const finish = () => {
        clearTimeout(timer);
        signal.removeEventListener('abort', abort);
        confirmation.current = null;
        form.current?.reset();
      };
      const abort = () => {
        finish();
        reject(new PortalError('grant_expired'));
      };
      const timer = setTimeout(abort, Math.max(0, grant.deadline - Date.now()));
      signal.addEventListener('abort', abort, { once: true });
      confirmation.current = (secret) => {
        finish();
        resolve(secret);
      };
    }).catch((failure: unknown) => {
      if (!signal.aborted) {
        setError(errorMessage(failure));
        close();
      }
      throw failure;
    });
    throwIfAborted(signal);
    let sent = false;
    try {
      await client.mutatePassword(operation, password, grant, signal, locale, () => {
        sent = true;
        setBlocked(true);
      });
      if (!signal.aborted) {
        setBlocked(false);
        setStatus({ key: 'security.password.unchanged' });
      }
    } catch (failure) {
      const uncertain = sent && (signal.aborted || !(failure instanceof PortalError) || failure.uncertain);
      if (uncertain) {
        close();
      } else {
        setBlocked(false);
        throw failure;
      }
    }
  }

  async function check() {
    if (checking) return;
    setChecking(true);
    setError('');
    try {
      updateProfile(await client.bootstrap());
      setBlocked(false);
      setStatus({ key: 'security.password.checked' });
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setChecking(false);
    }
  }

  return (
    <Panel title={t('title')}>
      <p>{t(profile.password_configured ? 'configured' : 'absent')}</p>
      <Feedback error={blocked && !action ? { key: 'security.password.uncertain' } : error} status={status} />
      <div className="flex flex-wrap gap-2">
        {blocked ? (
          <Button type="button" className={controlClass} disabled={checking || !!action} onClick={() => void check()}>
            {t('check')}
          </Button>
        ) : choices.map((operation) => (
          <Button type="button" key={operation} className={controlClass} onClick={() => open(operation)}>
            {t(operation)}
          </Button>
        ))}
      </div>
      {action && (
        <StepUpDialog
          title={t(action)}
          description={t('verify')}
          passwordOperation={action}
          layout="review"
          onCancel={close}
          onAuthorized={authorize}
          verifiedStatus={{ key: 'security.password.review' }}
          verifiedContent={(
            <form ref={form} id={id} className="space-y-3" onSubmit={(event) => {
              event.preventDefault();
              const fields = new FormData(event.currentTarget);
              const value = action === 'remove' ? '' : String(fields.get('new-password') ?? '');
              if (action !== 'remove' && value !== fields.get('confirm-password')) {
                setError({ key: 'security.password.mismatch' });
                return;
              }
              setError('');
              confirmation.current?.(value);
            }}>
              {action !== 'remove' && (
                <>
                  <Label htmlFor={`${id}-password`}>{t('newPassword')}</Label>
                  <Input id={`${id}-password`} name="new-password" type="password" autoComplete="new-password"
                    aria-describedby={`${id}-requirements`} className={inputClass} required />
                  <p id={`${id}-requirements`}>{t('requirements')}</p>
                  <Label htmlFor={`${id}-confirm`}>{t('confirmPassword')}</Label>
                  <Input id={`${id}-confirm`} name="confirm-password" type="password" autoComplete="new-password"
                    className={inputClass} required />
                </>
              )}
              <Feedback error={error} />
            </form>
          )}
          verifiedActions={(
            <Button type="submit" form={id} className={controlClass} disabled={blocked}>{t(action)}</Button>
          )}
        />
      )}
    </Panel>
  );
}
