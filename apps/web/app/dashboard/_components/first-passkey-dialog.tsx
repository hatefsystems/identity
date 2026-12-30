'use client';

import { Button, Input, Label } from '@hatef/ui';
import { useTranslations } from 'next-intl';
import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import type { Message } from '../../../i18n/messages';
import { useDisplayPreferences } from '../../../i18n/provider';
import { errorMessage, FirstPasskeyError, type FirstPasskeyPhase } from '../../_lib/portal/errors';
import { sensitiveClearEvent, sensitiveSuspendEvent } from '../../_lib/portal/invalidation';
import { controlClass, Feedback, inputClass } from './controls';
import { NativeDialog } from './native-dialog';
import { usePortal } from './portal-provider';

export function FirstPasskeyDialog({ onClose }: { onClose: (uncertain: boolean) => void }) {
  const { client } = usePortal();
  const { locale } = useDisplayPreferences();
  const t = useTranslations('security');
  const [phase, setPhase] = useState<FirstPasskeyPhase>('challenge');
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<Message>('');
  const [deadline, setDeadline] = useState<number>();
  const owner = useRef<AbortController | null>(null);
  const sent = useRef(false);
  const busy = useRef(false);
  const form = useRef<HTMLFormElement>(null);
  const cancelButton = useRef<HTMLButtonElement>(null);
  const close = useRef(onClose);
  const id = useId();

  useLayoutEffect(() => {
    close.current = onClose;
  }, [onClose]);

  function cancel() {
    if (!owner.current || owner.current.signal.aborted) return;
    form.current?.reset();
    owner.current.abort();
    close.current(sent.current);
  }

  useLayoutEffect(() => {
    const active = form.current;
    return () => active?.reset();
  }, [phase]);

  useLayoutEffect(() => {
    const controller = new AbortController();
    owner.current = controller;
    window.addEventListener(sensitiveClearEvent, cancel);
    window.addEventListener(sensitiveSuspendEvent, cancel);
    return () => {
      window.removeEventListener(sensitiveClearEvent, cancel);
      window.removeEventListener(sensitiveSuspendEvent, cancel);
      controller.abort();
      client.clearFirstPasskey();
    };
  }, [client]);

  useEffect(() => {
    if (deadline === undefined) return;
    const expire = () => {
      if (sent.current) return cancel();
      form.current?.reset();
      client.clearFirstPasskey();
      setError({ key: 'security.first.expired' });
    };
    const timer = setTimeout(expire, Math.max(0, deadline - Date.now()));
    return () => clearTimeout(timer);
  }, [client, deadline]);

  useLayoutEffect(() => {
    if (error || pending) cancelButton.current?.focus();
    else if (phase !== 'challenge')
      form.current?.querySelector<HTMLElement>('input, button')?.focus();
  }, [error, phase, pending]);

  async function advance(fields: FormData) {
    const signal = owner.current?.signal;
    if (error || !signal || signal.aborted || busy.current) return;
    busy.current = true;
    setPending(true);
    form.current?.reset();
    try {
      switch (phase) {
        case 'challenge': {
          const result = await client.firstPasskeyChallenge(
            String(fields.get('password')),
            fields.get('channel') === 'sms' ? 'sms' : 'email',
            signal
          );
          if (!signal.aborted) {
            setDeadline(Date.parse(result.expires_at));
            setPhase('proof');
          }
          break;
        }
        case 'proof':
          await client.firstPasskeyVerify(String(fields.get('code')), signal);
          if (!signal.aborted) setPhase('start');
          break;
        case 'start': {
          const result = await client.startFirstPasskey(String(fields.get('label')), signal);
          if (!signal.aborted) {
            setDeadline(Date.parse(result.expires_at));
            setPhase('native');
          }
          break;
        }
        case 'native':
          await client.createFirstPasskey(signal);
          if (!signal.aborted) setPhase('finish');
          break;
        case 'finish':
          await client.finishFirstPasskey(
            signal,
            () => {
              sent.current = true;
            },
            locale
          );
          break;
      }
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof FirstPasskeyError) {
        if (failure.credentialMayHaveBeenSaved) return cancel();
        sent.current = false;
        if (failure.uncertain) {
          setError({
            key:
              phase === 'challenge'
                ? 'security.first.challengeUnknown'
                : phase === 'proof'
                  ? 'security.first.proofUnknown'
                  : 'security.first.startUnknown',
          });
          return;
        }
        if (failure.code === 'enrollment_in_progress') {
          setError({ key: 'security.first.conflict' });
          return;
        }
      }
      setError(errorMessage(failure));
    } finally {
      busy.current = false;
      if (!signal.aborted) setPending(false);
    }
  }

  return (
    <NativeDialog title={t('first.open')} description={t('first.help')} onCancel={cancel}>
      <Feedback error={error} status={pending ? { key: 'security.first.waiting' } : ''} />
      {!error && (
        <form
          key={phase}
          ref={form}
          className="space-y-3"
          onSubmit={(event) => {
            event.preventDefault();
            void advance(new FormData(event.currentTarget));
          }}
        >
          <fieldset disabled={pending} className="space-y-3">
            {phase === 'challenge' && (
              <>
                <Label htmlFor={id}>{t('first.password')}</Label>
                <Input
                  id={id}
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  required
                  className={inputClass}
                />
                <Label htmlFor={id + '-channel'}>{t('first.channel')}</Label>
                <select id={id + '-channel'} name="channel" className={inputClass}>
                  <option value="email">{t('first.email')}</option>
                  <option value="sms">{t('first.sms')}</option>
                </select>
              </>
            )}
            {phase === 'proof' && (
              <>
                <Label htmlFor={id}>{t('first.code')}</Label>
                <Input
                  id={id}
                  name="code"
                  dir="ltr"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  pattern="[0-9]{6}"
                  maxLength={6}
                  required
                  className={inputClass}
                />
              </>
            )}
            {phase === 'start' && (
              <>
                <Label htmlFor={id}>{t('passkeys.newName')}</Label>
                <Input id={id} name="label" dir="auto" autoComplete="off" className={inputClass} />
                <p>{t('passkeys.hint')}</p>
              </>
            )}
            {phase === 'native' && <p>{t('first.devices')}</p>}
            {phase === 'finish' && <p>{t('first.review')}</p>}
            <Button type="submit" className={controlClass}>
              {t(`first.${phase}`)}
            </Button>
          </fieldset>
        </form>
      )}
      <Button
        ref={cancelButton}
        type="button"
        variant="ghost"
        className={controlClass}
        onClick={cancel}
      >
        {t('stepUp.cancel')}
      </Button>
    </NativeDialog>
  );
}
