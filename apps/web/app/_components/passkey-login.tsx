'use client';

import type { Message } from '../../i18n/messages';
import { useMessage } from '../../i18n/use-message';

import { useTranslations } from 'next-intl';

import { Button } from '@hatef/ui';
import { Fingerprint } from 'lucide-react';
import { useRouter } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';
import { PortalClient } from '../_lib/portal/client';
import { browserKey } from '../_lib/portal/dpop';
import { errorMessage, isAborted, PortalError, throwIfAborted } from '../_lib/portal/errors';
import { invalidateOtherTabs } from '../_lib/portal/invalidation';
import { safeReturnPath } from '../_lib/portal/validation';
import { requireWebAuthn, usePasskey } from '../_lib/portal/webauthn';
import { LoginCoordinator, type IdentifierKind } from '../_lib/portal/login-coordinator';
import { Login } from './login';
import { AuthField } from '../(auth)/_components/form-controls';

export function PasskeyLogin({
  label,
  introduction = false,
}: {
  label?: string;
  introduction?: boolean;
}) {
  const t = useTranslations();
  const message = useMessage();
  const router = useRouter();
  const sqlSessions = process.env.NEXT_PUBLIC_SESSION_AUTHORITY_MODE === 'sql';
  const [kind, setKind] = useState<IdentifierKind | 'discoverable'>('discoverable');
  const [identifier, setIdentifier] = useState('');
  const [hydrated, setHydrated] = useState(false);
  const [pending, setPending] = useState(false);
  const [status, setStatus] = useState<Message>('');
  const [error, setError] = useState<Message>('');
  const [mfa, setMfa] = useState<LoginCoordinator>();
  const mfaLifetime = useRef<LoginCoordinator | undefined>(undefined);
  const active = useRef<{ controller: AbortController; verificationStarted: boolean } | null>(null);
  const feedback = useRef<HTMLParagraphElement>(null);
  const button = useRef<HTMLButtonElement>(null);

  function stop(explicit: boolean) {
    const operation = active.current;
    if (!operation) return;
    operation.controller.abort();
    active.current = null;
    setPending(false);
    setError('');
    setStatus({
      key: operation.verificationStarted
        ? 'auth.passkey.unconfirmed'
        : explicit
          ? 'auth.passkey.cancelled'
          : 'auth.passkey.notCompleted',
    });
  }

  useEffect(() => {
    setHydrated(true);
    const leave = () => { setIdentifier(''); stop(false); };
    window.addEventListener('pagehide', leave);
    return () => {
      window.removeEventListener('pagehide', leave);
      active.current?.controller.abort();
      active.current = null;
      mfaLifetime.current?.dispose();
    };
  }, []);
  useEffect(() => {
    if (error) feedback.current?.focus();
    else if (status) button.current?.focus();
  }, [error, status]);

  async function login() {
    if (active.current || (kind !== 'discoverable' && !identifier.trim())) return;
    const controller = new AbortController();
    const operation = { controller, verificationStarted: false };
    active.current = operation;
    setPending(true);
    setStatus('');
    setError('');
    let client: PortalClient | undefined;
    try {
      requireWebAuthn();
      if (sqlSessions) client = new PortalClient();
      await browserKey(true, controller.signal);
      throwIfAborted(controller.signal);
      client ??= new PortalClient();
      const options = kind === 'discoverable'
        ? await client.loginOptions(controller.signal)
        : await client.loginOptions(controller.signal, { identifier_type: kind, identifier });
      throwIfAborted(controller.signal);
      const assertion = await usePasskey(options, controller.signal);
      throwIfAborted(controller.signal);
      try {
        // No send callback is exposed here: verification may be sent from this point.
        operation.verificationStarted = true;
        const result = await client.loginVerify(assertion, controller.signal);
        throwIfAborted(controller.signal);
        if (result) {
          const coordinator = new LoginCoordinator(client);
          coordinator.acceptPasskeyMfa(result);
          mfaLifetime.current = coordinator;
          setIdentifier('');
          setMfa(coordinator);
          client = undefined;
          return;
        }
      } finally {
        // A lost verify response may still have changed the shared cookie.
        invalidateOtherTabs();
      }
      throwIfAborted(controller.signal);
      await client.bootstrap(controller.signal);
      throwIfAborted(controller.signal);
      router.replace(safeReturnPath(new URLSearchParams(window.location.search).get('returnTo')));
    } catch (failure) {
      if (active.current !== operation || controller.signal.aborted) return;
      if (
        operation.verificationStarted &&
        (!(failure instanceof PortalError) ||
          failure.uncertain ||
          ['cancelled', 'network_error', 'invalid_response'].includes(failure.code))
      ) {
        setStatus({ key: 'auth.passkey.unconfirmed' });
      } else if (
        isAborted(failure) ||
        (failure instanceof PortalError && failure.code === 'cancelled')
      ) {
        setStatus({ key: 'auth.passkey.notCompleted' });
      } else setError(errorMessage(failure));
    } finally {
      client?.dispose();
      if (active.current === operation) {
        active.current = null;
        setPending(false);
      }
    }
  }

  function cancel() {
    stop(true);
  }

  if (mfa) return <Login coordinator={mfa} onRestart={() => {
    mfaLifetime.current = undefined;
    setMfa(undefined);
    setIdentifier('');
    setStatus('');
    setError('');
  }} />;

  return (
    <div className="space-y-4">
      {introduction && (
        <p className="rounded-md bg-muted/50 p-4 text-sm leading-relaxed">
          {t(sqlSessions ? 'auth.passkey.sqlIntro' : 'auth.passkey.intro')}
        </p>
      )}
      <p
        role="status"
        aria-live="polite"
        aria-atomic="true"
        className={pending || status ? 'text-sm leading-relaxed text-muted-foreground' : 'sr-only'}
      >
        {pending ? t('auth.passkey.pending') : message(status)}
      </p>
      {error && (
        <p
          ref={feedback}
          tabIndex={-1}
          role="alert"
          className="rounded-md border border-red-700 bg-red-50 p-3 text-sm leading-relaxed text-red-800 focus:outline-none dark:border-red-400 dark:bg-red-950 dark:text-red-200"
        >
          {message(error)}
        </p>
      )}
      {sqlSessions && hydrated && (
        <>
          <label className="block space-y-2">
            <span>{t('auth.login.passkeyIdentifierKind')}</span>
            <select
              className="block min-h-11 w-full rounded-md border border-input bg-background px-3"
              value={kind}
              disabled={pending}
              onChange={(event) => {
                if (active.current) return;
                const value = event.target.value;
                if (value !== 'username' && value !== 'email' && value !== 'discoverable') return;
                setKind(value);
                setIdentifier('');
                setError('');
                setStatus('');
              }}
            >
              <option value="discoverable">{t('auth.login.discoverable')}</option>
              <option value="username">{t('auth.login.username')}</option>
              <option value="email">{t('auth.login.email')}</option>
            </select>
          </label>
          {kind !== 'discoverable' && (
            <AuthField
              label={t(kind === 'email' ? 'auth.login.email' : 'auth.login.username')}
              hint={t(kind === 'email' ? 'auth.login.emailHint' : 'auth.login.usernameHint')}
              type="text"
              inputMode={kind === 'email' ? 'email' : 'text'}
              value={identifier}
              disabled={pending}
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              onChange={(event) => setIdentifier(event.target.value)}
            />
          )}
        </>
      )}
      <Button
        ref={button}
        type="button"
        data-testid="passkey-login"
        onClick={login}
        disabled={!hydrated || pending || (kind !== 'discoverable' && !identifier.trim())}
        className="h-auto min-h-11 w-full whitespace-normal"
      >
        <Fingerprint aria-hidden="true" />
        {pending ? t('auth.passkey.verifying') : (label ?? t('auth.passkey.use'))}
      </Button>
      {pending && (
        <Button type="button" variant="outline" onClick={cancel} className="min-h-11 w-full">
          {t('auth.passkey.cancel')}
        </Button>
      )}
      <noscript>
        <p className="text-sm">{t('auth.passkey.noScript')}</p>
      </noscript>
    </div>
  );
}
