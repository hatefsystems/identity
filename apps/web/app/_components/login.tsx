'use client';

import { Button } from '@hatef/ui';
import { useTranslations } from 'next-intl';
import { useRouter } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';
import { AuthLink } from '../(auth)/_components/auth-card';
import { AuthField, AuthForm } from '../(auth)/_components/form-controls';
import { TotpForm } from '../(auth)/_components/forms';
import { useAuthForm, type FormOutcome } from '../(auth)/_lib/use-auth-form';
import type { FieldErrors } from '../(auth)/_lib/validation';
import { PortalClient } from '../_lib/portal/client';
import { browserKey } from '../_lib/portal/dpop';
import { PortalError, throwIfAborted } from '../_lib/portal/errors';
import { invalidateOtherTabs } from '../_lib/portal/invalidation';
import { LoginCoordinator, type IdentifierKind, type LoginState } from '../_lib/portal/login-coordinator';
import { safeReturnPath } from '../_lib/portal/validation';
import type { Message } from '../../i18n/messages';
import { useMessage } from '../../i18n/use-message';

function validateUsername({ username }: { username: string }, kind: IdentifierKind): FieldErrors<{ username: string }> {
  if (!username) return { username: { key: kind === 'email' ? 'auth.login.emailRequired' : 'auth.login.usernameRequired' } };
  if (new TextEncoder().encode(username).length > 1024 || /[\p{Cc}\p{Cs}]/u.test(username))
    return { username: { key: kind === 'email' ? 'auth.login.emailInvalid' : 'auth.login.usernameInvalid' } };
  return {};
}

function PasswordCredentials({ submit, kind }: { submit: (kind: IdentifierKind, username: string, password: string) => Promise<FormOutcome>; kind: IdentifierKind }) {
  const t = useTranslations('auth');
  const form = useAuthForm({ username: '', password: '' }, (values) => ({
    ...validateUsername(values, kind),
    ...(!values.password ? { password: { key: 'auth.validation.passwordRequired' as const } } : {}),
  }), ({ username, password }) => submit(kind, username, password), { clearAfterSubmit: true });

  return <AuthForm {...form}
    label={t('forms.login.label')} submitLabel={t('forms.login.submit')}
    messages={{ pending: t('login.pending'), success: t('forms.login.success'), error: t('login.failure') }}>
    <AuthField {...form.field('username')} label={t(kind === 'email' ? 'login.email' : 'login.username')} hint={t(kind === 'email' ? 'login.emailHint' : 'login.usernameHint')}
      type="text" inputMode={kind === 'email' ? 'email' : 'text'} autoComplete="username" autoCapitalize="none" spellCheck={false} required />
    <AuthField {...form.field('password')} label={t('fields.password')}
      type="password" autoComplete="current-password" required />
    <div className="flex justify-end">
      <AuthLink href="/forgot-password">{t('forms.login.forgot')}</AuthLink>
    </div>
  </AuthForm>;
}

export function Login({ coordinator: initialCoordinator, onRestart }: {
  coordinator?: LoginCoordinator;
  onRestart?: () => void;
}) {
  const t = useTranslations('auth');
  const message = useMessage();
  const router = useRouter();
  const sqlSessions = process.env.NEXT_PUBLIC_SESSION_AUTHORITY_MODE === 'sql';
  const [kind, setKind] = useState<IdentifierKind>('username');
  const [hydrated, setHydrated] = useState(false);
  const [state, setState] = useState<LoginState>(() => initialCoordinator?.state ?? { stage: 'credentials' });
  const [pending, setPending] = useState(false);
  const [notice, setNotice] = useState<Message>('');
  const active = useRef<{ controller: AbortController; coordinator?: LoginCoordinator } | null>(
    initialCoordinator ? { controller: new AbortController(), coordinator: initialCoordinator } : null
  );
  const busy = useRef(false);
  const feedback = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setHydrated(true);
    if (initialCoordinator && !active.current)
      active.current = { controller: new AbortController(), coordinator: initialCoordinator };
    const leave = () => {
      const unconfirmed = busy.current;
      active.current?.controller.abort();
      active.current?.coordinator?.dispose();
      active.current = null;
      busy.current = false;
      setPending(false);
      setState({ stage: unconfirmed ? 'unconfirmed' : 'closed' });
      setNotice(unconfirmed ? { key: 'auth.login.unconfirmed' } : '');
    };
    window.addEventListener('pagehide', leave);
    return () => {
      window.removeEventListener('pagehide', leave);
      active.current?.controller.abort();
      // PasskeyLogin owns an injected coordinator, including Strict Mode cleanup.
      if (active.current?.coordinator !== initialCoordinator) active.current?.coordinator?.dispose();
      active.current = null;
    };
  }, [initialCoordinator]);

  const expiresAt = 'expiresAt' in state ? state.expiresAt : undefined;
  useEffect(() => {
    if (!expiresAt) return;
    const check = () => {
      const current = active.current?.coordinator?.state;
      if (current?.stage === 'expired') setState(current);
    };
    const timer = setInterval(check, 1000);
    window.addEventListener('focus', check);
    document.addEventListener('visibilitychange', check);
    return () => {
      clearInterval(timer);
      window.removeEventListener('focus', check);
      document.removeEventListener('visibilitychange', check);
    };
  }, [expiresAt]);

  useEffect(() => {
    if (notice || state.stage !== 'credentials') feedback.current?.focus();
  }, [notice, state.stage]);

  async function perform(operation: 'password' | 'mfa', value: string, username = '', identifierKind: IdentifierKind = 'username'): Promise<FormOutcome> {
    if (busy.current) return 'error';
    busy.current = true;
    setPending(true);
    setNotice('');
    const freshPassword = sqlSessions && operation === 'password';
    if (freshPassword) {
      active.current?.controller.abort();
      active.current?.coordinator?.dispose();
      active.current = null;
    }
    const lifetime: { controller: AbortController; coordinator?: LoginCoordinator } =
      active.current ?? { controller: new AbortController() };
    active.current = lifetime;
    let issuedSession = false;
    try {
      if (!lifetime.coordinator) {
        if (freshPassword) lifetime.coordinator = new LoginCoordinator(new PortalClient());
        await browserKey(true, lifetime.controller.signal);
        throwIfAborted(lifetime.controller.signal);
        lifetime.coordinator ??= new LoginCoordinator(new PortalClient());
      }
      const coordinator = lifetime.coordinator;
      try {
        if (operation === 'password') await coordinator.password(identifierKind, username, value);
        else await coordinator.verifyTotp(value);
      } finally {
        // A lost response from a session-issuing mutation may have changed the cookie.
        invalidateOtherTabs();
      }
      throwIfAborted(lifetime.controller.signal);
      const next = coordinator.state;
      setState(next);
      if (next.stage === 'session') {
        issuedSession = true;
        await coordinator.client.bootstrap(lifetime.controller.signal);
        throwIfAborted(lifetime.controller.signal);
        router.replace(safeReturnPath(new URLSearchParams(window.location.search).get('returnTo')));
        coordinator.dispose();
      }
      return 'success';
    } catch (failure) {
      if (active.current !== lifetime || lifetime.controller.signal.aborted) return 'error';
      if (issuedSession) lifetime.coordinator?.unconfirmed();
      const next = lifetime.coordinator?.state ?? { stage: 'credentials' as const };
      setState(next);
      if (next.stage === 'unconfirmed') setNotice({ key: 'auth.login.unconfirmed' });
      else if (failure instanceof PortalError && failure.status === 429) return 'rate-limited';
      return 'error';
    } finally {
      if (active.current === lifetime) {
        busy.current = false;
        setPending(false);
      }
    }
  }

  function restart() {
    if (busy.current) return;
    active.current?.controller.abort();
    active.current?.coordinator?.dispose();
    active.current = null;
    setNotice('');
    setState({ stage: 'credentials' });
    onRestart?.();
  }

  const terminal = ['unconfirmed', 'expired', 'closed', 'session'].includes(state.stage);
  return <div className="space-y-5">
    <noscript><p className="text-sm">{t('login.noScript')}</p></noscript>
    <div ref={feedback} tabIndex={-1} className="focus:outline-none" role="status" aria-live="polite" aria-atomic="true">
      {notice ? message(notice) : state.stage === 'expired' ? t('login.expired') :
        state.stage === 'closed' ? t('login.closed') : state.stage === 'session' ? t('login.checkingSession') :
          state.stage === 'mfa' ? t('login.mfaRequired') : null}
    </div>
    {hydrated && !terminal && <>
      {state.stage === 'credentials' && <>
        {sqlSessions && <label className="block space-y-2">
          <span>{t('login.identifierKind')}</span>
          <select className="block min-h-11 w-full rounded-md border border-input bg-background px-3" value={kind}
            disabled={pending} onChange={event => {
              const value = event.target.value;
              if (!busy.current && (value === 'username' || value === 'email')) setKind(value);
            }}>
            <option value="username">{t('login.username')}</option>
            <option value="email">{t('login.email')}</option>
          </select>
        </label>}
        <PasswordCredentials key={kind} kind={kind} submit={(kind, username, password) => perform('password', password, username, kind)} />
      </>}
      {state.stage === 'mfa' && <TotpForm clearAfterSubmit clearWhenHidden submit={({ code }) => perform('mfa', code)} />}
    </>}
    {hydrated && state.stage !== 'credentials' && state.stage !== 'session' && <Button type="button" variant="outline"
      disabled={pending} onClick={restart} className="min-h-11 w-full">{t('login.restart')}</Button>}
  </div>;
}
