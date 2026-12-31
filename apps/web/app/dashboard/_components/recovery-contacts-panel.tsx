'use client';

import { Button } from '@hatef/ui';
import { useTranslations } from 'next-intl';
import { useEffect, useRef, useState } from 'react';
import type { RecoveryContacts } from '../../_lib/portal/contracts';
import { sensitiveClearEvent } from '../../_lib/portal/invalidation';
import { controlClass, DateLabel, Panel } from './controls';
import { usePortal } from './portal-provider';

export function RecoveryContactsPanel() {
  const t = useTranslations('security.recoveryContacts');
  const { client } = usePortal();
  const [result, setResult] = useState<RecoveryContacts | 'checking' | 'error' | null>(null);
  const pending = useRef<AbortController | null>(null);
  const status = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const clear = () => {
      pending.current?.abort();
      pending.current = null;
      if (status.current) status.current.hidden = true;
      setResult(null);
    };
    window.addEventListener(sensitiveClearEvent, clear);
    window.addEventListener('pagehide', clear);
    window.addEventListener('popstate', clear);
    return () => {
      pending.current?.abort();
      window.removeEventListener(sensitiveClearEvent, clear);
      window.removeEventListener('pagehide', clear);
      window.removeEventListener('popstate', clear);
    };
  }, [client]);

  async function check() {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    if (status.current) status.current.hidden = false;
    setResult('checking');
    try {
      const contacts = await client.recoveryContacts(controller.signal);
      if (!controller.signal.aborted) setResult(contacts);
    } catch {
      if (!controller.signal.aborted) setResult('error');
    } finally {
      if (pending.current === controller) pending.current = null;
    }
  }

  return (
    <Panel title={t('title')} id="recovery-contacts">
      <p className="text-sm text-muted-foreground">{t('description')}</p>
      <Button
        type="button"
        variant="outline"
        className={controlClass}
        aria-disabled={result === 'checking'}
        onClick={check}
      >
        {t('check')}
      </Button>
      <div ref={status} role="status" aria-atomic="true" data-recovery-private="">
        {typeof result === 'string' && t(result)}
        {result && typeof result !== 'string' && (
          <dl className="grid gap-4 text-sm sm:grid-cols-2">
            {(['email', 'phone'] as const).map((channel) => {
              const contact = result[channel];
              return (
                <div key={channel}>
                  <dt className="font-medium">{t(channel)}</dt>
                  <dd className="mt-1 break-words text-muted-foreground">
                    {contact.state === 'cooling'
                      ? t.rich('cooling', {
                          instant: () => <DateLabel value={contact.at} />,
                        })
                      : t(contact.state)}
                  </dd>
                </div>
              );
            })}
          </dl>
        )}
      </div>
    </Panel>
  );
}
