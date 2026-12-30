'use client';

import type { Message } from '../../../i18n/messages';
import { FirstPasskeyDialog } from './first-passkey-dialog';
import { useDisplayPreferences } from '../../../i18n/provider';
import { useMessage } from '../../../i18n/use-message';

import { useTranslations } from 'next-intl';

import { Button, Input, Label } from '@hatef/ui';
import { useEffect, useId, useRef, useState } from 'react';
import type { Passkey, StepUpGrant } from '../../_lib/portal/contracts';
import type { PasskeyAction } from '../../_lib/portal/action-intent';
import { errorMessage, isAborted, PortalError, throwIfAborted } from '../../_lib/portal/errors';
import { normalizeName } from '../../_lib/portal/validation';
import { sensitiveClearEvent } from '../../_lib/portal/invalidation';
import { usePasskey } from '../../_lib/portal/webauthn';
import { controlClass, DateLabel, Feedback, inputClass, Panel } from './controls';
import { usePortal } from './portal-provider';
import { StepUpDialog } from './step-up-dialog';

export function PasskeysPanel() {
  const t = useTranslations();
  const message = useMessage();
  const { client, resumedAction, profile } = usePortal();
  const { locale } = useDisplayPreferences();
  const [first, setFirst] = useState(false);
  const [confirmation, setConfirmation] = useState<'native' | 'finish' | null>(null);
  const proceed = useRef<(() => void) | null>(null);
  const [keys, setKeys] = useState<Passkey[] | null>(null);
  const [name, setName] = useState('');
  const [editing, setEditing] = useState<{ id: string; name: string } | null>(null);
  const [nameError, setNameError] = useState<Message>('');
  const [editError, setEditError] = useState<Message>('');
  const [error, setError] = useState<Message>('');
  const [status, setStatus] = useState<Message>('');
  const [action, setAction] = useState<PasskeyAction | null>(null);
  const [resumeTotp, setResumeTotp] = useState(false);
  const resume = useRef(resumedAction?.kind === 'passkey' ? resumedAction.action : null);
  const [attempt, setAttempt] = useState(0);
  const [needsRefresh, setNeedsRefresh] = useState(false);
  const blocked = useRef(false);
  const mutation = useRef<{ sent: boolean } | null>(null);
  const read = useRef<AbortController | null>(null);
  const readGeneration = useRef(0);
  const pinned = useRef<PasskeyAction | null>(null);
  const nameInput = useRef<HTMLInputElement>(null);
  const editInput = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const renamed = useRef<string | null>(null);
  const id = useId();

  useEffect(() => {
    const clearResume = () => {
      resume.current = null;
    };
    window.addEventListener(sensitiveClearEvent, clearResume);
    return () => window.removeEventListener(sensitiveClearEvent, clearResume);
  }, []);

  function invalidateRead() {
    readGeneration.current++;
    read.current?.abort();
    read.current = null;
  }

  useEffect(() => {
    const controller = new AbortController();
    const generation = ++readGeneration.current;
    read.current = controller;
    setError('');
    setStatus({ key: 'security.passkeys.loading' });
    client
      .keys(controller.signal)
      .then((items) => {
        throwIfAborted(controller.signal);
        if (generation !== readGeneration.current) return;
        setKeys(items);
        blocked.current = false;
        setNeedsRefresh(false);
        setStatus(attempt ? { key: 'security.passkeys.refreshed' } : '');
        const pending = resume.current;
        resume.current = null;
        if (pending) {
          const target =
            pending.kind === 'add' ? undefined : items.find((item) => item.id === pending.id);
          if (pending.kind !== 'add' && !target) {
            setError({ key: 'security.passkeys.missing' });
          } else if (pending.kind === 'remove' && !target?.can_remove) {
            setError({ key: 'errors.lastCredential' });
          } else {
            const restored =
              pending.kind === 'remove' ? { ...pending, name: target?.name ?? '' } : pending;
            pinned.current = restored;
            setAction(restored);
            setResumeTotp(true);
          }
        }
      })
      .catch((failure) => {
        if (
          generation === readGeneration.current &&
          !controller.signal.aborted &&
          !isAborted(failure)
        ) {
          setError(errorMessage(failure));
          setStatus('');
        }
      });
    return () => controller.abort();
  }, [client, attempt]);

  useEffect(() => {
    if (action || !renamed.current) return;
    const row = [...(list.current?.querySelectorAll<HTMLElement>('[data-key-id]') ?? [])].find(
      (element) => element.dataset.keyId === renamed.current
    );
    row?.querySelector<HTMLElement>('h3')?.focus();
    renamed.current = null;
  }, [keys, action]);

  function open(value: PasskeyAction) {
    if (pinned.current || blocked.current) return;
    pinned.current = value;
    setAction(value);
    setResumeTotp(false);
    setError('');
    setStatus('');
  }
  function close() {
    if (mutation.current?.sent) {
      invalidateRead();
      blocked.current = true;
      setNeedsRefresh(true);
      setError('');
      setStatus('');
    }
    mutation.current = null;
    pinned.current = null;
    setAction(null);
    setResumeTotp(false);
  }

  function add() {
    try {
      open({ kind: 'add', name: normalizeName(name) });
      setNameError('');
    } catch (failure) {
      setNameError(errorMessage(failure));
      nameInput.current?.focus();
    }
  }
  function rename() {
    if (!editing) return;
    try {
      open({ kind: 'rename', id: editing.id, name: normalizeName(editing.name) });
      setEditError('');
    } catch (failure) {
      setEditError(errorMessage(failure));
      editInput.current?.focus();
    }
  }

  function confirmRegistration(stage: 'native' | 'finish', signal: AbortSignal) {
    throwIfAborted(signal);
    return new Promise<void>((resolve, reject) => {
      function done() {
        signal.removeEventListener('abort', abort);
        proceed.current = null;
        setConfirmation(null);
      }
      function abort() {
        done();
        reject(new PortalError('grant_expired'));
      }
      proceed.current = () => {
        done();
        resolve();
      };
      signal.addEventListener('abort', abort, { once: true });
      setConfirmation(stage);
    });
  }

  async function perform(grant: StepUpGrant, signal: AbortSignal) {
    const target = pinned.current;
    if (!target) return;
    const operation = { sent: false };
    mutation.current = operation;
    invalidateRead();
    const onSend = () => {
      operation.sent = true;
    };
    try {
      if (target.kind === 'add') {
        const options = await client.registerOptions(target.name, grant, signal);
        throwIfAborted(signal);
        const deadline = Math.min(
          grant.deadline,
          options.expires_at === undefined ? grant.deadline : Date.parse(String(options.expires_at))
        );
        if (!Number.isFinite(deadline) || deadline <= Date.now())
          throw new PortalError('grant_expired');
        const native = new AbortController();
        const stop = () => native.abort();
        signal.addEventListener('abort', stop, { once: true });
        const timer = setTimeout(stop, deadline - Date.now());
        try {
          await confirmRegistration('native', native.signal);
          if (Date.now() >= deadline) throw new PortalError('grant_expired');
          const attestation = await usePasskey(options, native.signal, true);
          await confirmRegistration('finish', native.signal);
          if (Date.now() >= deadline) throw new PortalError('grant_expired');
          throwIfAborted(native.signal);
          await client.registerVerify(attestation, signal, onSend, locale);
        } catch (failure) {
          if (native.signal.aborted && !signal.aborted && !operation.sent)
            throw new PortalError('grant_expired');
          throw failure;
        } finally {
          clearTimeout(timer);
          signal.removeEventListener('abort', stop);
        }
        throwIfAborted(signal);
        invalidateRead();
        setName('');
        setStatus({ key: 'security.passkeys.added' });
      } else if (target.kind === 'rename') {
        const key = await client.renameKey(target.id, target.name, grant, signal, onSend);
        throwIfAborted(signal);
        invalidateRead();
        setKeys((items) => items?.map((item) => (item.id === key.id ? { ...item, ...key } : item)) ?? null);
        renamed.current = key.id;
        setEditing(null);
        setStatus({ key: 'security.passkeys.renamed' });
      } else {
        await client.removeKey(target.id, grant, signal, onSend);
        throwIfAborted(signal);
        invalidateRead();
        setKeys((items) => items?.filter((item) => item.id !== target.id) ?? null);
        if (editing?.id === target.id) setEditing(null);
        setStatus({ key: 'security.passkeys.removed' });
      }
    } catch (failure) {
      if (!signal.aborted && failure instanceof PortalError && failure.uncertain) {
        operation.sent = true;
        close();
      }
      throw failure;
    } finally {
      if (mutation.current === operation) mutation.current = null;
    }
  }

  return (
    <Panel title={t('security.passkeys.title')} id="passkeys-heading">
      <p className="text-sm leading-relaxed text-muted-foreground">
        {t('security.passkeys.description')}
      </p>
      <Feedback
        error={
          needsRefresh
            ? `${t('security.passkeys.uncertain')}${error ? ` ${message(error)}` : ''}`
            : error
        }
        status={status}
      />
      <Button
        type="button"
        variant={needsRefresh ? 'default' : 'outline'}
        className={controlClass}
        disabled={Boolean(action)}
        onClick={() => {
          invalidateRead();
          setAttempt((value) => value + 1);
        }}
      >
        {t('security.passkeys.refresh')}
      </Button>
      {keys && (
        <ul ref={list} className="divide-y rounded-lg border" aria-label={t('security.passkeys.list')}>
          {keys.map((key) => (
            <li
              key={key.id}
              data-testid="passkey-row"
              data-key-id={key.id}
              className="space-y-4 p-4"
            >
              <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-start">
                <div className="min-w-0 space-y-1">
                  <h3
                    dir="auto"
                    tabIndex={-1}
                    className="break-words font-medium isolate focus:outline-none"
                  >
                    {key.name || t('security.passkeys.unnamed')}
                  </h3>
                  <p className="text-xs leading-relaxed text-muted-foreground">
                    {key.last_used_at
                      ? t.rich('security.passkeys.dates', {
                          created: () => <DateLabel value={key.created_at} />,
                          used: () => key.last_used_at ? <DateLabel value={key.last_used_at} /> : null,
                        })
                      : t.rich('security.passkeys.neverUsed', {
                          created: () => <DateLabel value={key.created_at} />,
                        })}
                  </p>
                  <p className="text-xs text-muted-foreground">
                    {key.backup_eligible
                      ? t('security.passkeys.sync')
                      : t('security.passkeys.noSync')}
                    {key.user_verified && <> {t('security.passkeys.verified')}</>}
                  </p>
                </div>
                <div className="flex shrink-0 flex-wrap gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    className={controlClass}
                    aria-label={t('security.passkeys.renameLabel', {
                      name: key.name || t('security.passkeys.unnamedLabel'),
                    })}
                    disabled={needsRefresh}
                    onClick={() => {
                      setEditing({ id: key.id, name: key.name });
                      setEditError('');
                    }}
                  >
                    {t('security.passkeys.rename')}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    className={controlClass}
                    aria-label={t('security.passkeys.removeLabel', {
                      name: key.name || t('security.passkeys.unnamedLabel'),
                    })}
                    disabled={!key.can_remove || needsRefresh}
                    onClick={() => open({ kind: 'remove', id: key.id, name: key.name })}
                  >
                    {t('security.passkeys.remove')}
                  </Button>
                </div>
              </div>
              {editing?.id === key.id && (
                <form
                  aria-label={t('security.passkeys.renameTitle')}
                  noValidate
                  onSubmit={(event) => {
                    event.preventDefault();
                    rename();
                  }}
                  className="max-w-xl space-y-3"
                >
                  <Label htmlFor={`${id}-rename`}>{t('security.passkeys.name')}</Label>
                  <Input
                    ref={editInput}
                    id={`${id}-rename`}
                    name="passkey_name"
                    dir="auto"
                    value={editing.name}
                    onChange={(event) => {
                      setEditing({ ...editing, name: event.target.value });
                      setEditError('');
                    }}
                    aria-invalid={Boolean(editError)}
                    aria-describedby={editError ? `${id}-rename-error` : undefined}
                    className={inputClass}
                  />
                  {editError && (
                    <p id={`${id}-rename-error`} className="text-sm text-red-700 dark:text-red-400">
                      {message(editError)}
                    </p>
                  )}
                  <div className="flex flex-wrap gap-2">
                    <Button
                      type="submit"
                      variant="outline"
                      className={controlClass}
                      disabled={needsRefresh}
                    >
                      {t('security.passkeys.saveName')}
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      className={controlClass}
                      onClick={() => setEditing(null)}
                    >
                      {t('security.passkeys.cancelRename')}
                    </Button>
                  </div>
                </form>
              )}
            </li>
          ))}
        </ul>
      )}
      {keys?.length === 0 && <p className="text-sm">{t('security.passkeys.empty')}</p>}
      {keys?.length === 1 && (
        <p className="text-sm text-muted-foreground">
          {t(keys[0].can_remove ? 'security.passkeys.lastAllowed' : 'security.passkeys.lastProtected')}
        </p>
      )}
      <form
        aria-label={t('security.passkeys.add')}
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          add();
        }}
        className="max-w-xl space-y-3 border-t pt-5"
      >
        <Label htmlFor={`${id}-name`}>{t('security.passkeys.newName')}</Label>
        <Input
          ref={nameInput}
          id={`${id}-name`}
          name="new_passkey_name"
          dir="auto"
          value={name}
          onChange={(event) => {
            setName(event.target.value);
            setNameError('');
          }}
          aria-invalid={Boolean(nameError)}
          aria-describedby={`${id}-hint${nameError ? ` ${id}-name-error` : ''}`}
          className={inputClass}
        />
        <p id={`${id}-hint`} className="text-sm text-muted-foreground">
          {t('security.passkeys.hint')}
        </p>
        {nameError && (
          <p id={`${id}-name-error`} className="text-sm text-red-700 dark:text-red-400">
            {message(nameError)}
          </p>
        )}
        <Button
          type="submit"
          variant={keys?.length ? 'outline' : 'default'}
          className={controlClass}
          disabled={!keys || needsRefresh}
        >
          {t('security.passkeys.add')}
        </Button>
      </form>
      {profile.password_configured && (
        <Button
          type="button"
          className={controlClass}
          variant="outline"
          disabled={needsRefresh}
          onClick={() => setFirst(true)}
        >
          {t('security.first.open')}
        </Button>
      )}
      {first && (
        <FirstPasskeyDialog
          onClose={(uncertain) => {
            setFirst(false);
            if (uncertain) {
              invalidateRead();
              blocked.current = true;
              setNeedsRefresh(true);
              setStatus('');
            }
          }}
        />
      )}
      {action && (
        <StepUpDialog
          title={
            action.kind === 'add'
              ? t('security.passkeys.addTitle')
              : action.kind === 'rename'
                ? t('security.passkeys.renameTitle')
                : t('security.passkeys.removeTitle')
          }
          description={t.rich(
            `security.passkeys.${action.kind === 'remove' ? 'removeDescription' : action.kind === 'rename' ? 'renameDescription' : 'addDescription'}`,
            {
              name: () => (
                <bdi dir="auto" className="font-semibold text-foreground">
                  {action.name ||
                    t(
                      action.kind === 'remove'
                        ? 'security.passkeys.unnamed'
                        : 'security.passkeys.noName'
                    )}
                </bdi>
              ),
            }
          )}
          onCancel={close}
          onAuthorized={perform}
          verifiedStatus={
            confirmation
              ? {
                  key:
                    confirmation === 'native' ? 'security.first.devices' : 'security.first.review',
                }
              : undefined
          }
          verifiedContent={
            confirmation && (
              <Button
                type="button"
                key={confirmation}
                ref={focusConfirmation}
                className={controlClass}
                onClick={() => proceed.current?.()}
              >
                {t(`security.first.${confirmation}`)}
              </Button>
            )
          }
          intent={{ kind: 'passkey', action }}
          resumeMethod={resumeTotp ? 'totp' : undefined}
        />
      )}
    </Panel>
  );
}

function focusConfirmation(button: HTMLButtonElement | null) {
  button?.focus();
}
