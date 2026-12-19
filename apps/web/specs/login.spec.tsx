import { TextEncoder } from 'node:util';
import { act, fireEvent, I18nTestProvider, render, screen, waitFor } from '../i18n/testing';
import { Login } from '../app/_components/login';
import { PortalClient } from '../app/_lib/portal/client';
import { browserKey } from '../app/_lib/portal/dpop';
import { PortalError } from '../app/_lib/portal/errors';
import { invalidateOtherTabs } from '../app/_lib/portal/invalidation';

const replace = jest.fn();
jest.mock('next/navigation', () => ({ useRouter: () => ({ replace }) }));
jest.mock('../app/_lib/portal/client', () => ({ PortalClient: jest.fn() }));
jest.mock('../app/_lib/portal/dpop', () => ({ browserKey: jest.fn() }));
jest.mock('../app/_lib/portal/invalidation', () => ({ invalidateOtherTabs: jest.fn() }));

const api = { request: jest.fn(), bootstrap: jest.fn(), dispose: jest.fn() };
const copy = {
  en: {
    username: 'Username', password: 'Password', passwordForm: 'Password sign in',
    totp: 'Authenticator code', verifyTotp: 'Authenticator verification', restart: 'Start a new sign-in',
  },
  'fa-IR': {
    username: 'نام کاربری', password: 'گذرواژه', passwordForm: 'ورود با گذرواژه',
    totp: 'کد رمزساز', verifyTotp: 'تأیید با رمزساز', restart: 'آغاز ورود جدید',
  },
};
function answer(value: unknown, status: number) {
  api.request.mockImplementationOnce(async (_path, decode) => decode(value, status));
}
function enter(label: string, value: string) {
  const input = screen.getByLabelText<HTMLInputElement>(label);
  fireEvent.change(input, { target: { value } });
  return input;
}
beforeEach(() => {
  Object.assign(globalThis, { TextEncoder });
  jest.resetAllMocks();
  jest.mocked(PortalClient).mockImplementation(() => api as unknown as PortalClient);
  jest.mocked(browserKey).mockResolvedValue({} as Awaited<ReturnType<typeof browserKey>>);
  api.bootstrap.mockResolvedValue({ session: { id: 'session' } });
  window.history.replaceState(null, '', '/login');
});
afterEach(() => jest.restoreAllMocks());

it.each(['en', 'fa-IR'] as const)('does no work on mount and bootstraps once before navigating after exact password sign-in in %s', async (locale) => {
  const labels = copy[locale];
  const storage = [jest.spyOn(window, 'localStorage', 'get'), jest.spyOn(window, 'sessionStorage', 'get')];
  render(<Login />, { locale });
  expect(browserKey).not.toHaveBeenCalled();
  expect(PortalClient).not.toHaveBeenCalled();
  expect(api.request).not.toHaveBeenCalled();
  expect(screen.queryByLabelText('Email address')).toBeNull();
  const username = enter(labels.username, 'هاتف۱۲');
  const password = enter(labels.password, '  گذرواژه۱۲۳\u200c\u202e  ');
  expect(username.autocomplete).toBe('username');
  expect(username.dir).toBe('auto');
  expect(password.dir).toBe('ltr');
  answer(undefined, 204);
  let finish!: () => void;
  api.bootstrap.mockImplementationOnce(() => new Promise<void>((resolve) => { finish = resolve; }));
  const form = screen.getByRole('form', { name: labels.passwordForm });
  act(() => { fireEvent.submit(form); fireEvent.submit(form); });
  await waitFor(() => expect(api.bootstrap).toHaveBeenCalledTimes(1));
  expect(api.request).toHaveBeenCalledTimes(1);
  expect(api.request.mock.calls[0][0]).toBe('/api/v1/auth/login');
  expect(api.request.mock.calls[0][2]).toMatchObject({ anonymous: true, body: { identifier_type: 'username', identifier: 'هاتف۱۲', password: '  گذرواژه۱۲۳\u200c\u202e  ' } });
  expect(screen.queryByLabelText(labels.password)).toBeNull();
  expect(replace).not.toHaveBeenCalled();
  await act(async () => finish());
  expect(replace).toHaveBeenCalledWith('/dashboard');
  expect(invalidateOtherTabs).toHaveBeenCalledTimes(1);
  storage.forEach((spy) => expect(spy).not.toHaveBeenCalled());
});

it('starts a fresh SQL client on a deliberate password retry', async () => {
  jest.replaceProperty(process, 'env', { ...process.env, NEXT_PUBLIC_SESSION_AUTHORITY_MODE: 'sql' });
  render(<Login />);
  enter(copy.en.username, 'username');
  enter(copy.en.password, 'fixture');
  const form = screen.getByRole('form', { name: copy.en.passwordForm });
  api.request.mockRejectedValueOnce(new PortalError('invalid_credentials', 401));
  await act(async () => fireEvent.submit(form));
  expect(PortalClient).toHaveBeenCalledTimes(1);

  enter(copy.en.username, 'username');
  enter(copy.en.password, 'fixture retry');
  answer(undefined, 204);
  fireEvent.submit(form);
  await waitFor(() => expect(replace).toHaveBeenCalledWith('/dashboard'));
  expect(PortalClient).toHaveBeenCalledTimes(2);
  expect(api.request).toHaveBeenCalledTimes(2);
});

it('preserves password drafts and bound authenticator state across locale switches; completes converted TOTP in place', async () => {
  const view = (locale: 'en' | 'fa-IR') => <I18nTestProvider locale={locale}><Login /></I18nTestProvider>;
  const result = render(view('en'));
  const username = enter(copy.en.username, 'username');
  const password = enter(copy.en.password, 'password');
  result.rerender(view('fa-IR'));
  expect(screen.getByLabelText(copy['fa-IR'].username)).toBe(username);
  expect(screen.getByLabelText(copy['fa-IR'].password)).toBe(password);
  expect(username.value).toBe('username');
  expect(password.value).toBe('password');
  expect(api.request).not.toHaveBeenCalled();
  expect(browserKey).not.toHaveBeenCalled();

  const expiry = new Date(Date.now() + 300000).toISOString();
  answer({ status: 'mfa_required', preauthentication: 'private-preauth', expires_at: expiry }, 200);
  fireEvent.submit(screen.getByRole('form', { name: copy['fa-IR'].passwordForm }));
  const totp = await screen.findByLabelText<HTMLInputElement>(copy['fa-IR'].totp);
  expect(api.request.mock.calls[0][2].body).toEqual({ identifier_type: 'username', identifier: 'username', password: 'password' });
  expect(screen.queryByLabelText(copy['fa-IR'].password)).toBeNull();
  expect(totp.dir).toBe('ltr');
  expect(totp.inputMode).toBe('numeric');
  expect(result.container.textContent).toContain('هنوز نشستی صادر نشده است');
  expect(result.container.innerHTML).not.toContain('private-preauth');
  expect(result.container.innerHTML).not.toContain(expiry);
  expect(window.location.href).not.toContain('private-preauth');
  expect(api.bootstrap).not.toHaveBeenCalled();
  expect(window.location.pathname).toBe('/login');
  enter(copy['fa-IR'].totp, '0۱٢۳4۵');
  result.rerender(view('en'));
  expect(screen.getByLabelText(copy.en.totp)).toBe(totp);
  expect(totp.value).toBe('012345');
  expect(api.request).toHaveBeenCalledTimes(1);
  totp.value = '۰۱٢۳٤۵';
  answer(undefined, 204);
  fireEvent.submit(screen.getByRole('form', { name: copy.en.verifyTotp }));
  await waitFor(() => expect(replace).toHaveBeenCalledWith('/dashboard'));
  expect(api.request.mock.calls[1][2].body).toEqual({ preauthentication: 'private-preauth', code: '012345' });
  expect(api.bootstrap).toHaveBeenCalledTimes(1);
  expect(browserKey).toHaveBeenCalledTimes(1);
});

it('treats unknown outcomes as terminal, translates the notice without replay, and restarts only on explicit action', async () => {
  const view = (locale: 'en' | 'fa-IR') => <I18nTestProvider locale={locale}><Login /></I18nTestProvider>;
  const result = render(view('en'));
  enter(copy.en.username, 'username');
  enter(copy.en.password, 'private password');
  api.request.mockRejectedValueOnce(new PortalError('outcome_unknown', 503, true));
  fireEvent.submit(screen.getByRole('form', { name: copy.en.passwordForm }));
  await waitFor(() => expect(result.container.textContent).toContain('The outcome of this sign-in step is not confirmed.'));
  expect(result.container.querySelector('input, form')).toBeNull();
  expect(result.container.textContent).not.toContain('private password');
  expect(api.bootstrap).not.toHaveBeenCalled();
  expect(invalidateOtherTabs).toHaveBeenCalledTimes(1);
  result.rerender(view('fa-IR'));
  expect(result.container.textContent).toContain('نتیجهٔ این مرحلهٔ ورود تأیید نشده است');
  expect(api.request).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByRole('button', { name: copy['fa-IR'].restart }));
  expect(screen.getByLabelText<HTMLInputElement>(copy['fa-IR'].username).value).toBe('');
  expect(screen.getByLabelText<HTMLInputElement>(copy['fa-IR'].password).value).toBe('');
  expect(api.dispose).toHaveBeenCalledTimes(1);
  expect(api.request).toHaveBeenCalledTimes(1);
});

it('uses an explicit unconfirmed outcome when issued session bootstrap cannot be verified', async () => {
  answer(undefined, 204);
  api.bootstrap.mockRejectedValueOnce(new PortalError('network_error'));
  const { container } = render(<Login />);
  enter(copy.en.username, 'username');
  enter(copy.en.password, 'password');
  fireEvent.submit(screen.getByRole('form', { name: copy.en.passwordForm }));
  await waitFor(() => expect(container.textContent).toContain('The outcome of this sign-in step is not confirmed.'));
  expect(container.querySelector('input, form')).toBeNull();
  expect(api.request).toHaveBeenCalledTimes(1);
  expect(api.bootstrap).toHaveBeenCalledTimes(1);
  expect(replace).not.toHaveBeenCalled();
});

it('allows an explicit fresh flow after pagehide during an uncertain mutation and ignores late rejection', async () => {
  let reject!: (reason: unknown) => void;
  api.request.mockImplementationOnce(() => new Promise((_resolve, fail) => { reject = fail; }));
  const { container } = render(<Login />);
  enter(copy.en.username, 'username');
  enter(copy.en.password, 'password');
  fireEvent.submit(screen.getByRole('form', { name: copy.en.passwordForm }));
  await waitFor(() => expect(api.request).toHaveBeenCalledTimes(1));
  fireEvent(window, new Event('pagehide'));
  expect(container.textContent).toContain('The outcome of this sign-in step is not confirmed.');
  const restart = screen.getByRole<HTMLButtonElement>('button', { name: copy.en.restart });
  expect(restart.disabled).toBe(false);
  fireEvent.click(restart);
  expect(screen.getByLabelText<HTMLInputElement>(copy.en.username).value).toBe('');
  await act(async () => reject(new PortalError('network_error', 0, true)));
  expect(screen.queryByRole('alert')).toBeNull();
  expect(api.request).toHaveBeenCalledTimes(1);
  expect(api.bootstrap).not.toHaveBeenCalled();
});

it('checks original expiry after locale change and clears verification on pagehide without a request', async () => {
  const view = (locale: 'en' | 'fa-IR') => <I18nTestProvider locale={locale}><Login /></I18nTestProvider>;
  const result = render(view('en'));
  enter(copy.en.username, 'username');
  enter(copy.en.password, 'password');
  const expiry = Date.now() + 2000;
  answer({ status: 'mfa_required', preauthentication: 'private-preauth', expires_at: new Date(expiry).toISOString() }, 200);
  fireEvent.submit(screen.getByRole('form', { name: copy.en.passwordForm }));
  await screen.findByLabelText(copy.en.totp);
  result.rerender(view('fa-IR'));
  jest.spyOn(Date, 'now').mockReturnValue(expiry + 1);
  fireEvent.focus(window);
  expect(screen.queryByLabelText(copy['fa-IR'].totp)).toBeNull();
  expect(result.container.textContent).toContain('این تأیید دیگر قابل استفاده نیست');
  expect(api.request).toHaveBeenCalledTimes(1);
  fireEvent(window, new Event('pagehide'));
  expect(result.container.textContent).toContain('این صفحه تأیید ورود را پاک کرده است');
  expect(api.dispose).toHaveBeenCalledTimes(1);
});

it.each(['en', 'fa-IR'] as const)('clears only the TOTP draft when switching apps in %s', async (locale) => {
  const visibility = jest.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');
  try {
    render(<Login />, { locale });
    enter(copy[locale].username, 'username');
    enter(copy[locale].password, 'password');
    answer({ status: 'mfa_required', preauthentication: 'private-preauth',
      expires_at: new Date(Date.now() + 300000).toISOString() }, 200);
    fireEvent.submit(screen.getByRole('form', { name: copy[locale].passwordForm }));
    const code = await screen.findByLabelText<HTMLInputElement>(copy[locale].totp);
    enter(copy[locale].totp, '012345');
    visibility.mockReturnValue('hidden');
    fireEvent(document, new Event('visibilitychange'));
    expect(code.value).toBe('');
    visibility.mockReturnValue('visible');
    fireEvent(document, new Event('visibilitychange'));
    expect(screen.getByLabelText(copy[locale].totp)).toBe(code);
    expect(api.request).toHaveBeenCalledTimes(1);
    expect(api.bootstrap).not.toHaveBeenCalled();
    enter(copy[locale].totp, '۰۱۲۳۴۵');
    answer(undefined, 204);
    fireEvent.submit(screen.getByRole('form', { name: copy[locale].verifyTotp }));
    await waitFor(() => expect(replace).toHaveBeenCalledWith('/dashboard'));
    expect(api.request.mock.calls[1][2].body).toEqual({ preauthentication: 'private-preauth', code: '012345' });
  } finally {
    visibility.mockRestore();
  }
});

it('ignores a late response after unmount and never logs, stores or navigates with handles', async () => {
  let resolve!: (value: unknown) => void;
  api.request.mockImplementationOnce(async (_path, decode) => decode(await new Promise((finish) => {
    resolve = finish;
  }), 200));
  const privacy = [jest.spyOn(console, 'log'), jest.spyOn(console, 'warn'), jest.spyOn(console, 'error'),
    jest.spyOn(window, 'localStorage', 'get'), jest.spyOn(window, 'sessionStorage', 'get'),
    jest.spyOn(document, 'cookie', 'set')];
  const originalUrl = window.location.href;
  const result = render(<Login />);
  enter(copy.en.username, 'username');
  enter(copy.en.password, 'password');
  fireEvent.submit(screen.getByRole('form', { name: copy.en.passwordForm }));
  await waitFor(() => expect(api.request).toHaveBeenCalledTimes(1));
  result.unmount();
  await act(async () => {
    resolve({ status: 'mfa_required', preauthentication: 'private-preauth', expires_at: new Date(Date.now() + 300000).toISOString() });
  });
  expect(window.location.href).toBe(originalUrl);
  expect(api.bootstrap).not.toHaveBeenCalled();
  expect(replace).not.toHaveBeenCalled();
  privacy.forEach((spy) => expect(spy).not.toHaveBeenCalled());
});

it.each([
  ['en', 'Password sign-in identifier', 'Verified email address'],
  ['fa-IR', 'شناسهٔ ورود با گذرواژه', 'نشانی ایمیل تأییدشده'],
] as const)('submits the explicit verified email selection with exact password bytes in %s', async (locale, selector, emailLabel) => {
  jest.replaceProperty(process, 'env', { ...process.env, NEXT_PUBLIC_SESSION_AUTHORITY_MODE: 'sql' });
  render(<Login />, { locale });
  fireEvent.change(screen.getByLabelText(selector), { target: { value: 'email' } });
  const email = enter(emailLabel, 'ÜSER@example.test');
  expect(email.inputMode).toBe('email');
  expect(email.autocomplete).toBe('username');
  expect(email.dir).toBe('ltr');
  enter(copy[locale].password, '  exact bytes  ');
  api.request.mockRejectedValueOnce(new PortalError('invalid_credentials', 401));
  fireEvent.submit(screen.getByRole('form', { name: copy[locale].passwordForm }));
  await waitFor(() => expect(api.request).toHaveBeenCalledTimes(1));
  expect(api.request.mock.calls[0][2].body).toEqual({ identifier_type: 'email', identifier: 'ÜSER@example.test', password: '  exact bytes  ' });
  expect(screen.getByLabelText<HTMLSelectElement>(selector).value).toBe('email');
  expect(api.bootstrap).not.toHaveBeenCalled();
});
