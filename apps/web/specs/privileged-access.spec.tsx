import { renderToStaticMarkup } from 'react-dom/server';
import { act, fireEvent, I18nTestProvider, render, screen, waitFor } from '../i18n/testing';
import { PrivilegedAccess } from '../app/(auth)/privileged/privileged-access';
import { PortalError } from '../app/_lib/portal/errors';
import { PrivilegedCeremonyClient } from '../app/_lib/portal/privileged';

jest.mock('../app/_lib/portal/privileged', () => ({ PrivilegedCeremonyClient: jest.fn() }));
const authority = {
  login: jest.fn(),
  finishMFA: jest.fn(),
  reauthenticate: jest.fn(),
  redeem: jest.fn(),
  register: jest.fn(),
  assert: jest.fn(),
  authorizeReplacement: jest.fn(),
  commitReplacement: jest.fn(),
  replacementCommitted: jest.fn(),
  clearAuthority: jest.fn(),
};
const account = '10000000-0000-4000-8000-000000000001';
const device = '10000000-0000-4000-8000-000000000002';
const operation = '10000000-0000-4000-8000-000000000003';
const profile = '10000000-0000-4000-8000-000000000004';
const invitation = 'a'.repeat(43);
const terms = {
  en: {
    login: 'Sign in with enrolled hardware',
    enroll: 'Start governed enrollment',
    replace: 'Replace a security device',
    lost: 'I cannot use my security devices',
    account: 'Account reference',
    device: 'Enrolled device reference',
    operation: 'Enrollment operation reference',
    authorization: 'One-time enrollment authorization',
    profile: 'Approved hardware profile reference',
    next: 'Continue',
    cancel: 'Cancel and clear this page',
    fresh: 'Verify this session again with its security device',
    admitted: 'Privileged hardware sign-in verified.',
    pending: 'Both device assertions are complete.',
    loss: 'If neither enrolled device is available, the governed account is locked out of privileged access.',
    receipt: 'Check the original replacement receipt',
  },
  'fa-IR': {
    login: 'ورود با سخت‌افزار ثبت‌شده',
    enroll: 'آغاز ثبت تحت نظارت',
    replace: 'جایگزینی دستگاه امنیتی',
    lost: 'به دستگاه‌های امنیتی دسترسی ندارم',
    account: 'شناسه حساب',
    device: 'شناسه دستگاه ثبت‌شده',
    operation: 'شناسه عملیات ثبت',
    authorization: 'مجوز یک‌بارمصرف ثبت',
    profile: 'شناسه نمایه سخت‌افزاری تأییدشده',
    next: 'ادامه',
    cancel: 'لغو و پاک کردن این صفحه',
    fresh: 'تأیید دوباره این نشست با دستگاه امنیتی آن',
    admitted: 'ورود ممتاز با سخت‌افزار تأیید شد.',
    pending: 'هر دو دستگاه تأیید شدند.',
    loss: 'اگر به هیچ‌یک از دستگاه‌های ثبت‌شده دسترسی ندارید، دسترسی ممتاز حساب تحت نظارت مسدود است.',
    receipt: 'بررسی رسید عملیات اصلی جایگزینی',
  },
};

function press(name: string) {
  fireEvent.click(screen.getByRole('button', { name }));
}

function enter(label: string, value: string): HTMLInputElement {
  const input = screen.getByLabelText<HTMLInputElement>(label);
  fireEvent.change(input, { target: { value } });
  return input;
}

beforeEach(() => {
  jest.resetAllMocks();
  jest.mocked(PrivilegedCeremonyClient).mockImplementation(() => authority as unknown as PrivilegedCeremonyClient);
});

describe.each(['en', 'fa-IR'] as const)('privileged ceremonies in %s', (locale) => {
  const label = terms[locale];
  async function submit(button = label.next) {
    await act(async () => press(button));
  }

  it('keeps enrollment private and requires each separate registration, possession and grant step', async () => {
    const view = render(<PrivilegedAccess />, { locale });
    expect(authority.redeem).not.toHaveBeenCalled();
    press(label.enroll);
    expect(document.activeElement).toBe(screen.getByRole('heading', { name: label.enroll }));
    enter(label.account, account);
    enter(label.operation, operation);
    const secret = enter(label.authorization, invitation);
    expect(secret.type).toBe('password');
    expect(secret.dir).toBe('ltr');
    await submit();
    expect(authority.redeem).toHaveBeenCalledWith({ account, operation }, invitation, expect.any(AbortSignal));
    expect(document.activeElement).toBe(screen.getByRole('heading'));
    enter(label.profile, profile);
    await submit();
    await submit();
    enter(label.profile, profile);
    await submit();
    await submit();
    await submit();
    await submit();
    expect(authority.register.mock.calls.map((call) => [call[1], call[2]])).toEqual([[1, profile], [2, profile]]);
    expect(authority.assert.mock.calls.map((call) => [call[1], call[2]])).toEqual([
      [1, 'possess'], [2, 'possess'], [1, 'grant'], [2, 'grant'],
    ]);
    expect(authority.login).not.toHaveBeenCalled();
    expect(screen.getByRole('status').textContent).toContain(label.pending);
    expect(view.container.textContent).not.toContain(account);
    expect(view.container.innerHTML).not.toContain(invitation);
    expect(window.location.href).not.toContain(operation);
  });

  it('shows withdrawn authority and removes privileged controls when reauthentication fails', async () => {
    authority.login.mockResolvedValue({ kind: 'session' });
    authority.reauthenticate.mockRejectedValueOnce(new PortalError('privileged_authority_denied', 403));
    render(<PrivilegedAccess />, { locale });
    press(label.login);
    enter(label.account, account);
    enter(label.device, device);
    await submit();
    expect(screen.getByRole('heading').textContent).toBe(label.admitted);
    await submit(label.fresh);
    expect(screen.queryByRole('button', { name: label.fresh })).toBeNull();
    expect(authority.clearAuthority).toHaveBeenCalled();
    expect(screen.getByRole('status').textContent).toBeTruthy();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: label.login }));
  });

  it('uses the original read-only receipt after an uncertain replacement commit', async () => {
    authority.authorizeReplacement.mockResolvedValue(2);
    authority.commitReplacement.mockRejectedValueOnce(new PortalError('outcome_unknown', 503, true));
    authority.replacementCommitted.mockResolvedValue(true);
    render(<PrivilegedAccess />, { locale });
    press(label.replace);
    enter(label.account, account);
    enter(label.device, device);
    await submit();
    expect(authority.authorizeReplacement).toHaveBeenCalledWith(expect.objectContaining({ account }), device, expect.any(AbortSignal));
    enter(label.profile, profile);
    await submit();
    await submit();
    await submit();
    expect(authority.commitReplacement).toHaveBeenCalledTimes(1);
    expect(authority.replacementCommitted).not.toHaveBeenCalled();
    await submit(label.receipt);
    expect(authority.replacementCommitted.mock.calls[0][0]).toEqual(authority.commitReplacement.mock.calls[0][0]);
    expect(authority.commitReplacement).toHaveBeenCalledTimes(1);
  });

  it('does not issue recovery requests after the user reports total loss', () => {
    render(<PrivilegedAccess />, { locale });
    press(label.lost);
    expect(screen.getByText(label.loss)).toBeTruthy();
    expect(screen.queryByRole('form')).toBeNull();
    expect(authority.login).not.toHaveBeenCalled();
    expect(authority.authorizeReplacement).not.toHaveBeenCalled();
  });
});

it('clears pending inputs and suppresses a late successful response after cancellation', async () => {
  let finish!: (result: { kind: 'session' }) => void;
  authority.login.mockReturnValue(new Promise((resolve) => { finish = resolve; }));
  render(<PrivilegedAccess />);
  press(terms.en.login);
  enter(terms.en.account, account);
  enter(terms.en.device, device);
  press(terms.en.next);
  await waitFor(() => expect(authority.login).toHaveBeenCalledTimes(1));
  const signal = authority.login.mock.calls[0][2] as AbortSignal;
  press(terms.en.cancel);
  expect(signal.aborted).toBe(true);
  await act(async () => finish({ kind: 'session' }));
  expect(screen.queryByRole('button', { name: terms.en.fresh })).toBeNull();
  expect(screen.queryByLabelText(terms.en.device)).toBeNull();
});

it('renders no fields, scripts or submit controls in the client component before hydration', () => {
  const markup = renderToStaticMarkup(<I18nTestProvider><PrivilegedAccess /></I18nTestProvider>);
  expect(markup).not.toMatch(/<(form|input|button|script)\b/i);
});
