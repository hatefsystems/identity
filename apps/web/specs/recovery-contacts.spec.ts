/** @jest-environment node */

import { recoveryContactsResponse } from '../app/_lib/portal/contracts';
import { PortalError } from '../app/_lib/portal/errors';

const email = {
  value: 'private@fixture.invalid',
  verified: true,
  verified_at: '2000-03-07T15:00:00.123456Z',
  recovery_status: 'cooling',
  recovery_eligible_at: '2000-03-08T15:00:00.123456Z',
};

it('preserves the server decision and microseconds even with a later browser clock', () => {
  expect(recoveryContactsResponse({ email, phone: null })).toEqual({
    email: { state: 'cooling', at: email.recovery_eligible_at },
    phone: { state: 'absent' },
  });
  expect(
    recoveryContactsResponse({
      email: { ...email, recovery_status: 'unknown', recovery_eligible_at: null },
      phone: { ...email, recovery_status: 'eligible' },
    })
  ).toEqual({
    email: { state: 'unknown' },
    phone: { state: 'eligible', at: email.recovery_eligible_at },
  });
});

it.each([
  { verified: false },
  { recovery_eligible_at: null },
  { recovery_eligible_at: '2026-02-30T12:00:00Z' },
  { recovery_eligible_at: '2026-02-20T12:00:00+03:30' },
  { recovery_status: 'unknown' },
  { recovery_status: 'pending' },
])('rejects inconsistent recovery projections', (patch) => {
  expect(() => recoveryContactsResponse({ email: { ...email, ...patch }, phone: null })).toThrow(
    PortalError
  );
});
