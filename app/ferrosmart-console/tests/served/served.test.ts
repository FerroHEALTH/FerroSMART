// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { expect, test } from 'vitest';

import { serves } from './served.ts';

test('a route is served at its own address and method alone', () => {
    expect(serves('GET', '/admin/clients')).toBe(true);
    expect(serves('GET', '/clients')).toBe(false);
    expect(serves('PATCH', '/admin/clients')).toBe(false);
});

test('a parameter takes any one segment, and never none or two', () => {
    expect(serves('GET', '/admin/audit/7')).toBe(true);
    expect(serves('GET', '/admin/audit/')).toBe(false);
    expect(serves('GET', '/admin/audit/7/no/such')).toBe(false);
});
