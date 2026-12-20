// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it } from 'vite-plus/test';

import { detailLabel } from './audit';

describe('a detail label', () => {
    it('reads a one-word name with a capital', () => {
        expect(detailLabel('grant')).toBe('Grant');
    });

    it('reads an underscored name as words', () => {
        expect(detailLabel('client_id')).toBe('Client id');
    });
});
