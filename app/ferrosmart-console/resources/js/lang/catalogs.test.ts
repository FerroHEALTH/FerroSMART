// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it } from 'vite-plus/test';

import { en } from './en';
import { nl } from './nl';

const faults = Object.keys(en.refused.faults) as (keyof typeof en.refused.faults)[];

describe('the catalogs', () => {
    it('word every fault FerroSMART names, in every language', () => {
        for (const catalog of [en, nl]) {
            for (const fault of faults) {
                expect(catalog.refused.faults[fault].title('Ward Board')).not.toBe('');
                expect(catalog.refused.faults[fault].line).not.toBe('');
            }
        }
    });

    it('word every notice the server leaves, in every language', () => {
        expect(Object.keys(nl.notices).sort()).toEqual(Object.keys(en.notices).sort());
    });
});
