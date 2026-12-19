// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import '../css/app.css';
import { createInertiaApp, type ResolvedComponent } from '@inertiajs/react';

import { LocaleLayout } from '@/layouts/LocaleLayout';

type PageModule = { default: ResolvedComponent };

const pages = import.meta.glob<PageModule>('./pages/**/*.tsx');

void createInertiaApp({
    serverHead: true,
    progress: { color: 'var(--primary)' },
    resolve: async (name) => {
        const page = pages[`./pages/${name}.tsx`];
        if (!page) {
            throw new Error(`Page not found: ${name}`);
        }
        return (await page()).default;
    },
    layout: () => LocaleLayout,
});
