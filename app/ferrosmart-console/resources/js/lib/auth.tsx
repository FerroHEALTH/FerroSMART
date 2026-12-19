// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { ProductMark, type AuthLanguage, type AuthProduct } from '@ferrohealth/ui';
import { router, usePage } from '@inertiajs/react';

import { languages, useConsoleMessages } from '@/lang';

/** The frame of every page a person meets during an authorization: FerroSMART and the organisation, and the language. */
export function useAuthFrame(): { product: AuthProduct; language: AuthLanguage } {
    const { locale, site } = usePage().props;
    const t = useConsoleMessages();
    const organisation = site?.organisation ?? '';
    return {
        product: {
            name: organisation ? `${t.product} · ${organisation}` : t.product,
            logo: <ProductMark product="ferrosmart" />,
        },
        language: {
            languages,
            language: locale ?? 'en',
            onLanguageChange: (code) =>
                router.put(
                    '/language',
                    { locale: code },
                    {
                        preserveScroll: true,
                        onSuccess: () => router.replace({ preserveScroll: true, preserveState: true }),
                    },
                ),
        },
    };
}
