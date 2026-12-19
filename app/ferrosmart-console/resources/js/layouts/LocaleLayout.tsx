// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { I18nProvider, ThemeProvider, useRecentRequests } from '@ferrohealth/ui';
import { usePage } from '@inertiajs/react';
import { useEffect, type ReactNode } from 'react';

/** Gives every page the language the person chose or their request asked for, and the site's time zone. */
export function LocaleLayout({ children }: Readonly<{ children: ReactNode }>) {
    const { locale, site, requestId } = usePage().props;
    useEffect(() => {
        document.documentElement.lang = locale ?? 'en';
    }, [locale]);
    useRecentRequests(requestId ?? null);
    return (
        <ThemeProvider>
            <I18nProvider locale={locale ?? 'en'} timeZone={site?.time_zone ?? 'UTC'} dateFormat="medium">
                {children}
            </I18nProvider>
        </ThemeProvider>
    );
}
