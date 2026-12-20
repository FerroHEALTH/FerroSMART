// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { PreferencesPage, useTheme, type PreferenceValues } from '@ferrohealth/ui';
import { Head, router, setLayoutProps, usePage } from '@inertiajs/react';
import { useState } from 'react';

import { languages, useConsoleMessages } from '@/lang';
import { everyShortcut } from '@/lib/shortcuts';

/** The operator's choices, kept in this browser; the theme stays with the browser's own storage. */
export default function Preferences() {
    const t = useConsoleMessages();
    const p = t.preferences;
    const { locale, preferences, site } = usePage().props;
    const { theme, setTheme } = useTheme();
    const [processing, setProcessing] = useState(false);
    setLayoutProps({ crumbs: [{ title: p.title }] });
    const siteZone = site?.time_zone ?? 'UTC';
    const zones = Intl.supportedValuesOf('timeZone');
    const initial: PreferenceValues = {
        theme,
        density: preferences.density,
        language: locale,
        dateFormat: preferences.dateFormat,
        timeZone: preferences.timeZone ?? siteZone,
        singleKeyShortcuts: preferences.singleKeyShortcuts,
    };
    const submit = (values: PreferenceValues) => {
        setTheme(values.theme);
        router.put(
            '/preferences',
            {
                language: values.language,
                density: values.density,
                dateFormat: values.dateFormat,
                timeZone: values.timeZone === siteZone ? null : values.timeZone,
                singleKeyShortcuts: values.singleKeyShortcuts,
            },
            {
                preserveScroll: true,
                onStart: () => setProcessing(true),
                onFinish: () => setProcessing(false),
            },
        );
    };
    return (
        <>
            <Head title={p.title} />
            <PreferencesPage
                initial={initial}
                kept="browser"
                onSubmit={submit}
                cancelHref="/"
                languages={languages}
                timeZones={[
                    { value: siteZone, label: p.siteZone(siteZone) },
                    ...zones.filter((zone) => zone !== siteZone).map((zone) => ({ value: zone, label: zone })),
                ]}
                shortcuts={everyShortcut(t.shortcuts)}
                processing={processing}
            />
        </>
    );
}
