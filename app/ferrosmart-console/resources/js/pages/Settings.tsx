// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { PageHeader, SettingsSection, useFormat, type Setting } from '@ferrohealth/ui';
import { Head, setLayoutProps } from '@inertiajs/react';

import { useConsoleMessages } from '@/lang';
import type { SettingRead } from '@/types/settings';

/** The sections of the page, in the canvas's order, each with its configuration section and keys. */
const SECTIONS = [
    {
        id: 'consent',
        section: '[ferrosmart.branding]',
        keys: ['ferrosmart.branding.consent_text', 'ferrosmart.branding.smart_style_url'],
    },
    {
        id: 'deployment',
        section: '[ferrosmart]',
        keys: [
            'ferrosmart.name',
            'ferrosmart.issuer',
            'ferrosmart.assurance_minimum',
            'ferrosmart.require_pushed_authorization_requests',
        ],
    },
    {
        id: 'tokens',
        section: '[ferrosmart]',
        keys: [
            'ferrosmart.access_token_lifetime',
            'ferrosmart.online_idle',
            'ferrosmart.refresh_idle',
            'ferrosmart.role_access_lifetime',
            'ferrosmart.picker.recent_retention',
        ],
    },
    {
        id: 'apps',
        section: '[ferrosmart.registration]',
        keys: [
            'ferrosmart.registration.open',
            'ferrosmart.registration.scope',
            'ferrosmart.interaction.url',
            'ferrosmart.interaction.client_id',
            'ferrosmart.audit.feed.url',
        ],
    },
] as const;

/** The settings FerroSMART runs on, each with where its value came from. */
export default function Settings({ settings }: Readonly<{ settings: SettingRead[] }>) {
    const t = useConsoleMessages();
    const s = t.settings;
    const { duration } = useFormat();
    setLayoutProps({ crumbs: [{ title: s.title }] });
    const byKey = new Map(settings.map((setting) => [setting.key, setting]));
    const shown = (setting: SettingRead): string => {
        const { key, value } = setting;
        if (value === null || value === '') return s.unset;
        if (typeof value === 'boolean') return value ? s.on : s.off;
        if (typeof value === 'number') return duration(value);
        if (Array.isArray(value)) return value.length === 0 ? s.none : value.join(' ');
        if (key === 'ferrosmart.assurance_minimum') return s.floors[value] ?? value;
        return value;
    };
    return (
        <>
            <Head title={s.title} />
            <PageHeader title={s.title} description={s.line} />
            <div className="grid gap-4">
                {SECTIONS.map((group) => {
                    const rows: Setting[] = group.keys.flatMap((key) => {
                        const setting = byKey.get(key);
                        return setting === undefined
                            ? []
                            : [{ id: key, label: s.labels[key], value: shown(setting), source: setting.source }];
                    });
                    return rows.length === 0 ? null : (
                        <SettingsSection
                            key={group.id}
                            title={s.sections[group.id]}
                            section={group.section}
                            settings={rows}
                        />
                    );
                })}
            </div>
        </>
    );
}
