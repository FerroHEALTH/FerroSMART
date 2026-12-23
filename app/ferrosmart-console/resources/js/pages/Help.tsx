// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { HelpPage, useRecentRequests, type AboutSection } from '@ferrohealth/ui';
import { Head, setLayoutProps, usePage } from '@inertiajs/react';
import { LayoutGridIcon, Settings2Icon, UserIcon } from 'lucide-react';

import { useConsoleMessages } from '@/lang';
import { everyShortcut } from '@/lib/shortcuts';

import packageJson from '../../../package.json';

/** The book every guide links into. */
const BOOK = 'https://ferrosmart.eu/docs/';

/** A release note as plain text: a Markdown link keeps its text, and code and bold lose their marks. */
function plainNote(note: string): string {
    return note.replaceAll(/\[([^\]]+)\]\([^)]+\)/g, '$1').replaceAll(/`|\*\*/g, '');
}

/** The book, the shortcuts, what is new, the diagnostic and About, read from this build. */
export default function Help({
    version,
    notes,
    issuer,
}: Readonly<{ version: string; notes: string[]; issuer: string }>) {
    const t = useConsoleMessages();
    const h = t.help;
    const { requestId } = usePage().props;
    const requestIds = useRecentRequests(requestId ?? null);
    setLayoutProps({ crumbs: [{ title: h.title }] });
    const ui = packageJson.dependencies['@ferrohealth/ui'];
    const react = packageJson.dependencies.react;
    const text = [`FerroSMART ${version}`, `${h.issuer}: ${issuer}`, `@ferrohealth/ui ${ui}`, `React ${react}`].join(
        '\n',
    );
    const sections: AboutSection[] = [
        {
            id: 'server',
            title: h.server,
            facts: [
                { id: 'product', label: h.product, value: `FerroSMART ${version}` },
                { id: 'issuer', label: h.issuer, value: <code>{issuer}</code> },
                { id: 'licence', label: h.licence, value: 'Business Source License 1.1' },
                { id: 'manufacturer', label: h.manufacturer, value: 'Cadasto B.V.' },
            ],
        },
        {
            id: 'specifications',
            title: h.specifications,
            facts: h.specificationList.map(([label, value]) => ({ id: label, label, value })),
        },
    ];
    return (
        <>
            <Head title={h.title} />
            <HelpPage
                docsSearch={{ action: BOOK, param: 'search' }}
                tasks={[
                    {
                        id: 'overview',
                        title: h.tasks.overview.title,
                        description: h.tasks.overview.description,
                        href: '/',
                        icon: <LayoutGridIcon aria-hidden="true" />,
                    },
                    {
                        id: 'profile',
                        title: h.tasks.profile.title,
                        description: h.tasks.profile.description,
                        href: '/profile',
                        icon: <UserIcon aria-hidden="true" />,
                    },
                    {
                        id: 'preferences',
                        title: h.tasks.preferences.title,
                        description: h.tasks.preferences.description,
                        href: '/preferences',
                        icon: <Settings2Icon aria-hidden="true" />,
                    },
                ]}
                guides={[
                    { id: 'book', title: h.guides.book, href: BOOK },
                    { id: 'upstream', title: h.guides.upstream, href: `${BOOK}install/upstream.html` },
                    { id: 'clients', title: h.guides.clients, href: `${BOOK}configure/clients.html` },
                    { id: 'keys', title: h.guides.keys, href: `${BOOK}operate/keys.html` },
                    { id: 'operate', title: h.guides.operate, href: `${BOOK}operate/operations.html` },
                ]}
                shortcuts={everyShortcut(t.shortcuts)}
                release={{
                    version,
                    notes: notes.length > 0 ? notes.map(plainNote) : [h.noNotes],
                    allHref: `${BOOK}changelog.html`,
                }}
                diagnostic={{
                    text,
                    requestIds,
                    supportHref: 'https://github.com/FerroHEALTH/FerroSMART/issues/new/choose',
                }}
                about={{ sections, text }}
            />
        </>
    );
}
