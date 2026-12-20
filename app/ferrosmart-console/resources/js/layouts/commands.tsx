// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import type { CommandEntry, CommandSection, NavGroup } from '@ferrohealth/ui';
import { CircleHelpIcon, KeyboardIcon, Settings2Icon, UserIcon } from 'lucide-react';
import { useState } from 'react';

import { useConsoleMessages } from '@/lang';

/** Whether `entry` reads as `query` in its title or keywords. */
function matches(entry: CommandEntry, query: string): boolean {
    const wanted = query.trim().toLowerCase();
    return [entry.action === 'shortcuts' ? '' : entry.title, ...(entry.keywords ?? [])].some((word) =>
        word.toLowerCase().includes(wanted),
    );
}

/** The ⌘K menu: the sidebar's pages and the console's actions, filtered by what is typed. */
export function useCommands(nav: readonly NavGroup[]): {
    sections: CommandSection[];
    query: string;
    setQuery: (query: string) => void;
} {
    const c = useConsoleMessages().commands;
    const [query, setQuery] = useState('');
    const pages: CommandEntry[] = nav.flatMap((group) =>
        group.items.flatMap((item) =>
            item.items
                ? item.items.map((sub) => ({ id: sub.href, title: sub.title, href: sub.href, icon: item.icon }))
                : [{ id: item.href, title: item.title, href: item.href, icon: item.icon }],
        ),
    );
    const actions: CommandEntry[] = [
        { id: 'profile', title: c.profile, href: '/profile', icon: <UserIcon aria-hidden="true" /> },
        { id: 'preferences', title: c.preferences, href: '/preferences', icon: <Settings2Icon aria-hidden="true" /> },
        { id: 'help', title: c.help, href: '/help', icon: <CircleHelpIcon aria-hidden="true" /> },
        { id: 'shortcuts', action: 'shortcuts', keywords: [c.shortcuts], icon: <KeyboardIcon aria-hidden="true" /> },
    ];
    const wanted = (entries: CommandEntry[]) =>
        query.trim() === '' ? entries : entries.filter((entry) => matches(entry, query));
    const sections: CommandSection[] = [
        { heading: c.goTo, entries: wanted(pages) },
        { heading: c.actions, entries: wanted(actions) },
    ].filter((section) => section.entries.length > 0);
    return { sections, query, setQuery };
}
