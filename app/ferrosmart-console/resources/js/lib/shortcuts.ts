// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import type { GoTo, Shortcut, ShortcutGroup } from '@ferrohealth/ui';

import type { ConsoleMessages } from '@/lang/en';

type Words = ConsoleMessages['shortcuts'];

/** The pages `G` then a letter opens, which the shell answers and its dialog lists under "Go to". */
export function goToKeys(k: Words): GoTo[] {
    return [
        { key: 'o', href: '/', label: k.goOverview },
        { key: 'u', href: '/profile', label: k.goProfile },
        { key: 'p', href: '/preferences', label: k.goPreferences },
        { key: 'h', href: '/help', label: k.goHelp },
    ];
}

/** The console's shortcuts by where they hold, beside the shell's go-to keys. */
export function shortcutGroups(k: Words): ShortcutGroup[] {
    return [
        {
            heading: k.everywhere,
            shortcuts: [
                { label: k.commandMenu, keys: ['⌘', 'K'] },
                { label: k.list, keys: ['?'] },
                { label: k.sidebar, keys: ['⌘', 'B'] },
                { label: k.closeDialog, keys: ['Esc'] },
            ],
        },
    ];
}

/** Every shortcut in one list, as Help and Preferences show them. */
export function everyShortcut(k: Words): Shortcut[] {
    return [
        ...shortcutGroups(k).flatMap((group) => group.shortcuts),
        ...goToKeys(k).map(({ key, label }) => ({ label, keys: ['G', key.toUpperCase()] })),
    ];
}
