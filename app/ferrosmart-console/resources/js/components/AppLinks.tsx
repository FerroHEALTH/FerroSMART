// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { useConsoleMessages } from '@/lang';
import type { App } from '@/types/global';

/** The app's own pages from its registration: about, privacy policy and terms of service. */
export function AppLinks({ app }: Readonly<{ app: App }>) {
    const t = useConsoleMessages().appLinks;
    const links = [
        { href: app.home, label: t.about(app.name) },
        { href: app.policy, label: t.policy },
        { href: app.terms, label: t.terms },
    ].filter((link): link is { href: string; label: string } => safe(link.href));
    return links.length > 0 ? (
        <nav aria-label={t.label(app.name)} className="flex flex-wrap gap-x-4 gap-y-1 text-sm text-muted-foreground">
            {links.map((link) => (
                <a
                    key={link.href}
                    href={link.href}
                    rel="noreferrer noopener"
                    target="_blank"
                    className="underline-offset-4 hover:underline"
                >
                    {link.label}
                </a>
            ))}
        </nav>
    ) : null;
}

/** Whether `href` is an `https` address, the one scheme a registration's page may have here. */
function safe(href: string | null): boolean {
    if (!href) return false;
    try {
        return new URL(href).protocol === 'https:';
    } catch {
        return false;
    }
}
