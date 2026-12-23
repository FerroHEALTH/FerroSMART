// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    AppShell,
    LinkProvider,
    TableSkeleton,
    useSessionWatch,
    type Crumb,
    type LinkProps,
    type NavGroup,
} from '@ferrohealth/ui';
import { Link, router, usePage } from '@inertiajs/react';
import {
    AppWindowIcon,
    KeyRoundIcon,
    KeySquareIcon,
    LayoutGridIcon,
    NetworkIcon,
    ScrollTextIcon,
    ShieldCheckIcon,
    UsersIcon,
} from 'lucide-react';
import type { ReactNode } from 'react';

import { languages, useConsoleMessages } from '@/lang';
import { useCommands } from '@/layouts/commands';
import { product, siblings } from '@/lib/brand';
import { useSlowVisit } from '@/lib/loading';
import { changeLanguage, isSignedIn } from '@/lib/session';
import { goToKeys, shortcutGroups } from '@/lib/shortcuts';

/** An Inertia visit for every link the shell draws. Prefetch stays off: a hover is no admin read. */
function InertiaLink(props: Readonly<LinkProps>) {
    return <Link {...props} />;
}

/** Whether `href` is the page `url` shows, or a page under it. */
function within(url: string, href: string): boolean {
    const path = url.split('?')[0] ?? url;
    return href === '/' ? path === '/' : path === href || path.startsWith(`${href}/`);
}

/** The sidebar of NAV.md, holding the pages built so far. */
function useNav(url: string): NavGroup[] {
    const t = useConsoleMessages().nav;
    return [
        {
            label: t.access,
            items: [
                {
                    title: t.overview,
                    href: '/',
                    icon: <LayoutGridIcon aria-hidden="true" />,
                    isActive: within(url, '/'),
                },
                {
                    title: t.apps,
                    icon: <AppWindowIcon aria-hidden="true" />,
                    items: [
                        {
                            title: t.allApps,
                            href: '/apps',
                            isActive: within(url, '/apps') && !within(url, '/apps/register'),
                        },
                        { title: t.registerApp, href: '/apps/register', isActive: within(url, '/apps/register') },
                        { title: t.launches, href: '/launches', isActive: within(url, '/launches') },
                    ],
                },
                {
                    title: t.people,
                    icon: <UsersIcon aria-hidden="true" />,
                    items: [
                        { title: t.allPeople, href: '/people', isActive: within(url, '/people') },
                        { title: t.sessions, href: '/sessions', isActive: within(url, '/sessions') },
                    ],
                },
            ],
        },
        {
            label: t.policy,
            items: [
                {
                    title: t.scopes,
                    href: '/scopes',
                    icon: <KeyRoundIcon aria-hidden="true" />,
                    isActive: within(url, '/scopes'),
                },
                {
                    title: t.roleList,
                    href: '/roles',
                    icon: <ShieldCheckIcon aria-hidden="true" />,
                    isActive: within(url, '/roles'),
                },
            ],
        },
        {
            label: t.trust,
            items: [
                {
                    title: t.upstreams,
                    href: '/upstreams',
                    icon: <NetworkIcon aria-hidden="true" />,
                    isActive: within(url, '/upstreams'),
                },
                {
                    title: t.keys,
                    href: '/keys',
                    icon: <KeySquareIcon aria-hidden="true" />,
                    isActive: within(url, '/keys'),
                },
            ],
        },
        {
            label: t.records,
            items: [
                {
                    title: t.audit,
                    href: '/audit',
                    icon: <ScrollTextIcon aria-hidden="true" />,
                    isActive: within(url, '/audit'),
                },
            ],
        },
    ];
}

/** The console frame around every signed-in page. */
export function ConsoleLayout({ crumbs = [], children }: Readonly<{ crumbs?: Crumb[]; children: ReactNode }>) {
    const page = usePage();
    const { operator, session, site, locale, preferences, csrfToken } = page.props;
    const t = useConsoleMessages();
    const nav = useNav(page.url);
    const slow = useSlowVisit();
    const k = t.shortcuts;
    const commands = useCommands(nav);
    useSessionWatch({
        session: session ?? null,
        isSignedIn,
        onEnded: () => window.location.assign('/session-expired'),
    });
    const role = t.roles[operator?.role ?? 'person'];
    return (
        <LinkProvider link={InertiaLink}>
            <AppShell
                product={product}
                products={siblings(site?.products ?? [])}
                organisation={site?.organisation ?? ''}
                nav={nav}
                links={{
                    settingsHref: '/settings',
                    helpHref: '/help',
                    active: within(page.url, '/settings') ? 'settings' : within(page.url, '/help') ? 'help' : undefined,
                }}
                account={{
                    viewer: {
                        kind: 'person',
                        user: { name: operator?.name ?? role, role },
                        profileHref: '/profile',
                        signOut: { action: '/logout', fields: { _token: csrfToken ?? '' } },
                    },
                    preferencesHref: '/preferences',
                    languages,
                    language: locale ?? 'en',
                    onLanguageChange: changeLanguage,
                }}
                crumbs={crumbs}
                commands={commands.sections}
                commandQuery={commands.query}
                onCommandQueryChange={commands.setQuery}
                shortcuts={shortcutGroups(k)}
                singleKeyShortcuts={preferences?.singleKeyShortcuts ?? true}
                goTo={goToKeys(k)}
                onNavigate={(href) => router.visit(href)}
            >
                {/* The page stays mounted while the next one loads, so a visit that fails keeps its fields. */}
                {slow ? <TableSkeleton /> : null}
                <div className={slow ? 'hidden' : 'contents'}>{children}</div>
            </AppShell>
        </LinkProvider>
    );
}
