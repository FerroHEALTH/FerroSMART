// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    AppLink,
    buttonVariants,
    DefinitionList,
    OverviewPage,
    StatusBadge,
    Table,
    TableBody,
    TableCell,
    TableHead,
    TableHeader,
    TableRow,
    useFormat,
    type AttentionItem,
    type ChartPoint,
    type OverviewStats,
    type Stat,
} from '@ferrohealth/ui';
import { Head, Link, setLayoutProps, usePage } from '@inertiajs/react';
import { useState, type ReactNode } from 'react';

import { useConsoleMessages } from '@/lang';
import { WARN_DAYS, daysUntil } from '@/lib/trust';
import type { Key, Overview as OverviewDocument, Part, Provider, Window } from '@/types/overview';

/** The figures of the overview, a card read on its own, or the line that says it failed. */
function readPart<T>(part: Part<T>, failed: (status: string) => string, draw: (items: T[]) => ReactNode): ReactNode {
    return part.state === 'read' ? (
        draw(part.items)
    ) : (
        <p className="text-sm text-destructive">{failed(String(part.status))}</p>
    );
}

/** A card of the overview with the way to its page under it. */
function Leading({ href, words, card }: Readonly<{ href: string; words: string; card: ReactNode }>) {
    return (
        <div className="flex flex-col items-start gap-3">
            <div className="w-full">{card}</div>
            <AppLink href={href} className={buttonVariants({ variant: 'outline', size: 'sm' })}>
                {words}
            </AppLink>
        </div>
    );
}

/**
 * The overview of FerroSMART: who signs in, what is granted and refused, the identity providers
 * that need attention, the tokens issued and the signing keys.
 */
export default function Overview({
    overview,
    providers,
    keys,
}: Readonly<{ overview: OverviewDocument; providers: Part<Provider>; keys: Part<Key> }>) {
    const t = useConsoleMessages();
    const o = t.overview;
    const format = useFormat();
    const { at } = usePage().props;
    const now = at ?? new Date().toISOString();
    const n = format.number;
    const [period, setPeriod] = useState('24h');
    setLayoutProps({ crumbs: [{ title: t.nav.overview }] });

    const trend = (counted: Window): Pick<Stat, 'trend'> & { line: string } => {
        if (counted.week_before === 0) return { line: counted.last_24h === 0 ? o.same : o.noneBefore };
        const change = Math.round(((counted.last_24h - counted.week_before) / counted.week_before) * 100);
        if (change === 0) return { line: o.same };
        const percent = `${change > 0 ? '+' : ''}${n(change)}%`;
        return { line: o.change(percent), trend: { direction: change > 0 ? 'up' : 'down', label: percent } };
    };
    const stats: OverviewStats = [
        { id: 'sign-ins', label: o.signIns, value: n(overview.sign_ins.last_24h), ...trend(overview.sign_ins) },
        {
            id: 'grants',
            label: o.grants,
            value: n(overview.grants.live),
            line: o.keptAfterSignOut(n(overview.grants.offline)),
        },
        { id: 'tokens', label: o.tokens, value: n(overview.tokens.last_24h), ...trend(overview.tokens) },
        { id: 'refused', label: o.refused, value: n(overview.refused.last_24h), ...trend(overview.refused) },
    ];

    const attention: AttentionItem[] = [];
    if (providers.state === 'read') {
        for (const provider of providers.items) {
            if (!provider.ok) {
                attention.push({
                    id: `failing-${provider.name}`,
                    title: o.failingItem(provider.label),
                    meta: o.failingMeta,
                    tone: 'bad',
                    state: o.failingState,
                    href: `/upstreams/${encodeURIComponent(provider.name)}`,
                });
            }
            if (provider.certificates_end && daysUntil(provider.certificates_end, now) <= WARN_DAYS) {
                attention.push({
                    id: `expires-${provider.name}`,
                    title: o.expiresItem(
                        provider.label,
                        format.duration(daysUntil(provider.certificates_end, now) * 86_400),
                    ),
                    meta: o.expiresMeta(format.date(provider.certificates_end)),
                    tone: 'warn',
                    state: o.expiresState,
                    href: `/upstreams/${encodeURIComponent(provider.name)}`,
                });
            }
            if (provider.valid_until && Date.parse(provider.valid_until) < Date.parse(now)) {
                attention.push({
                    id: `stale-${provider.name}`,
                    title: o.staleItem(provider.label),
                    meta: o.staleMeta(format.date(provider.valid_until)),
                    tone: 'bad',
                    state: o.staleState,
                    href: `/upstreams/${encodeURIComponent(provider.name)}`,
                });
            }
        }
    }

    const series = overview.issued.find((issued) => issued.period === period) ?? overview.issued[0];
    const data: ChartPoint[] =
        series?.from === null || series === undefined
            ? []
            : series.counts.map((count, index) => ({
                  at: new Date(Date.parse(series.from ?? now) + index * series.step_hours * 3_600_000).toISOString(),
                  tokens: count,
              }));
    const total = series?.counts.reduce((sum, count) => sum + count, 0) ?? 0;

    const providerCard = readPart(providers, o.unread, (items) =>
        items.length === 0 ? (
            <p className="text-sm text-muted-foreground">{o.noProviders}</p>
        ) : (
            <DefinitionList
                items={items.map((provider) => {
                    const ends = provider.certificates_end ? daysUntil(provider.certificates_end, now) : null;
                    let badge: ReactNode;
                    if (!provider.ok) badge = <StatusBadge tone="bad">{o.failingState}</StatusBadge>;
                    else if (ends !== null && ends <= WARN_DAYS)
                        badge = <StatusBadge tone="warn">{o.expiresIn(format.duration(ends * 86_400))}</StatusBadge>;
                    else badge = <StatusBadge tone="ok">{o.reachable}</StatusBadge>;
                    return {
                        id: provider.name,
                        label: provider.label,
                        value: o.protocols[provider.protocol] ?? provider.protocol,
                        aside: badge,
                    };
                })}
            />
        ),
    );
    const keyCard = readPart(keys, o.unread, (items) => (
        <Table>
            <TableHeader>
                <TableRow>
                    <TableHead>{o.algorithm}</TableHead>
                    <TableHead phone="under">{o.keyId}</TableHead>
                    <TableHead className="text-right">{o.state}</TableHead>
                </TableRow>
            </TableHeader>
            <TableBody>
                {items.map((key, index) => (
                    <TableRow key={key.kid ?? index}>
                        <TableCell
                            under={[{ label: o.keyId, value: <span className="font-mono">{key.kid ?? '-'}</span> }]}
                        >
                            {key.alg ?? '-'}
                        </TableCell>
                        <TableCell phone="under" className="font-mono text-xs">
                            {key.kid ? <AppLink href={`/keys/${encodeURIComponent(key.kid)}`}>{key.kid}</AppLink> : '-'}
                        </TableCell>
                        <TableCell oneLine className="text-right">
                            <StatusBadge tone={key.state === 'active' ? 'ok' : 'neutral'}>
                                {o.keyStates[key.state] ?? key.state}
                            </StatusBadge>
                        </TableCell>
                    </TableRow>
                ))}
            </TableBody>
        </Table>
    ));

    return (
        <>
            <Head title={t.nav.overview} />
            <OverviewPage
                description={o.line(n(overview.clients.registered), n(overview.people))}
                primary={
                    <Link href="/apps/register" className={buttonVariants()}>
                        {t.nav.registerApp}
                    </Link>
                }
                stats={stats}
                attention={{ items: attention, empty: o.nothing }}
                charts={[
                    {
                        title: o.issued,
                        description: o.issuedLine,
                        data,
                        xKey: 'at',
                        series: [{ key: 'tokens', label: o.tokensSeries }],
                        summary: o.issuedSummary(n(total)),
                        periods: overview.issued.map((issued) => ({
                            value: issued.period,
                            label: o.periods[issued.period] ?? issued.period,
                        })),
                        period: series?.period,
                        onPeriodChange: setPeriod,
                        formatX: (iso) => ((series?.step_hours ?? 24) < 24 ? format.shortTime(iso) : format.date(iso)),
                    },
                ]}
                details={{
                    status: {
                        title: o.providers,
                        children: <Leading href="/upstreams" words={o.allProviders} card={providerCard} />,
                    },
                    table: { title: o.keys, children: <Leading href="/keys" words={o.allKeys} card={keyCard} /> },
                }}
            />
        </>
    );
}
