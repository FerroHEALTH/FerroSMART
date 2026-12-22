// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Card,
    CardContent,
    CopyButton,
    DefinitionList,
    JsonBlock,
    PageHeader,
    StatusBadge,
    Table,
    TableBody,
    TableCell,
    TableHead,
    TableHeader,
    TableRow,
    useFormat,
} from '@ferrohealth/ui';
import { Head, setLayoutProps } from '@inertiajs/react';

import { useConsoleMessages } from '@/lang';
import type { KeyShown } from '@/types/trust';

/** A public key as the set serves it: the members the table names. */
type Served = { kid?: string; alg?: string; use?: string };

/** The public key set as FerroSMART serves it: its address, its keys with their state, and the JSON. */
export default function KeySet({
    address,
    lifetime,
    keys,
    set,
}: Readonly<{ address: string; lifetime: number | null; keys: KeyShown[]; set: { keys?: Served[] } }>) {
    const t = useConsoleMessages();
    const s = t.keySet;
    const format = useFormat();
    setLayoutProps({ crumbs: [{ title: t.nav.keys, href: '/keys' }, { title: t.keys.keySet }] });
    const served = set.keys ?? [];
    const json = JSON.stringify(set, null, 2);
    const byAlg = new Map<string, number>();
    for (const key of served) byAlg.set(key.alg ?? '-', (byAlg.get(key.alg ?? '-') ?? 0) + 1);
    const parts = [...byAlg].map(([alg, count]) => `${format.number(count)} ${alg}`).join(', ');
    return (
        <>
            <Head title={t.keys.keySet} />
            <PageHeader
                title={t.keys.keySet}
                description={s.line}
                primary={<CopyButton text={json} label={s.copy} />}
            />
            <Card>
                <CardContent>
                    <DefinitionList
                        items={[
                            {
                                id: 'address',
                                label: s.address,
                                value: (
                                    <span className="flex items-center gap-2">
                                        <code className="text-xs break-all">{address}</code>
                                        <CopyButton text={address} label={s.copyAddress} iconOnly />
                                    </span>
                                ),
                            },
                            { id: 'count', label: s.count, value: s.counts(format.number(served.length), parts) },
                            {
                                id: 'lifetime',
                                label: s.maxAge,
                                value: lifetime === null ? s.noMaxAge : format.duration(lifetime),
                            },
                        ]}
                    />
                </CardContent>
            </Card>
            <Card>
                <CardContent>
                    <Table>
                        <TableHeader>
                            <TableRow>
                                <TableHead>{t.keys.keyId}</TableHead>
                                <TableHead phone="under">{t.keys.algorithm}</TableHead>
                                <TableHead phone="hide">{s.use}</TableHead>
                                <TableHead>{t.keys.state}</TableHead>
                                <TableHead phone="under">{t.key.publishedSince}</TableHead>
                            </TableRow>
                        </TableHeader>
                        <TableBody>
                            {served.map((key, index) => {
                                const ring = keys.find((other) => other.kid === key.kid);
                                const since = ring?.publishedAt ? format.date(ring.publishedAt) : null;
                                return (
                                    <TableRow key={key.kid ?? index}>
                                        <TableCell
                                            className="max-w-[16rem] truncate font-mono text-xs"
                                            under={[
                                                { label: t.keys.algorithm, value: key.alg },
                                                { label: t.key.publishedSince, value: since },
                                            ]}
                                        >
                                            {key.kid ?? '-'}
                                        </TableCell>
                                        <TableCell phone="under">{key.alg ?? '-'}</TableCell>
                                        <TableCell phone="hide">{key.use ?? '-'}</TableCell>
                                        <TableCell oneLine>
                                            {ring ? (
                                                <StatusBadge tone={ring.state === 'active' ? 'ok' : 'neutral'}>
                                                    {t.keys.states[ring.state] ?? ring.state}
                                                </StatusBadge>
                                            ) : (
                                                <span className="text-muted-foreground">{s.unknownState}</span>
                                            )}
                                        </TableCell>
                                        <TableCell phone="under">{since ?? '-'}</TableCell>
                                    </TableRow>
                                );
                            })}
                        </TableBody>
                    </Table>
                </CardContent>
            </Card>
            <div className="[contain:inline-size]">
                <JsonBlock label={s.served} text={json} maxHeight="28rem" />
            </div>
        </>
    );
}
