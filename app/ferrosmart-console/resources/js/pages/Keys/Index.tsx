// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    AppLink,
    Card,
    CardContent,
    CardDescription,
    CardHeader,
    CardTitle,
    EmptyState,
    PageHeader,
    StatusBadge,
    Table,
    TableBody,
    TableCell,
    TableHead,
    TableHeader,
    TableRow,
    buttonVariants,
    useFormat,
} from '@ferrohealth/ui';
import { Head, Link, setLayoutProps, usePage } from '@inertiajs/react';
import { KeySquareIcon } from 'lucide-react';

import { KeyTimeline } from '@/components/KeyTimeline';
import { useConsoleMessages } from '@/lang';
import type { KeyShown, Rotation } from '@/types/trust';

/** When a key's current state began, and when it ends. */
function span(key: KeyShown): { since: string | null; until: string | null } {
    if (key.state === 'active') return { since: key.activeAt, until: key.signsUntil };
    if (key.state === 'next') return { since: key.publishedAt, until: key.signsFrom };
    return { since: key.retiringAt, until: key.retiresAt };
}

/** The keys that sign every token, each with where it stands in its rotation. */
export default function KeysIndex({ rotation, keys }: Readonly<{ rotation: Rotation; keys: KeyShown[] }>) {
    const t = useConsoleMessages();
    const k = t.keys;
    const format = useFormat();
    const { at } = usePage().props;
    const now = at ?? new Date().toISOString();
    setLayoutProps({ crumbs: [{ title: t.nav.keys }] });
    const algorithms = [...new Set(keys.map((key) => key.alg ?? ''))];
    const lines = algorithms.map((alg) => {
        const next = keys.find((key) => key.state === 'next' && (key.alg ?? '') === alg);
        if (next?.signsFrom && next.publishedAt)
            return k.handOver(alg, format.date(next.signsFrom), format.date(next.publishedAt));
        return k.noNext(alg);
    });
    const when = (iso: string | null) => (iso ? format.date(iso) : '-');
    return (
        <>
            <Head title={k.title} />
            <PageHeader
                title={k.title}
                description={k.line}
                primary={
                    <Link href="/keys/set" className={buttonVariants()}>
                        {k.keySet}
                    </Link>
                }
            />
            <p className="text-sm text-muted-foreground">
                {[k.rotation(format.duration(rotation.period)), ...lines].join(' ')}
            </p>
            {keys.length === 0 ? (
                <EmptyState icon={<KeySquareIcon aria-hidden="true" />} title={k.none} />
            ) : (
                <>
                    <Card>
                        <CardHeader>
                            <CardTitle>{k.timeline}</CardTitle>
                            <CardDescription>{k.timelineLine}</CardDescription>
                        </CardHeader>
                        <CardContent>
                            <KeyTimeline keys={keys} rotation={rotation} now={now} />
                        </CardContent>
                    </Card>
                    <Card>
                        <CardContent>
                            <Table>
                                <TableHeader>
                                    <TableRow>
                                        <TableHead>{k.keyId}</TableHead>
                                        <TableHead phone="under">{k.algorithm}</TableHead>
                                        <TableHead>{k.state}</TableHead>
                                        <TableHead phone="hide">{k.since}</TableHead>
                                        <TableHead phone="under">{k.until}</TableHead>
                                    </TableRow>
                                </TableHeader>
                                <TableBody>
                                    {keys.map((key) => {
                                        const { since, until } = span(key);
                                        return (
                                            <TableRow key={key.kid ?? key.state}>
                                                <TableCell
                                                    className="max-w-[16rem] truncate font-mono text-xs"
                                                    under={[
                                                        { label: k.algorithm, value: key.alg },
                                                        { label: k.until, value: until ? when(until) : null },
                                                    ]}
                                                >
                                                    {key.kid ? (
                                                        <AppLink href={`/keys/${encodeURIComponent(key.kid)}`}>
                                                            {key.kid}
                                                        </AppLink>
                                                    ) : (
                                                        '-'
                                                    )}
                                                </TableCell>
                                                <TableCell phone="under">{key.alg ?? '-'}</TableCell>
                                                <TableCell oneLine>
                                                    <StatusBadge tone={key.state === 'active' ? 'ok' : 'neutral'}>
                                                        {k.states[key.state] ?? key.state}
                                                    </StatusBadge>
                                                </TableCell>
                                                <TableCell phone="hide">{when(since)}</TableCell>
                                                <TableCell phone="under">{when(until)}</TableCell>
                                            </TableRow>
                                        );
                                    })}
                                </TableBody>
                            </Table>
                        </CardContent>
                    </Card>
                </>
            )}
        </>
    );
}
