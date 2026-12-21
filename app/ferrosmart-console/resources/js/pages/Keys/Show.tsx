// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    AppLink,
    Card,
    CardContent,
    CardDescription,
    CardHeader,
    CardTitle,
    CopyButton,
    DefinitionList,
    PageHeader,
    StatusBadge,
    useFormat,
    type Definition,
} from '@ferrohealth/ui';
import { Head, setLayoutProps } from '@inertiajs/react';

import { useConsoleMessages } from '@/lang';
import type { KeyShown, Rotation } from '@/types/trust';

/** A key id short enough for a title and a crumb: its first and last four characters. */
function short(kid: string): string {
    return kid.length > 12 ? `${kid.slice(0, 4)}…${kid.slice(-4)}` : kid;
}

/** One signing key: what it is, where it stands in its rotation, and the key that takes over from it. */
export default function KeyShow({
    rotation,
    signing: key,
    next,
}: Readonly<{ rotation: Rotation; signing: KeyShown; next: KeyShown | null }>) {
    const t = useConsoleMessages();
    const k = t.key;
    const format = useFormat();
    const kid = key.kid ?? '';
    const alg = key.alg ?? '';
    setLayoutProps({ crumbs: [{ title: t.nav.keys, href: '/keys' }, { title: short(kid) }] });
    let description = k.retires(alg);
    if (key.state === 'active') description = k.signsNow(alg);
    else if (key.state === 'next') description = k.waits(alg);
    let algorithm = alg;
    if (key.bits !== null) algorithm = k.bits(alg, String(key.bits));
    else if (key.curve) algorithm = k.curve(alg, key.curve);
    const items: Definition[] = [
        { id: 'algorithm', label: k.algorithm, value: algorithm },
        { id: 'use', label: k.use, value: k.useWords },
        {
            id: 'kid',
            label: k.thumbprint,
            value: (
                <span className="flex items-center gap-2">
                    <code className="text-xs break-all">{kid}</code>
                    <CopyButton text={kid} label={k.copyKid} iconOnly />
                </span>
            ),
        },
    ];
    const add = (id: string, label: string, iso: string | null, value?: string) => {
        if (iso) items.push({ id, label, value: value ?? format.date(iso) });
    };
    add('published', k.publishedSince, key.publishedAt);
    add('active', k.signingSince, key.activeAt);
    add('retiring', k.stoppedSigning, key.retiringAt);
    add(
        'until',
        k.signsUntil,
        key.signsUntil,
        key.signsUntil ? k.thenRetiring(format.date(key.signsUntil), format.duration(rotation.retirement)) : undefined,
    );
    add('from', k.signsFrom, key.signsFrom);
    add('retires', k.retiresAt, key.retiresAt);
    items.push({ id: 'rotation', label: k.rotation, value: k.every(format.duration(rotation.period)) });
    return (
        <>
            <Head title={short(kid)} />
            <PageHeader title={short(kid)} description={description}>
                <StatusBadge tone={key.state === 'active' ? 'ok' : 'neutral'}>
                    {t.keys.states[key.state] ?? key.state}
                </StatusBadge>
            </PageHeader>
            <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
                <Card>
                    <CardHeader>
                        <CardTitle>{k.details}</CardTitle>
                    </CardHeader>
                    <CardContent>
                        <DefinitionList items={items} />
                    </CardContent>
                </Card>
                {key.state === 'active' ? (
                    <Card>
                        <CardHeader>
                            <CardTitle>{k.next}</CardTitle>
                            {next?.publishedAt && next.signsFrom ? (
                                <CardDescription>
                                    {k.nextLine(format.date(next.publishedAt), format.date(next.signsFrom))}
                                </CardDescription>
                            ) : null}
                        </CardHeader>
                        <CardContent className="text-sm">
                            {next?.kid ? (
                                <AppLink href={`/keys/${encodeURIComponent(next.kid)}`} className="font-mono">
                                    {short(next.kid)}
                                </AppLink>
                            ) : (
                                <p className="text-muted-foreground">{k.noNext}</p>
                            )}
                        </CardContent>
                    </Card>
                ) : null}
            </div>
        </>
    );
}
