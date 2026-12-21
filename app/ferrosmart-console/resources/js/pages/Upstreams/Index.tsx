// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Alert,
    AlertDescription,
    AppLink,
    Button,
    Card,
    CardContent,
    CardDescription,
    CardFooter,
    CardHeader,
    CardTitle,
    DefinitionList,
    EmptyState,
    PageHeader,
    useFormat,
    type Definition,
} from '@ferrohealth/ui';
import { Head, router, setLayoutProps, usePage } from '@inertiajs/react';
import { NetworkIcon, TriangleAlertIcon } from 'lucide-react';

import { ProviderBadge, documentLine } from '@/components/ProviderState';
import { useConsoleMessages } from '@/lang';
import { standing } from '@/lib/trust';
import type { ProviderShown } from '@/types/trust';

/** Where people log in: each identity provider with its documents as FerroSMART read them now. */
export default function UpstreamsIndex({ providers }: Readonly<{ providers: ProviderShown[] }>) {
    const t = useConsoleMessages();
    const u = t.upstreams;
    const format = useFormat();
    const { at } = usePage().props;
    const now = at ?? new Date().toISOString();
    setLayoutProps({ crumbs: [{ title: t.nav.upstreams }] });
    const notices = providers.flatMap((provider) => {
        const state = standing(provider, now);
        if (state === 'failing') return [{ provider, text: u.failing(provider.label) }];
        if (state === 'stale' && provider.validUntil)
            return [{ provider, text: u.stale(provider.label, format.date(provider.validUntil)) }];
        if (state === 'expiring' && provider.certificatesEnd)
            return [{ provider, text: u.expiring(provider.label, format.date(provider.certificatesEnd)) }];
        return [];
    });
    return (
        <>
            <Head title={u.title} />
            <PageHeader
                title={u.title}
                description={u.line}
                primary={<Button onClick={() => router.reload()}>{u.check}</Button>}
            />
            {notices.map(({ provider, text }) => (
                <Alert key={provider.name}>
                    <TriangleAlertIcon aria-hidden="true" />
                    <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
                        <span>{text}</span>
                        <AppLink href={`/upstreams/${encodeURIComponent(provider.name)}`}>{u.open}</AppLink>
                    </AlertDescription>
                </Alert>
            ))}
            {providers.length === 0 ? (
                <EmptyState icon={<NetworkIcon aria-hidden="true" />} title={u.none} description={u.noneLine} />
            ) : (
                <ul className="grid gap-4 lg:grid-cols-2 2xl:grid-cols-3">
                    {providers.map((provider) => {
                        const items: Definition[] = [
                            {
                                id: 'issuer',
                                label: u.issuer[provider.protocol] ?? u.issuer.oidc ?? '',
                                value: <span className="font-mono text-xs break-all">{provider.issuer}</span>,
                            },
                            ...provider.documents.map((document) => ({
                                id: document.document,
                                label: u.documents[document.document] ?? document.document,
                                value: documentLine(document, u, format),
                            })),
                            {
                                id: 'roles',
                                label: u.roleClaim,
                                value:
                                    provider.roleClaims.length > 0 ? (
                                        <span className="font-mono text-xs">{provider.roleClaims.join(', ')}</span>
                                    ) : (
                                        <span className="text-muted-foreground">{u.noRoles}</span>
                                    ),
                            },
                            { id: 'apps', label: u.apps, value: format.number(provider.clients.length) },
                        ];
                        return (
                            <li key={provider.name}>
                                <Card className="h-full">
                                    <CardHeader>
                                        <CardTitle>{provider.label}</CardTitle>
                                        <CardDescription>
                                            {t.overview.protocols[provider.protocol] ?? provider.protocol}
                                        </CardDescription>
                                        <div className="col-start-2 row-span-2 row-start-1 self-start justify-self-end">
                                            <ProviderBadge provider={provider} now={now} />
                                        </div>
                                    </CardHeader>
                                    <CardContent className="flex-1">
                                        <DefinitionList items={items} />
                                    </CardContent>
                                    <CardFooter>
                                        <AppLink href={`/upstreams/${encodeURIComponent(provider.name)}`}>
                                            {u.details}
                                        </AppLink>
                                    </CardFooter>
                                </Card>
                            </li>
                        );
                    })}
                </ul>
            )}
        </>
    );
}
