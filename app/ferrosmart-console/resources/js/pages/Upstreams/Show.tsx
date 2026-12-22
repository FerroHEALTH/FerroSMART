// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    AppLink,
    Button,
    Card,
    CardContent,
    CardDescription,
    CardHeader,
    CardTitle,
    DefinitionList,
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
import { Head, router, setLayoutProps, usePage } from '@inertiajs/react';

import { ProviderBadge } from '@/components/ProviderState';
import { useConsoleMessages } from '@/lang';
import type { ProviderShown } from '@/types/trust';

/** One identity provider: how it is registered, its documents as read now, and the apps that use it. */
export default function UpstreamShow({ provider }: Readonly<{ provider: ProviderShown }>) {
    const t = useConsoleMessages();
    const u = t.upstreams;
    const p = t.upstream;
    const format = useFormat();
    const { at } = usePage().props;
    const now = at ?? new Date().toISOString();
    const protocol = t.overview.protocols[provider.protocol] ?? provider.protocol;
    setLayoutProps({ crumbs: [{ title: t.nav.upstreams, href: '/upstreams' }, { title: provider.label }] });
    return (
        <>
            <Head title={provider.label} />
            <PageHeader
                title={provider.label}
                description={protocol}
                primary={<Button onClick={() => router.reload()}>{p.check}</Button>}
            >
                <ProviderBadge provider={provider} now={now} />
            </PageHeader>
            <div className="grid gap-4 lg:grid-cols-2">
                <Card>
                    <CardHeader>
                        <CardTitle>{p.registration}</CardTitle>
                    </CardHeader>
                    <CardContent>
                        <DefinitionList
                            items={[
                                {
                                    id: 'issuer',
                                    label: u.issuer[provider.protocol] ?? u.issuer.oidc ?? '',
                                    value: <span className="font-mono text-xs break-all">{provider.issuer}</span>,
                                },
                                { id: 'protocol', label: p.protocol, value: protocol },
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
                                {
                                    id: 'fhir-user',
                                    label: p.fhirUserClaim,
                                    value: provider.fhirUserClaim ? (
                                        <span className="font-mono text-xs">{provider.fhirUserClaim}</span>
                                    ) : (
                                        <span className="text-muted-foreground">{p.noFhirUser}</span>
                                    ),
                                },
                            ]}
                        />
                    </CardContent>
                </Card>
                <Card>
                    <CardHeader>
                        <CardTitle>{p.lastCheck}</CardTitle>
                        <CardDescription>{p.lastCheckLine}</CardDescription>
                    </CardHeader>
                    <CardContent>
                        <Table>
                            <TableHeader>
                                <TableRow>
                                    <TableHead>{p.document}</TableHead>
                                    <TableHead phone="under">{p.read}</TableHead>
                                    <TableHead phone="under">{u.certificate}</TableHead>
                                    <TableHead className="text-right">{p.state}</TableHead>
                                </TableRow>
                            </TableHeader>
                            <TableBody>
                                {provider.documents.map((document) => {
                                    const read = format.moment(document.readAt);
                                    const ends = document.certificatesEnd ?? document.validUntil;
                                    const until = ends ? format.date(ends) : null;
                                    return (
                                        <TableRow key={document.document}>
                                            <TableCell
                                                under={[
                                                    { label: p.read, value: read },
                                                    { label: u.certificate, value: until },
                                                ]}
                                            >
                                                {u.documents[document.document] ?? document.document}
                                            </TableCell>
                                            <TableCell phone="under">{read}</TableCell>
                                            <TableCell phone="under">{until ?? '-'}</TableCell>
                                            <TableCell oneLine className="text-right">
                                                <StatusBadge tone={document.ok ? 'ok' : 'bad'}>
                                                    {document.ok ? p.valid : p.failed}
                                                </StatusBadge>
                                            </TableCell>
                                        </TableRow>
                                    );
                                })}
                            </TableBody>
                        </Table>
                    </CardContent>
                </Card>
                <Card className="lg:col-span-2">
                    <CardHeader>
                        <CardTitle>{p.use}</CardTitle>
                        <CardDescription>{u.apps}</CardDescription>
                    </CardHeader>
                    <CardContent>
                        {provider.clients.length === 0 ? (
                            <p className="text-sm text-muted-foreground">{p.noApps}</p>
                        ) : (
                            <ul className="flex flex-wrap gap-x-4 gap-y-2 text-sm">
                                {provider.clients.map((client) => (
                                    <li key={client}>
                                        <AppLink href={`/apps/${encodeURIComponent(client)}`} className="font-mono">
                                            {client}
                                        </AppLink>
                                    </li>
                                ))}
                            </ul>
                        )}
                    </CardContent>
                </Card>
            </div>
        </>
    );
}
