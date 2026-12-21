// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    AppLink,
    Badge,
    Card,
    CardContent,
    CardDescription,
    CardHeader,
    CardTitle,
    EmptyState,
    PageHeader,
    Table,
    TableBody,
    TableCell,
    TableHead,
    TableHeader,
    TableRow,
    useFormat,
} from '@ferrohealth/ui';
import { Head, setLayoutProps } from '@inertiajs/react';
import { ShieldCheckIcon } from 'lucide-react';

import { useConsoleMessages } from '@/lang';
import type { ProviderClaims, RoleRow } from '@/types/policy';

/** What each configured role may be granted, and where each identity provider carries roles. */
export default function RolesIndex({ roles, providers }: Readonly<{ roles: RoleRow[]; providers: ProviderClaims[] }>) {
    const t = useConsoleMessages();
    const r = t.roleList;
    const { number } = useFormat();
    setLayoutProps({ crumbs: [{ title: t.nav.roleList }] });
    return (
        <>
            <Head title={r.title} />
            <PageHeader title={r.title} description={r.line} />
            {roles.length === 0 ? (
                <EmptyState icon={<ShieldCheckIcon aria-hidden="true" />} title={r.none} description={r.noneLine} />
            ) : (
                <ul className="grid gap-4 md:grid-cols-2">
                    {roles.map((role) => (
                        <li key={role.role}>
                            <Card className="h-full">
                                <CardHeader>
                                    <CardTitle className="font-mono">{role.role}</CardTitle>
                                    <CardDescription>{r.people(number(role.people))}</CardDescription>
                                </CardHeader>
                                <CardContent>
                                    {role.scopes.length > 0 ? (
                                        <ul className="flex flex-wrap gap-2">
                                            {role.scopes.map((scope) => (
                                                <li key={scope}>
                                                    <Badge variant="outline" className="font-mono">
                                                        {scope}
                                                    </Badge>
                                                </li>
                                            ))}
                                        </ul>
                                    ) : (
                                        <p className="text-sm text-muted-foreground">{r.noScopes}</p>
                                    )}
                                </CardContent>
                            </Card>
                        </li>
                    ))}
                </ul>
            )}
            <Card>
                <CardHeader>
                    <CardTitle>{r.where}</CardTitle>
                    <CardDescription>{r.whereLine}</CardDescription>
                </CardHeader>
                <CardContent>
                    <Table>
                        <TableHeader>
                            <TableRow>
                                <TableHead>{r.provider}</TableHead>
                                <TableHead phone="under">{r.roleClaim}</TableHead>
                                <TableHead phone="under">{r.fhirUserClaim}</TableHead>
                            </TableRow>
                        </TableHeader>
                        <TableBody>
                            {providers.map((provider) => {
                                const roles =
                                    provider.roleClaims.length > 0 ? (
                                        <span className="font-mono text-xs">{provider.roleClaims.join(', ')}</span>
                                    ) : (
                                        <span className="text-muted-foreground">{r.noRoles}</span>
                                    );
                                const fhirUser = provider.fhirUserClaim ? (
                                    <span className="font-mono text-xs">{provider.fhirUserClaim}</span>
                                ) : (
                                    <span className="text-muted-foreground">{r.noFhirUser}</span>
                                );
                                return (
                                    <TableRow key={provider.name}>
                                        <TableCell
                                            under={[
                                                { label: r.roleClaim, value: roles },
                                                { label: r.fhirUserClaim, value: fhirUser },
                                            ]}
                                        >
                                            <AppLink href={`/upstreams/${encodeURIComponent(provider.name)}`}>
                                                {provider.label}
                                            </AppLink>
                                        </TableCell>
                                        <TableCell phone="under">{roles}</TableCell>
                                        <TableCell phone="under">{fhirUser}</TableCell>
                                    </TableRow>
                                );
                            })}
                        </TableBody>
                    </Table>
                </CardContent>
            </Card>
        </>
    );
}
