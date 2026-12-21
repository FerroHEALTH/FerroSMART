// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Badge,
    Card,
    CardContent,
    CardDescription,
    CardHeader,
    CardTitle,
    EmptyState,
    PageHeader,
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
                    <table className="w-full text-sm">
                        <thead>
                            <tr className="border-b text-left">
                                <th className="py-2 pr-4 font-medium">{r.provider}</th>
                                <th className="py-2 pr-4 font-medium">{r.roleClaim}</th>
                                <th className="py-2 font-medium">{r.fhirUserClaim}</th>
                            </tr>
                        </thead>
                        <tbody>
                            {providers.map((provider) => (
                                <tr key={provider.name} className="border-b last:border-b-0">
                                    <td className="py-2 pr-4">{provider.label}</td>
                                    <td className="py-2 pr-4">
                                        {provider.roleClaims.length > 0 ? (
                                            <span className="font-mono text-xs">{provider.roleClaims.join(', ')}</span>
                                        ) : (
                                            <span className="text-muted-foreground">{r.noRoles}</span>
                                        )}
                                    </td>
                                    <td className="py-2">
                                        {provider.fhirUserClaim ? (
                                            <span className="font-mono text-xs">{provider.fhirUserClaim}</span>
                                        ) : (
                                            <span className="text-muted-foreground">{r.noFhirUser}</span>
                                        )}
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </CardContent>
            </Card>
        </>
    );
}
