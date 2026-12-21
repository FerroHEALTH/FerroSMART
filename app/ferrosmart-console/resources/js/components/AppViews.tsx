// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Card,
    CardContent,
    CardDescription,
    CardHeader,
    CardTitle,
    DefinitionList,
    Table,
    TableBody,
    TableCell,
    TableHead,
    TableHeader,
    TableRow,
} from '@ferrohealth/ui';

import { useConsoleMessages } from '@/lang';
import type { AppShown } from '@/types/apps';

/** A table of one column of values, each in monospace, or `none` when there are none. */
function Column({ head, values, none }: Readonly<{ head: string; values: readonly string[]; none: string }>) {
    if (values.length === 0) return <p className="text-muted-foreground">{none}</p>;
    return (
        <Table>
            <TableHeader>
                <TableRow>
                    <TableHead>{head}</TableHead>
                </TableRow>
            </TableHeader>
            <TableBody>
                {values.map((value) => (
                    <TableRow key={value}>
                        <TableCell>
                            <code className="text-xs break-all">{value}</code>
                        </TableCell>
                    </TableRow>
                ))}
            </TableBody>
        </Table>
    );
}

/** The app's Redirects and launch view: where its codes go, where it starts and where a sign-out ends. */
export function RedirectsView({ app }: Readonly<{ app: AppShown }>) {
    const t = useConsoleMessages();
    const p = t.app;
    return (
        <div className="grid gap-4 lg:grid-cols-2">
            <Card>
                <CardHeader>
                    <CardTitle>{t.registration.redirects}</CardTitle>
                    <CardDescription>{p.redirectsLine}</CardDescription>
                </CardHeader>
                <CardContent>
                    <Column head={p.address} values={app.redirectUris} none={p.none} />
                </CardContent>
            </Card>
            <Card>
                <CardHeader>
                    <CardTitle>{p.launchCard}</CardTitle>
                </CardHeader>
                <CardContent>
                    <DefinitionList
                        items={[
                            {
                                id: 'launch',
                                label: p.launch,
                                value: app.launchUri ? (
                                    <code className="text-xs break-all">{app.launchUri}</code>
                                ) : (
                                    <span className="text-muted-foreground">{p.none}</span>
                                ),
                            },
                            {
                                id: 'sign-out',
                                label: p.signOut,
                                value:
                                    app.postLogoutRedirectUris.length > 0 ? (
                                        <span className="flex flex-col gap-1">
                                            {app.postLogoutRedirectUris.map((uri) => (
                                                <code key={uri} className="text-xs break-all">
                                                    {uri}
                                                </code>
                                            ))}
                                        </span>
                                    ) : (
                                        <span className="text-muted-foreground">{p.none}</span>
                                    ),
                            },
                        ]}
                    />
                </CardContent>
            </Card>
        </div>
    );
}

/** The app's Scopes view: its scope ceiling, one scope to a row. */
export function ScopesView({ app }: Readonly<{ app: AppShown }>) {
    const p = useConsoleMessages().app;
    return (
        <Card>
            <CardHeader>
                <CardTitle>{p.scopeCeiling}</CardTitle>
                <CardDescription>{p.scopesLine}</CardDescription>
            </CardHeader>
            <CardContent>
                <Column head={p.scope} values={app.scopes} none={p.noScopes} />
            </CardContent>
        </Card>
    );
}
