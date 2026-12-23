// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Button,
    Card,
    CardAction,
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
import type { AppShown, CeilingRow } from '@/types/apps';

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
                            <code className="text-xs">{value}</code>
                        </TableCell>
                    </TableRow>
                ))}
            </TableBody>
        </Table>
    );
}

/** The button of a card that opens the app's registration for a change. */
function EditAction({ onEdit, of }: Readonly<{ onEdit: () => void; of: string }>) {
    const p = useConsoleMessages().app;
    return (
        <CardAction>
            <Button type="button" variant="outline" size="sm" onClick={onEdit} aria-label={`${p.editCard}: ${of}`}>
                {p.editCard}
            </Button>
        </CardAction>
    );
}

/** The app's Redirects and launch view: where its codes go, where it starts and where a sign-out ends. */
export function RedirectsView({ app, onEdit }: Readonly<{ app: AppShown; onEdit: () => void }>) {
    const t = useConsoleMessages();
    const p = t.app;
    return (
        <div className="grid gap-4 lg:grid-cols-2">
            <Card>
                <CardHeader>
                    <CardTitle>{t.registration.redirects}</CardTitle>
                    <CardDescription>{p.redirectsLine}</CardDescription>
                    <EditAction onEdit={onEdit} of={t.registration.redirects} />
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

/** The app's Scopes view: its scope ceiling in the words people see, the roles that allow each and its use. */
export function ScopesView({ scopes, onEdit }: Readonly<{ scopes: CeilingRow[]; onEdit: () => void }>) {
    const t = useConsoleMessages();
    const p = t.app;
    const s = t.scopes;
    const roles = (row: CeilingRow['row']) => {
        if (!row) return '–';
        if (row.roles.length > 0) return row.roles.join(', ');
        return row.fixed ? s.everyone : s.noRole;
    };
    return (
        <Card>
            <CardHeader>
                <CardTitle>{p.scopeCeiling}</CardTitle>
                <CardDescription>{p.scopesLine}</CardDescription>
                <EditAction onEdit={onEdit} of={p.scopeCeiling} />
            </CardHeader>
            <CardContent>
                {scopes.length === 0 ? (
                    <p className="text-muted-foreground">{p.noScopes}</p>
                ) : (
                    <Table>
                        <TableHeader>
                            <TableRow>
                                <TableHead>{p.scope}</TableHead>
                                <TableHead phone="under">{s.shown}</TableHead>
                                <TableHead phone="hide">{s.roles}</TableHead>
                            </TableRow>
                        </TableHeader>
                        <TableBody>
                            {scopes.map(({ scope, row }) => (
                                <TableRow key={scope}>
                                    <TableCell
                                        under={[
                                            { label: s.shown, value: row?.words ?? '–' },
                                            { label: s.roles, value: roles(row) },
                                        ]}
                                    >
                                        <code className="text-xs">{scope}</code>
                                    </TableCell>
                                    <TableCell phone="under">{row?.words ?? '–'}</TableCell>
                                    <TableCell phone="hide" className="text-muted-foreground">
                                        {roles(row)}
                                    </TableCell>
                                </TableRow>
                            ))}
                        </TableBody>
                    </Table>
                )}
            </CardContent>
        </Card>
    );
}
