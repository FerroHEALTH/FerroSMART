// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Card,
    CardAction,
    CardContent,
    CardDescription,
    CardHeader,
    CardTitle,
    DataTable,
    EmptyState,
    StatusBadge,
    Table,
    TableBody,
    TableCell,
    TableHead,
    TableHeader,
    TableRow,
    buttonVariants,
    useFormat,
    type DataTableColumn,
} from '@ferrohealth/ui';
import { Link, router } from '@inertiajs/react';
import { KeyRoundIcon, ScrollTextIcon, UsersIcon } from 'lucide-react';

import { useTrailColumns } from '@/components/TrailColumns';
import { useConsoleMessages } from '@/lang';
import type { AppShown, GrantRow, Grants, KeysShown, Paging } from '@/types/apps';
import type { AuditEntry, Trail } from '@/types/audit';

/** Goes to `page` of the app's `view`, the default size left out. */
function visit(app: AppShown, view: 'grants' | 'activity', page: { index: number; size: number }) {
    router.get(
        `/apps/${encodeURIComponent(app.clientId)}`,
        {
            view,
            ...(page.index > 0 ? { page: String(page.index + 1) } : {}),
            ...(page.size === 25 ? {} : { size: String(page.size) }),
        },
        { preserveState: true },
    );
}

/** A value of a key, or a dash when the key leaves it out. */
function Member({ value }: Readonly<{ value: string | null }>) {
    return value ? <code className="text-xs">{value}</code> : <span className="text-muted-foreground">–</span>;
}

/** The app's Keys view: each key of its key set as FerroSMART reads it now, never its key material. */
export function KeysView({ app, keys }: Readonly<{ app: AppShown; keys: KeysShown }>) {
    const p = useConsoleMessages().app;
    const url = app.keySet.at === 'url' ? app.keySet.url : null;
    return (
        <Card>
            <CardHeader>
                <CardTitle>{p.keysTitle}</CardTitle>
                <CardDescription>{p.keysLine}</CardDescription>
                {url ? (
                    <CardAction>
                        <a
                            href={url}
                            target="_blank"
                            rel="noreferrer"
                            className={buttonVariants({ variant: 'outline', size: 'sm' })}
                        >
                            {p.openKeySet}
                        </a>
                    </CardAction>
                ) : null}
            </CardHeader>
            <CardContent>
                {keys.state === 'unreadable' ? (
                    <EmptyState
                        icon={<KeyRoundIcon aria-hidden="true" />}
                        title={p.unreadable}
                        description={p.unreadableLine}
                    />
                ) : keys.keys.length === 0 ? (
                    <EmptyState
                        icon={<KeyRoundIcon aria-hidden="true" />}
                        title={p.noKeys}
                        description={p.noKeysLine}
                    />
                ) : (
                    <Table>
                        <TableHeader>
                            <TableRow>
                                <TableHead>{p.keyId}</TableHead>
                                <TableHead phone="under">{p.keyType}</TableHead>
                                <TableHead phone="under">{p.algorithm}</TableHead>
                                <TableHead phone="hide">{p.keyUse}</TableHead>
                            </TableRow>
                        </TableHeader>
                        <TableBody>
                            {keys.keys.map((key, index) => (
                                <TableRow key={`${index}:${key.kid ?? ''}`}>
                                    <TableCell
                                        under={[
                                            { label: p.keyType, value: key.kty },
                                            { label: p.algorithm, value: key.alg },
                                        ]}
                                    >
                                        <Member value={key.kid} />
                                    </TableCell>
                                    <TableCell phone="under">{key.kty}</TableCell>
                                    <TableCell phone="under">
                                        <Member value={key.alg} />
                                    </TableCell>
                                    <TableCell phone="hide">
                                        {key.use ? (
                                            (p.useWords[key.use] ?? key.use)
                                        ) : (
                                            <span className="text-muted-foreground">–</span>
                                        )}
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

/** The app's Grants view: its live grants, newest first, each with the person and the access it holds. */
export function GrantsView({ app, grants, paging }: Readonly<{ app: AppShown; grants: Grants; paging: Paging }>) {
    const p = useConsoleMessages().app;
    const { number, moment } = useFormat();
    const columns: DataTableColumn<GrantRow>[] = [
        {
            id: 'grant',
            header: p.grant,
            enableSorting: false,
            cell: ({ row }) => <code className="text-xs">{row.original.grantId}</code>,
        },
        {
            id: 'person',
            meta: { phone: 'under' },
            header: p.person,
            enableSorting: false,
            cell: ({ row }) => <code className="text-xs">{row.original.subject}</code>,
        },
        {
            id: 'access',
            meta: { oneLine: true, phone: 'under' },
            header: p.access,
            enableSorting: false,
            cell: ({ row }) =>
                row.original.access ? (
                    <StatusBadge tone={row.original.access === 'offline' ? 'warn' : 'info'}>
                        {p.accessWords[row.original.access] ?? row.original.access}
                    </StatusBadge>
                ) : (
                    <span className="text-muted-foreground">–</span>
                ),
        },
        {
            id: 'scopes',
            meta: { oneLine: true, phone: 'hide' },
            header: p.scopeCount,
            enableSorting: false,
            cell: ({ row }) => <span className="tabular-nums">{number(row.original.scopes)}</span>,
        },
        {
            id: 'since',
            meta: { oneLine: true, phone: 'hide' },
            header: p.since,
            enableSorting: false,
            cell: ({ row }) => moment(row.original.since),
        },
    ];
    return (
        <DataTable<GrantRow>
            caption={p.grantsCaption(number(grants.total))}
            columns={columns}
            rows={grants.rows}
            rowId={(row) => row.grantId}
            page={{ index: paging.page - 1, size: paging.size, total: grants.total }}
            sorting={[]}
            onSortingChange={() => undefined}
            onPageChange={(page) => visit(app, 'grants', page)}
            empty={
                <EmptyState icon={<UsersIcon aria-hidden="true" />} title={p.noGrants} description={p.noGrantsLine} />
            }
        />
    );
}

/** The app's Activity view: the audit trail's records of the app, newest first, with a way into the full trail. */
export function ActivityView({ app, activity, paging }: Readonly<{ app: AppShown; activity: Trail; paging: Paging }>) {
    const t = useConsoleMessages();
    const a = t.audit;
    const p = t.app;
    const { number } = useFormat();
    const trail = `/audit?client=${encodeURIComponent(app.clientId)}`;
    const { time, event, who, outcome } = useTrailColumns();
    const columns = [time, event, who, outcome];
    return (
        <DataTable<AuditEntry>
            caption={p.activityCaption(number(activity.total))}
            columns={columns}
            rows={activity.rows}
            rowId={(row) => String(row.id)}
            page={{ index: paging.page - 1, size: paging.size, total: activity.total }}
            sorting={[]}
            onSortingChange={() => undefined}
            onPageChange={(page) => visit(app, 'activity', page)}
            rowActions={(row) => [{ id: 'open', label: a.open, href: `/audit/${row.id}` }]}
            filters={
                <Link href={trail} className={buttonVariants({ variant: 'outline', size: 'sm' })}>
                    {p.openTrail}
                </Link>
            }
            empty={
                <EmptyState
                    icon={<ScrollTextIcon aria-hidden="true" />}
                    title={p.noActivity}
                    description={p.noActivityLine}
                />
            }
        />
    );
}
