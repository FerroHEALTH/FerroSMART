// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    AppLink,
    buttonVariants,
    DataTable,
    EmptyState,
    PageHeader,
    StatusBadge,
    useFormat,
    type DataTableColumn,
} from '@ferrohealth/ui';
import { Head, Link, router, setLayoutProps } from '@inertiajs/react';
import { AppWindowIcon } from 'lucide-react';

import { useConsoleMessages } from '@/lang';
import type { AppRow, Apps, Paging } from '@/types/apps';

/** The columns the View menu offers, shown until the reader hides them. */
const OPTIONAL = ['registeredBy', 'liveGrants'];

/** The list's columns: app, kind, who registered it, its live grants and its status. */
function useColumns(): DataTableColumn<AppRow>[] {
    const a = useConsoleMessages().apps;
    const { number } = useFormat();
    return [
        {
            id: 'app',
            header: a.app,
            enableSorting: false,
            enableHiding: false,
            cell: ({ row }) => (
                <span className="flex min-w-0 flex-col">
                    <AppLink
                        href={`/apps/${encodeURIComponent(row.original.clientId)}`}
                        className="font-medium underline-offset-4 hover:underline"
                    >
                        {row.original.name}
                    </AppLink>
                    <code className="text-xs text-muted-foreground">{row.original.clientId}</code>
                </span>
            ),
        },
        {
            id: 'kind',
            meta: { phone: 'under' },
            header: a.kind,
            enableSorting: false,
            enableHiding: false,
            cell: ({ row }) => a.kinds[row.original.kind],
        },
        {
            id: 'registeredBy',
            meta: { phone: 'hide' },
            header: a.registeredBy,
            enableSorting: false,
            cell: ({ row }) => a.by[row.original.registeredBy],
        },
        {
            id: 'liveGrants',
            meta: { oneLine: true, phone: 'hide' },
            header: a.liveGrants,
            enableSorting: false,
            cell: ({ row }) => <span className="tabular-nums">{number(row.original.liveGrants)}</span>,
        },
        {
            id: 'status',
            meta: { oneLine: true, phone: 'under' },
            header: a.status,
            enableSorting: false,
            enableHiding: false,
            cell: ({ row }) =>
                row.original.disabled ? (
                    <StatusBadge tone="neutral">{a.disabled}</StatusBadge>
                ) : (
                    <StatusBadge tone="ok">{a.enabled}</StatusBadge>
                ),
        },
    ];
}

/** The registered apps, by name, a page at a time. */
export default function AppsIndex({ apps, paging }: Readonly<{ apps: Apps; paging: Paging }>) {
    const t = useConsoleMessages();
    const a = t.apps;
    const { number } = useFormat();
    const columns = useColumns();
    setLayoutProps({ crumbs: [{ title: t.nav.apps }] });
    const visit = (page: number, size: number) => {
        router.get(
            '/apps',
            { ...(page > 1 ? { page: String(page) } : {}), ...(size === 25 ? {} : { size: String(size) }) },
            { preserveState: true },
        );
    };
    const register = (
        <Link href="/apps/register" className={buttonVariants()}>
            {a.register}
        </Link>
    );
    return (
        <>
            <Head title={a.title} />
            <PageHeader title={a.title} description={a.line} primary={register} />
            <DataTable<AppRow>
                caption={a.caption(number(apps.total))}
                columns={columns}
                rows={apps.rows}
                rowId={(row) => row.clientId}
                page={{ index: paging.page - 1, size: paging.size, total: apps.total }}
                sorting={[]}
                onSortingChange={() => undefined}
                onPageChange={({ index, size }) => visit(index + 1, size)}
                optionalColumns={OPTIONAL}
                hiddenColumns={[]}
                rowActions={(row) => [{ id: 'open', label: a.open, href: `/apps/${encodeURIComponent(row.clientId)}` }]}
                empty={
                    <EmptyState
                        icon={<AppWindowIcon aria-hidden="true" />}
                        title={a.none}
                        description={a.noneLine}
                        action={register}
                    />
                }
            />
        </>
    );
}
