// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    AppLink,
    buttonVariants,
    DataTable,
    DataTableFacet,
    EmptyState,
    PageHeader,
    StatusBadge,
    useFormat,
    type DataTableColumn,
} from '@ferrohealth/ui';
import { Head, Link, router, setLayoutProps } from '@inertiajs/react';
import { AppWindowIcon } from 'lucide-react';
import { useState } from 'react';

import { useConsoleMessages } from '@/lang';
import type { AppKind, AppRow, Apps, Narrowed, Paging } from '@/types/apps';

/** The columns the View menu offers, shown until the reader hides them. */
const OPTIONAL = ['registeredBy', 'liveGrants'];

/** The kinds the Kind filter offers. */
const KINDS: AppKind[] = ['confidential', 'public', 'firstParty', 'backendService', 'ehrLauncher'];

/** The query string of the list, the defaults left out. */
function query(narrowed: Narrowed, page: number, size: number): Record<string, string> {
    return {
        ...(narrowed.search ? { search: narrowed.search } : {}),
        ...(narrowed.kind ? { kind: narrowed.kind } : {}),
        ...(narrowed.disabled === null ? {} : { status: narrowed.disabled ? 'disabled' : 'enabled' }),
        ...(narrowed.by ? { by: narrowed.by } : {}),
        ...(page > 1 ? { page: String(page) } : {}),
        ...(size === 25 ? {} : { size: String(size) }),
    };
}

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

/** The filters above the list, one choice each. */
function Filters({ narrowed, visit }: Readonly<{ narrowed: Narrowed; visit: (next: Partial<Narrowed>) => void }>) {
    const t = useConsoleMessages();
    const a = t.apps;
    return (
        <>
            <DataTableFacet
                title={a.kind}
                options={KINDS.map((kind) => ({ value: kind, label: a.kinds[kind] }))}
                selected={narrowed.kind ? [narrowed.kind] : []}
                onChange={(selected) => visit({ kind: KINDS.find((kind) => kind === selected.at(-1)) ?? null })}
                clearLabel={t.audit.clear}
            />
            <DataTableFacet
                title={a.status}
                options={[
                    { value: 'enabled', label: a.enabled },
                    { value: 'disabled', label: a.disabled },
                ]}
                selected={narrowed.disabled === null ? [] : [narrowed.disabled ? 'disabled' : 'enabled']}
                onChange={(selected) => {
                    const last = selected.at(-1);
                    visit({ disabled: last === undefined ? null : last === 'disabled' });
                }}
                clearLabel={t.audit.clear}
            />
            <DataTableFacet
                title={a.registeredBy}
                options={[
                    { value: 'admin', label: a.by.admin },
                    { value: 'self', label: a.by.self },
                ]}
                selected={narrowed.by ? [narrowed.by] : []}
                onChange={(selected) => {
                    const last = selected.at(-1);
                    visit({ by: last === 'admin' || last === 'self' ? last : null });
                }}
                clearLabel={t.audit.clear}
            />
        </>
    );
}

/** The registered apps, by name, searched, filtered and paged by the console's server. */
export default function AppsIndex({
    apps,
    narrowed,
    paging,
}: Readonly<{ apps: Apps; narrowed: Narrowed; paging: Paging }>) {
    const t = useConsoleMessages();
    const a = t.apps;
    const { number } = useFormat();
    const columns = useColumns();
    setLayoutProps({ crumbs: [{ title: t.nav.apps }] });
    const [search, setSearch] = useState(narrowed.search ?? '');
    const visit = (page: number, size: number) => {
        router.get('/apps', query(narrowed, page, size), { preserveState: true });
    };
    const narrow = (next: Partial<Narrowed>) => {
        router.get('/apps', query({ ...narrowed, ...next }, 1, paging.size), { preserveState: true });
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
                search={{
                    kind: 'submit',
                    value: search,
                    onChange: setSearch,
                    onSubmit: (value) => narrow({ search: value.trim() || null }),
                    placeholder: a.search,
                }}
                filters={<Filters narrowed={narrowed} visit={narrow} />}
                optionalColumns={OPTIONAL}
                hiddenColumns={[]}
                rowActions={(row) => [{ id: 'open', label: a.open, href: `/apps/${encodeURIComponent(row.clientId)}` }]}
                empty={
                    apps.registered > 0 ? (
                        <EmptyState icon={<AppWindowIcon aria-hidden="true" />} title={a.noneMatch} />
                    ) : (
                        <EmptyState
                            icon={<AppWindowIcon aria-hidden="true" />}
                            title={a.none}
                            description={a.noneLine}
                            action={register}
                        />
                    )
                }
            />
        </>
    );
}
