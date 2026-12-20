// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    AppLink,
    DataTable,
    DataTableDateRange,
    DataTableFacet,
    EmptyState,
    PageHeader,
    StatusBadge,
    useFormat,
    type DataTableColumn,
    type DayRange,
} from '@ferrohealth/ui';
import { Head, router, setLayoutProps } from '@inertiajs/react';
import { ScrollTextIcon } from 'lucide-react';

import { useConsoleMessages } from '@/lang';
import { eventWords, outcomeTone } from '@/lib/audit';
import type { AppChoice, AuditEntry, Filters, Trail } from '@/types/audit';

/** The outcomes the Outcome filter offers. */
const OUTCOMES = ['0', '4', '8'];

/** The query string of `filters`, the defaults left out. */
function query(filters: Filters): Record<string, string> {
    return {
        ...(filters.from && filters.to ? { from: filters.from, to: filters.to } : {}),
        ...(filters.event ? { event: filters.event } : {}),
        ...(filters.outcome ? { outcome: filters.outcome } : {}),
        ...(filters.client ? { client: filters.client } : {}),
        ...(filters.page > 1 ? { page: String(filters.page) } : {}),
        ...(filters.size === 25 ? {} : { size: String(filters.size) }),
    };
}

/** The trail's columns: time, event, who, app and outcome. */
function useColumns(): DataTableColumn<AuditEntry>[] {
    const a = useConsoleMessages().audit;
    const { moment } = useFormat();
    return [
        {
            id: 'time',
            header: a.time,
            enableSorting: false,
            cell: ({ row }) => (
                <AppLink
                    href={`/audit/${row.original.id}`}
                    className="whitespace-nowrap tabular-nums underline-offset-4 hover:underline"
                >
                    {moment(row.original.recordedAt)}
                </AppLink>
            ),
        },
        {
            id: 'event',
            header: a.event,
            enableSorting: false,
            cell: ({ row }) => eventWords(row.original.event, a),
        },
        {
            id: 'who',
            header: a.who,
            enableSorting: false,
            cell: ({ row }) =>
                row.original.subject ? (
                    <code className="text-xs">{row.original.subject}</code>
                ) : (
                    <span className="text-muted-foreground">{a.system}</span>
                ),
        },
        {
            id: 'app',
            header: a.app,
            enableSorting: false,
            cell: ({ row }) => row.original.clientName ?? row.original.clientId ?? '–',
        },
        {
            id: 'outcome',
            header: a.outcome,
            enableSorting: false,
            cell: ({ row }) => (
                <StatusBadge tone={outcomeTone(row.original.outcome)}>
                    {a.outcomes[row.original.outcome] ?? row.original.outcome}
                </StatusBadge>
            ),
        },
    ];
}

/** The range and the facets above the trail. */
function Toolbar({
    filters,
    apps,
    visit,
}: Readonly<{ filters: Filters; apps: AppChoice[]; visit: (next: Partial<Filters>) => void }>) {
    const a = useConsoleMessages().audit;
    const range: DayRange | null = filters.from && filters.to ? { from: filters.from, to: filters.to } : null;
    const offered =
        filters.client && !apps.some((app) => app.clientId === filters.client)
            ? [...apps, { clientId: filters.client, clientName: filters.client }]
            : apps;
    const one = (selected: string[]) => selected.at(-1) ?? null;
    return (
        <div className="flex flex-wrap items-center gap-2">
            <DataTableDateRange
                title={range ? a.range : a.allDays}
                value={range}
                onChange={(chosen) => visit({ from: chosen?.from ?? null, to: chosen?.to ?? null, page: 1 })}
                clearLabel={a.clear}
            />
            <DataTableFacet
                title={a.event}
                options={Object.keys(a.events).map((event) => ({ value: event, label: eventWords(event, a) }))}
                selected={filters.event ? [filters.event] : []}
                onChange={(selected) => visit({ event: one(selected), page: 1 })}
                clearLabel={a.clear}
            />
            <DataTableFacet
                title={a.outcome}
                options={OUTCOMES.map((outcome) => ({ value: outcome, label: a.outcomes[outcome] ?? outcome }))}
                selected={filters.outcome ? [filters.outcome] : []}
                onChange={(selected) => visit({ outcome: one(selected), page: 1 })}
                clearLabel={a.clear}
            />
            {offered.length > 0 ? (
                <DataTableFacet
                    title={a.app}
                    options={offered.map((app) => ({ value: app.clientId, label: app.clientName }))}
                    selected={filters.client ? [filters.client] : []}
                    onChange={(selected) => visit({ client: one(selected), page: 1 })}
                    clearLabel={a.clear}
                />
            ) : null}
        </div>
    );
}

/** FerroSMART's audit trail, newest first, filtered and paged by the server. */
export default function AuditIndex({
    trail,
    filters,
    apps,
}: Readonly<{ trail: Trail; filters: Filters; apps: AppChoice[] }>) {
    const t = useConsoleMessages();
    const a = t.audit;
    const { number } = useFormat();
    const columns = useColumns();
    setLayoutProps({ crumbs: [{ title: t.nav.audit }] });
    const visit = (next: Partial<Filters>) => {
        router.get('/audit', query({ ...filters, ...next }), { preserveState: true });
    };
    const filtered =
        filters.event !== null || filters.outcome !== null || filters.client !== null || filters.from !== null;
    return (
        <>
            <Head title={a.title} />
            <PageHeader title={a.title} description={a.line} />
            <DataTable<AuditEntry>
                caption={a.caption(number(trail.total))}
                columns={columns}
                rows={trail.rows}
                rowId={(row) => String(row.id)}
                page={{ index: filters.page - 1, size: filters.size, total: trail.total }}
                sorting={[]}
                onSortingChange={() => undefined}
                onPageChange={({ index, size }) => visit({ page: index + 1, size })}
                rowActions={(row) => [{ id: 'open', label: a.open, href: `/audit/${row.id}` }]}
                filters={<Toolbar filters={filters} apps={apps} visit={visit} />}
                empty={
                    <EmptyState
                        icon={<ScrollTextIcon aria-hidden="true" />}
                        title={filtered ? a.noneMatch : a.none}
                        description={filtered ? undefined : a.noneLine}
                    />
                }
            />
        </>
    );
}
