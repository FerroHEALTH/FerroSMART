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
    type Tone,
} from '@ferrohealth/ui';
import { Head, router, setLayoutProps } from '@inertiajs/react';
import { RocketIcon } from 'lucide-react';

import { useConsoleMessages } from '@/lang';
import type { Filters } from '@/types/audit';
import type { LaunchRow, Launches, LaunchStep, Party } from '@/types/launches';

/** The steps the Outcome filter offers, in the order a launch takes them. */
const STEPS: LaunchStep[] = ['launch-registered', 'launch-redeemed', 'launch-refused'];

/** The badge tone of each step: a launch waiting for its app, used, or refused. */
const TONES: Record<LaunchStep, Tone> = {
    'launch-registered': 'info',
    'launch-redeemed': 'ok',
    'launch-refused': 'bad',
};

/** The query string of `filters`, the defaults left out. */
function query(filters: Filters): Record<string, string> {
    return {
        ...(filters.from && filters.to ? { from: filters.from, to: filters.to } : {}),
        ...(filters.event ? { event: filters.event } : {}),
        ...(filters.page > 1 ? { page: String(filters.page) } : {}),
        ...(filters.size === 25 ? {} : { size: String(filters.size) }),
    };
}

/** A client by its registered name, or by its id once it is no longer registered. */
function PartyCell({ party }: Readonly<{ party: Party | null }>) {
    if (!party) return <span className="text-muted-foreground">–</span>;
    return party.name ?? <code className="text-xs">{party.clientId}</code>;
}

/** The table's columns: time, EHR, app, the optional resource server, and the outcome. */
function useColumns(): DataTableColumn<LaunchRow>[] {
    const l = useConsoleMessages().launches;
    const { moment } = useFormat();
    return [
        {
            id: 'time',
            header: l.time,
            enableSorting: false,
            meta: { oneLine: true },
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
            id: 'ehr',
            meta: { phone: 'hide' },
            header: l.ehr,
            enableSorting: false,
            cell: ({ row }) => <PartyCell party={row.original.ehr} />,
        },
        {
            id: 'app',
            meta: { phone: 'under' },
            header: l.app,
            enableSorting: false,
            cell: ({ row }) => <PartyCell party={row.original.app} />,
        },
        {
            id: 'resource',
            meta: { phone: 'hide' },
            header: l.resource,
            enableSorting: false,
            cell: ({ row }) => <code className="text-xs">{row.original.resource ?? '–'}</code>,
        },
        {
            id: 'outcome',
            meta: { phone: 'under' },
            header: l.outcome,
            enableSorting: false,
            cell: ({ row }) => (
                <div className="flex flex-col items-start gap-1">
                    <StatusBadge tone={TONES[row.original.step]}>{l.steps[row.original.step]}</StatusBadge>
                    {row.original.reason ? (
                        <span className="text-xs text-muted-foreground">{row.original.reason}</span>
                    ) : null}
                </div>
            ),
        },
    ];
}

/** The EHR launches: what the audit trail recorded of each launch, newest first, filtered and paged by the server. */
export default function LaunchesIndex({ launches, filters }: Readonly<{ launches: Launches; filters: Filters }>) {
    const t = useConsoleMessages();
    const l = t.launches;
    const a = t.audit;
    const { number } = useFormat();
    const columns = useColumns();
    setLayoutProps({ crumbs: [{ title: t.nav.apps, href: '/apps' }, { title: l.title }] });
    const visit = (next: Partial<Filters>) => {
        router.get('/launches', query({ ...filters, ...next }), { preserveState: true });
    };
    const range: DayRange | null = filters.from && filters.to ? { from: filters.from, to: filters.to } : null;
    const filtered = filters.event !== null || filters.from !== null;
    return (
        <>
            <Head title={l.title} />
            <PageHeader title={l.title} description={l.line} />
            <DataTable<LaunchRow>
                caption={l.caption(number(launches.total))}
                columns={columns}
                rows={launches.rows}
                rowId={(row) => String(row.id)}
                page={{ index: filters.page - 1, size: filters.size, total: launches.total }}
                sorting={[]}
                onSortingChange={() => undefined}
                onPageChange={({ index, size }) => visit({ page: index + 1, size })}
                optionalColumns={['resource']}
                rowActions={(row) => [{ id: 'open', label: l.open, href: `/audit/${row.id}` }]}
                filters={
                    <div className="flex flex-wrap items-center gap-2">
                        <DataTableDateRange
                            title={range ? a.range : a.allDays}
                            value={range}
                            onChange={(chosen) =>
                                visit({ from: chosen?.from ?? null, to: chosen?.to ?? null, page: 1 })
                            }
                            clearLabel={a.clear}
                        />
                        <DataTableFacet
                            title={l.outcome}
                            options={STEPS.map((step) => ({ value: step, label: l.steps[step] }))}
                            selected={filters.event ? [filters.event] : []}
                            onChange={(selected) => visit({ event: selected.at(-1) ?? null, page: 1 })}
                            clearLabel={a.clear}
                        />
                    </div>
                }
                empty={
                    <EmptyState
                        icon={<RocketIcon aria-hidden="true" />}
                        title={filtered ? l.noneMatch : l.none}
                        description={filtered ? undefined : l.noneLine}
                    />
                }
            />
        </>
    );
}
