// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AppLink, StatusBadge, useFormat, type DataTableColumn } from '@ferrohealth/ui';

import { useConsoleMessages } from '@/lang';
import { eventWords, outcomeTone } from '@/lib/audit';
import type { AuditEntry } from '@/types/audit';

/** The columns a list of audit records draws from: time, event, who, app and outcome. */
export type TrailColumns = Record<'time' | 'event' | 'who' | 'app' | 'outcome', DataTableColumn<AuditEntry>>;

/** The columns of a list of audit records, each picked by the list that shows it. */
export function useTrailColumns(): TrailColumns {
    const a = useConsoleMessages().audit;
    const { moment } = useFormat();
    return {
        time: {
            id: 'time',
            header: a.time,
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
        event: {
            id: 'event',
            meta: { phone: 'under' },
            header: a.event,
            enableSorting: false,
            cell: ({ row }) => eventWords(row.original.event, a),
        },
        who: {
            id: 'who',
            meta: { phone: 'hide' },
            header: a.who,
            enableSorting: false,
            cell: ({ row }) =>
                row.original.subject ? (
                    <code className="text-xs">{row.original.subject}</code>
                ) : (
                    <span className="text-muted-foreground">{a.system}</span>
                ),
        },
        app: {
            id: 'app',
            meta: { phone: 'under' },
            header: a.app,
            enableSorting: false,
            cell: ({ row }) => row.original.clientName ?? row.original.clientId ?? '–',
        },
        outcome: {
            id: 'outcome',
            meta: { oneLine: true, phone: 'under' },
            header: a.outcome,
            enableSorting: false,
            cell: ({ row }) => (
                <StatusBadge tone={outcomeTone(row.original.outcome)}>
                    {a.outcomes[row.original.outcome] ?? row.original.outcome}
                </StatusBadge>
            ),
        },
    };
}
