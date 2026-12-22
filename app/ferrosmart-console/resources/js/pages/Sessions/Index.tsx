// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    DataTable,
    EmptyState,
    PageHeader,
    PageTabs,
    StatusBadge,
    toast,
    useFormat,
    type DataTableColumn,
    type MenuAction,
} from '@ferrohealth/ui';
import { Head, router, setLayoutProps } from '@inertiajs/react';
import { KeyRoundIcon } from 'lucide-react';
import { useState, type ReactNode } from 'react';

import { Missing, PersonSheet, Subject, type Opened } from '@/components/PersonSheet';
import { useConsoleMessages } from '@/lang';
import { lookup } from '@/lib/lookup';
import type { Paging } from '@/types/apps';
import type { ChainRow, Counts, GrantRow, SessionRow, SessionsView, Shown, TokenRow } from '@/types/people';

/** The query string of `view` at the page `index` of `size` rows, the defaults left out. */
function query(view: SessionsView, index: number, size: number): Record<string, string> {
    return {
        ...(view === 'grants' ? {} : { view }),
        ...(index > 0 ? { page: String(index + 1) } : {}),
        ...(size === 25 ? {} : { size: String(size) }),
    };
}

/** An app by its registered name, or by its id once it is no longer registered. */
function App({ row }: Readonly<{ row: { clientId: string; clientName: string | null } }>) {
    return row.clientName ?? <code className="text-xs">{row.clientId}</code>;
}

/** A moment. */
function When({ at }: Readonly<{ at: string | null }>) {
    const { moment } = useFormat();
    return at ? <span>{moment(at)}</span> : <Missing />;
}

/** Online or offline access, as a badge. */
function AccessBadge({ access }: Readonly<{ access: string | null }>) {
    const words = useConsoleMessages().app.accessWords;
    if (!access) return <Missing />;
    return <StatusBadge tone={access === 'offline' ? 'warn' : 'info'}>{words[access] ?? access}</StatusBadge>;
}

/** One view's table: its rows, its pager and its empty state. */
function View<T extends object>({
    view,
    caption,
    columns,
    shown,
    rowId,
    paging,
    note,
    rowActions,
}: Readonly<{
    view: SessionsView;
    caption: (count: string) => string;
    columns: DataTableColumn<T>[];
    shown: Shown<T>;
    rowId: (row: T) => string;
    paging: Paging;
    note?: string;
    rowActions?: (row: T) => MenuAction[];
}>) {
    const s = useConsoleMessages().sessions;
    const { number } = useFormat();
    return (
        <div className="flex flex-col gap-3">
            {note ? <p className="text-sm text-muted-foreground">{note}</p> : null}
            <DataTable<T>
                caption={caption(number(shown.total))}
                columns={columns}
                rows={shown.rows}
                rowId={rowId}
                page={{ index: paging.page - 1, size: paging.size, total: shown.total }}
                sorting={[]}
                onSortingChange={() => undefined}
                onPageChange={({ index, size }) =>
                    router.get('/sessions', query(view, index, size), { preserveState: true })
                }
                rowActions={rowActions}
                empty={
                    <EmptyState
                        icon={<KeyRoundIcon aria-hidden="true" />}
                        title={s.none[view]}
                        description={s.noneLine}
                    />
                }
            />
        </div>
    );
}

/** The columns of a moment, a count or a badge, which keep to one line. */
const SHORT: ReadonlySet<string> = new Set([
    'access',
    'scopes',
    'since',
    'issued',
    'expires',
    'kind',
    'used',
    'ends',
    'uses',
    'seen',
    'grants',
    'state',
]);

/** A column of `T` with no sorting. */
function column<T extends object>(
    id: string,
    header: string,
    cell: (row: T) => ReactNode,
    phone?: 'hide' | 'under',
): DataTableColumn<T> {
    return {
        id,
        header,
        enableSorting: false,
        meta: { oneLine: SHORT.has(id), ...(phone ? { phone } : {}) },
        cell: ({ row }) => cell(row.original),
    };
}

/** The grants, access tokens, refresh tokens and provider sessions, one view at a time, paged by the server. */
export default function SessionsIndex({
    view,
    counts,
    grants,
    tokens,
    chains,
    sessions,
    paging,
}: Readonly<{
    view: SessionsView;
    counts: Counts;
    grants: Shown<GrantRow> | null;
    tokens: Shown<TokenRow> | null;
    chains: Shown<ChainRow> | null;
    sessions: Shown<SessionRow> | null;
    paging: Paging;
}>) {
    const t = useConsoleMessages();
    const s = t.sessions;
    const { number, moment } = useFormat();
    const [opened, setOpened] = useState<Opened | null>(null);
    const titles: Record<SessionsView, string> = {
        grants: s.grantsView,
        access: s.accessView,
        refresh: s.refreshView,
        provider: s.providerView,
    };
    setLayoutProps({
        crumbs: [{ title: t.nav.sessions, href: '/sessions' }, ...(view === 'grants' ? [] : [{ title: titles[view] }])],
    });
    const views: SessionsView[] = ['grants', 'access', 'refresh', 'provider'];
    const tabs = views.map((each) => ({
        title: titles[each],
        href: `/sessions${each === 'grants' ? '' : `?view=${each}`}`,
        isActive: each === view,
        count: number(counts[each]),
    }));
    const open = (sub: string) => setOpened({ sub, row: null });
    const person = (sub: string) => <Subject sub={sub} onOpen={() => open(sub)} />;
    const revoke = async (row: GrantRow) => {
        const answer = await lookup('/people/revoke', { subject: row.sub, grant: row.grantId });
        if ('found' in answer) {
            toast.success(s.revoked(row.clientName ?? row.clientId));
            router.reload();
        } else toast.error(answer.unanswered === 'refused' ? t.person.refused : t.person.unavailable);
    };
    return (
        <>
            <Head title={s.title} />
            <PageHeader title={s.title} description={s.line} />
            <PageTabs label={s.views} tabs={tabs} />
            {grants ? (
                <View<GrantRow>
                    view="grants"
                    caption={s.grantsCaption}
                    shown={grants}
                    paging={paging}
                    rowId={(row) => row.grantId}
                    columns={[
                        column<GrantRow>('grant', s.grant, (row) => <code className="text-xs">{row.grantId}</code>),
                        column<GrantRow>('person', s.person, (row) => person(row.sub), 'under'),
                        column<GrantRow>('app', s.app, (row) => <App row={row} />, 'under'),
                        column<GrantRow>('access', s.access, (row) => <AccessBadge access={row.access} />, 'hide'),
                        column<GrantRow>(
                            'scopes',
                            s.scopes,
                            (row) => <span className="tabular-nums">{number(row.scope.split(' ').length)}</span>,
                            'hide',
                        ),
                        column<GrantRow>('since', s.since, (row) => <When at={row.issuedAt} />, 'hide'),
                        column<GrantRow>('dpop', s.dpop, (row) => (row.dpop ? s.bound : <Missing />), 'hide'),
                    ]}
                    rowActions={(row) => [
                        { id: 'person', label: s.openPerson, onSelect: () => open(row.sub) },
                        { id: 'revoke', label: s.revoke, destructive: true, onSelect: () => void revoke(row) },
                    ]}
                />
            ) : null}
            {tokens ? (
                <View<TokenRow>
                    view="access"
                    caption={s.accessCaption}
                    shown={tokens}
                    paging={paging}
                    note={s.accessNote}
                    rowId={(row) => row.jti}
                    columns={[
                        column<TokenRow>('token', s.token, (row) => <code className="text-xs">{row.jti}</code>),
                        column<TokenRow>('person', s.person, (row) => person(row.sub), 'under'),
                        column<TokenRow>('app', s.app, (row) => <App row={row} />, 'under'),
                        column<TokenRow>(
                            'grant',
                            s.grant,
                            (row) => (row.grantId ? <code className="text-xs">{row.grantId}</code> : <Missing />),
                            'hide',
                        ),
                        column<TokenRow>('issued', s.issued, (row) => <When at={row.issuedAt} />, 'hide'),
                        column<TokenRow>('expires', s.expires, (row) => <When at={row.expiresAt} />, 'hide'),
                    ]}
                />
            ) : null}
            {chains ? (
                <View<ChainRow>
                    view="refresh"
                    caption={s.refreshCaption}
                    shown={chains}
                    paging={paging}
                    note={s.refreshNote}
                    rowId={(row) => row.grantId}
                    columns={[
                        column<ChainRow>('grant', s.grant, (row) => <code className="text-xs">{row.grantId}</code>),
                        column<ChainRow>('person', s.person, (row) => person(row.sub), 'under'),
                        column<ChainRow>('app', s.app, (row) => <App row={row} />, 'under'),
                        column<ChainRow>('kind', s.kind, (row) => <AccessBadge access={row.access} />, 'hide'),
                        column<ChainRow>(
                            'used',
                            s.lastUsed,
                            (row) => (row.usedAt ? <When at={row.usedAt} /> : s.notYet),
                            'hide',
                        ),
                        column<ChainRow>('ends', s.ends, (row) => <When at={row.expiresAt} />, 'hide'),
                        column<ChainRow>(
                            'uses',
                            s.uses,
                            (row) => <span className="tabular-nums">{number(row.uses)}</span>,
                            'hide',
                        ),
                    ]}
                    rowActions={(row) => [{ id: 'person', label: s.openPerson, onSelect: () => open(row.sub) }]}
                />
            ) : null}
            {sessions ? (
                <View<SessionRow>
                    view="provider"
                    caption={s.providerCaption}
                    shown={sessions}
                    paging={paging}
                    note={s.providerNote}
                    rowId={(row) => `${row.upstream} ${row.sub ?? ''} ${row.seenAt}`}
                    columns={[
                        column<SessionRow>('person', s.person, (row) =>
                            row.sub ? person(row.sub) : <span className="text-muted-foreground">{s.unknown}</span>,
                        ),
                        column<SessionRow>('provider', s.provider, (row) => row.upstream, 'under'),
                        column<SessionRow>('level', s.level, (row) => row.acr ?? <Missing />, 'hide'),
                        column<SessionRow>('seen', s.lastSeen, (row) => <When at={row.seenAt} />, 'hide'),
                        column<SessionRow>(
                            'grants',
                            s.grants,
                            (row) => <span className="tabular-nums">{number(row.grants)}</span>,
                            'hide',
                        ),
                        column<SessionRow>(
                            'state',
                            s.state,
                            (row) =>
                                row.endedAt ? (
                                    <StatusBadge tone="neutral">{s.endedAt(moment(row.endedAt))}</StatusBadge>
                                ) : (
                                    <StatusBadge tone="ok">{s.active}</StatusBadge>
                                ),
                            'under',
                        ),
                    ]}
                />
            ) : null}
            <PersonSheet opened={opened} onClose={() => setOpened(null)} />
        </>
    );
}
