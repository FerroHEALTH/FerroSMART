// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    buttonVariants,
    DataTable,
    DataTableFacet,
    DefinitionList,
    EmptyState,
    PageHeader,
    Sheet,
    SheetContent,
    SheetDescription,
    SheetHeader,
    SheetTitle,
    StatusBadge,
    useFormat,
    type DataTableColumn,
    type PageSize,
} from '@ferrohealth/ui';
import { Head, Link, setLayoutProps } from '@inertiajs/react';
import { KeyRoundIcon } from 'lucide-react';
import { useMemo, useState } from 'react';

import { useConsoleMessages } from '@/lang';
import type { AppChoice } from '@/types/audit';
import type { ScopeRow } from '@/types/policy';

/** The kinds of clinical scope the facet narrows to, by the prefix each carries. */
const KINDS = ['user', 'patient', 'system'] as const;
type Kind = (typeof KINDS)[number];

/** What a scope lets an app do, in the words of the catalog. */
function access(row: ScopeRow): string {
    return row.operations.length > 0 ? row.operations.join(', ') : '–';
}

/** A scope's detail: its words, who may get it and the apps that may ask for it. */
function ScopeSheet({
    row,
    languages,
    names,
    onClose,
}: Readonly<{ row: ScopeRow | null; languages: number; names: Map<string, string>; onClose: () => void }>) {
    const t = useConsoleMessages();
    const s = t.scopes;
    const { number } = useFormat();
    return (
        <Sheet open={row !== null} onOpenChange={(open) => (open ? undefined : onClose())}>
            <SheetContent className="flex flex-col gap-6 overflow-y-auto">
                {row ? (
                    <>
                        <SheetHeader>
                            <SheetTitle className="font-mono break-all">{row.scope}</SheetTitle>
                            <SheetDescription>{row.words}</SheetDescription>
                        </SheetHeader>
                        <section className="flex flex-col gap-2 px-4">
                            <h3 className="font-medium">{s.detail}</h3>
                            <DefinitionList
                                items={[
                                    { id: 'shown', label: s.shown, value: row.words },
                                    { id: 'access', label: s.access, value: access(row) },
                                    ...(row.fixed ? [{ id: 'fixed', label: s.fixed, value: s.everyone }] : []),
                                ]}
                            />
                            <p className="text-xs text-muted-foreground">
                                {s.fromFile} · {s.languages(number(languages))}
                            </p>
                        </section>
                        <section className="flex flex-col gap-2 px-4">
                            <h3 className="font-medium">{s.whoMay}</h3>
                            <DefinitionList
                                items={[
                                    {
                                        id: 'roles',
                                        label: s.roles,
                                        value:
                                            row.roles.length > 0
                                                ? row.roles.join(', ')
                                                : row.fixed
                                                  ? s.everyone
                                                  : s.noRole,
                                    },
                                    { id: 'grants', label: s.grants, value: s.grantsIn(number(row.grants)) },
                                ]}
                            />
                        </section>
                        <section className="flex flex-col gap-2 px-4 pb-4">
                            <h3 className="font-medium">{s.mayAsk}</h3>
                            {row.clients.length > 0 ? (
                                <ul className="flex flex-col divide-y rounded-md border">
                                    {row.clients.map((client) => (
                                        <li key={client} className="px-3 py-2">
                                            <Link
                                                href={`/apps/${encodeURIComponent(client)}`}
                                                className="font-medium underline-offset-4 hover:underline"
                                            >
                                                {names.get(client) ?? client}
                                            </Link>
                                        </li>
                                    ))}
                                </ul>
                            ) : (
                                <p className="text-sm text-muted-foreground">{s.noApp}</p>
                            )}
                        </section>
                    </>
                ) : null}
            </SheetContent>
        </Sheet>
    );
}

/** The scopes FerroSMART grants with the words people see for them, filtered and paged in the browser. */
export default function ScopesIndex({
    scopes,
    languages,
    apps,
}: Readonly<{ scopes: ScopeRow[]; languages: number; apps: AppChoice[] }>) {
    const t = useConsoleMessages();
    const s = t.scopes;
    const { number } = useFormat();
    const [search, setSearch] = useState('');
    const [kinds, setKinds] = useState<string[]>([]);
    const [page, setPage] = useState<{ index: number; size: PageSize }>({ index: 0, size: 25 });
    const [opened, setOpened] = useState<ScopeRow | null>(null);
    setLayoutProps({ crumbs: [{ title: t.nav.scopes }] });
    const names = useMemo(() => new Map(apps.map((app) => [app.clientId, app.clientName])), [apps]);
    const kindOf = (scope: string): Kind | undefined => KINDS.find((kind) => scope.startsWith(`${kind}/`));
    const needle = search.trim().toLowerCase();
    const shown = scopes.filter(
        (row) =>
            (kinds.length === 0 || kinds.includes(kindOf(row.scope) ?? '')) &&
            (needle === '' || row.scope.toLowerCase().includes(needle) || row.words.toLowerCase().includes(needle)),
    );
    const rows = shown.slice(page.index * page.size, (page.index + 1) * page.size);
    const columns: DataTableColumn<ScopeRow>[] = [
        {
            id: 'scope',
            header: s.scope,
            enableSorting: false,
            cell: ({ row }) => (
                <button
                    type="button"
                    onClick={() => setOpened(row.original)}
                    className="text-left font-mono text-xs underline-offset-4 hover:underline"
                >
                    {row.original.scope}
                </button>
            ),
        },
        {
            id: 'shown',
            meta: { phone: 'under' },
            header: s.shown,
            enableSorting: false,
            cell: ({ row }) => row.original.words,
        },
        {
            id: 'access',
            meta: { phone: 'hide' },
            header: s.access,
            enableSorting: false,
            cell: ({ row }) =>
                row.original.fixed ? <StatusBadge tone="neutral">{s.fixed}</StatusBadge> : access(row.original),
        },
        {
            id: 'roles',
            meta: { phone: 'hide' },
            header: s.roles,
            enableSorting: false,
            cell: ({ row }) =>
                row.original.roles.length > 0 ? (
                    row.original.roles.join(', ')
                ) : (
                    <span className="text-muted-foreground">{row.original.fixed ? s.everyone : s.noRole}</span>
                ),
        },
        {
            id: 'apps',
            meta: { phone: 'hide' },
            header: s.apps,
            enableSorting: false,
            cell: ({ row }) => <span className="tabular-nums">{number(row.original.clients.length)}</span>,
        },
        {
            id: 'grants',
            meta: { phone: 'hide' },
            header: s.grants,
            enableSorting: false,
            cell: ({ row }) => <span className="tabular-nums">{number(row.original.grants)}</span>,
        },
    ];
    return (
        <>
            <Head title={s.title} />
            <PageHeader
                title={s.title}
                description={s.line}
                secondary={
                    <Link href="/scopes/preview" className={buttonVariants({ variant: 'outline' })}>
                        {s.preview}
                    </Link>
                }
            />
            <DataTable<ScopeRow>
                caption={s.caption(number(shown.length))}
                columns={columns}
                rows={rows}
                rowId={(row) => row.scope}
                page={{ index: page.index, size: page.size, total: shown.length }}
                sorting={[]}
                onSortingChange={() => undefined}
                onPageChange={setPage}
                search={{
                    kind: 'live',
                    value: search,
                    onChange: (value) => {
                        setSearch(value);
                        setPage({ ...page, index: 0 });
                    },
                    placeholder: s.search,
                }}
                filters={
                    <DataTableFacet
                        title={s.scope}
                        options={KINDS.map((kind) => ({ value: kind, label: `${s.kinds[kind]} · ${kind}/` }))}
                        selected={kinds}
                        onChange={(next) => {
                            setKinds(next);
                            setPage({ ...page, index: 0 });
                        }}
                        clearLabel={s.clear}
                    />
                }
                optionalColumns={['apps', 'grants']}
                rowActions={(row) => [{ id: 'open', label: s.open, onSelect: () => setOpened(row) }]}
                empty={
                    <EmptyState
                        icon={<KeyRoundIcon aria-hidden="true" />}
                        title={scopes.length > 0 ? s.noneMatch : s.none}
                        description={scopes.length > 0 ? undefined : s.noneLine}
                    />
                }
            />
            <ScopeSheet row={opened} languages={languages} names={names} onClose={() => setOpened(null)} />
        </>
    );
}
