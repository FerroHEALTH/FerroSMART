// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { DataTable, EmptyState, PageHeader, useFormat, type DataTableColumn } from '@ferrohealth/ui';
import { Head, router, setLayoutProps } from '@inertiajs/react';
import { UsersIcon } from 'lucide-react';
import { useState } from 'react';

import { Missing, PersonSheet, Subject, type Opened } from '@/components/PersonSheet';
import { useConsoleMessages } from '@/lang';
import type { Paging } from '@/types/apps';
import type { PersonRow, Shown } from '@/types/people';

/** The people FerroSMART holds, the one an app was last authorized for first, paged by the server. */
export default function PeopleIndex({ people, paging }: Readonly<{ people: Shown<PersonRow>; paging: Paging }>) {
    const t = useConsoleMessages();
    const l = t.people;
    const { number, moment } = useFormat();
    const [opened, setOpened] = useState<Opened | null>(null);
    setLayoutProps({ crumbs: [{ title: t.nav.people, href: '/people' }, { title: t.nav.allPeople }] });
    const open = (row: PersonRow) => setOpened({ sub: row.sub, row });
    const columns: DataTableColumn<PersonRow>[] = [
        {
            id: 'person',
            header: l.person,
            enableSorting: false,
            cell: ({ row }) => <Subject sub={row.original.sub} onOpen={() => open(row.original)} />,
        },
        {
            id: 'provider',
            meta: { phone: 'under' },
            header: l.provider,
            enableSorting: false,
            cell: ({ row }) => row.original.upstream ?? <Missing />,
        },
        {
            id: 'roles',
            meta: { phone: 'hide' },
            header: l.roles,
            enableSorting: false,
            cell: ({ row }) => (row.original.roles.length > 0 ? row.original.roles.join(', ') : <Missing />),
        },
        {
            id: 'level',
            meta: { phone: 'hide' },
            header: l.level,
            enableSorting: false,
            cell: ({ row }) => row.original.acr ?? <Missing />,
        },
        {
            id: 'grants',
            meta: { phone: 'hide' },
            header: l.grants,
            enableSorting: false,
            cell: ({ row }) => <span className="tabular-nums">{number(row.original.grants)}</span>,
        },
        {
            id: 'consents',
            meta: { phone: 'hide' },
            header: l.consents,
            enableSorting: false,
            cell: ({ row }) => <span className="tabular-nums">{number(row.original.consents)}</span>,
        },
        {
            id: 'authorized',
            meta: { phone: 'under' },
            header: l.lastSignIn,
            enableSorting: false,
            cell: ({ row }) =>
                row.original.authorizedAt ? (
                    <span className="whitespace-nowrap">{moment(row.original.authorizedAt)}</span>
                ) : (
                    <Missing />
                ),
        },
    ];
    return (
        <>
            <Head title={l.title} />
            <PageHeader title={l.title} description={l.line} />
            <DataTable<PersonRow>
                caption={l.caption(number(people.total))}
                columns={columns}
                rows={people.rows}
                rowId={(row) => row.sub}
                page={{ index: paging.page - 1, size: paging.size, total: people.total }}
                sorting={[]}
                onSortingChange={() => undefined}
                onPageChange={({ index, size }) =>
                    router.get(
                        '/people',
                        {
                            ...(index > 0 ? { page: String(index + 1) } : {}),
                            ...(size === 25 ? {} : { size: String(size) }),
                        },
                        { preserveState: true },
                    )
                }
                optionalColumns={['level', 'consents']}
                rowActions={(row) => [{ id: 'open', label: l.open, onSelect: () => open(row) }]}
                empty={<EmptyState icon={<UsersIcon aria-hidden="true" />} title={l.none} description={l.noneLine} />}
            />
            <PersonSheet opened={opened} onClose={() => setOpened(null)} />
        </>
    );
}
