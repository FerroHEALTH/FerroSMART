// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Card,
    CardContent,
    CardHeader,
    CardTitle,
    CopyButton,
    DefinitionList,
    PageHeader,
    StatusBadge,
    useFormat,
    type Definition,
} from '@ferrohealth/ui';
import { Head, setLayoutProps } from '@inertiajs/react';

import { useConsoleMessages } from '@/lang';
import { detailLabel, eventWords, outcomeTone } from '@/lib/audit';
import type { AuditEventShown } from '@/types/audit';

/** One event of the audit trail: what happened, where the request came from, and where the record went. */
export default function AuditEvent({ event }: Readonly<{ event: AuditEventShown }>) {
    const t = useConsoleMessages();
    const a = t.audit;
    const e = t.auditEvent;
    const { moment } = useFormat();
    const id = String(event.id);
    const words = eventWords(event.event, a);
    setLayoutProps({ crumbs: [{ title: t.nav.audit, href: '/audit' }, { title: id }] });
    const happened: Definition[] = [
        { id: 'event', label: e.event, value: words },
        {
            id: 'outcome',
            label: e.outcome,
            value: (
                <span className="flex flex-wrap items-center gap-2">
                    <StatusBadge tone={outcomeTone(event.outcome)}>
                        {a.outcomes[event.outcome] ?? event.outcome}
                    </StatusBadge>
                    {event.description ? <span>{event.description}</span> : null}
                </span>
            ),
        },
        {
            id: 'person',
            label: e.person,
            value: event.subject ? <code className="text-xs">{event.subject}</code> : a.system,
        },
        ...(event.clientId
            ? [
                  {
                      id: 'app',
                      label: e.app,
                      value: event.clientName ? `${event.clientName} (${event.clientId})` : event.clientId,
                  },
              ]
            : []),
        ...event.details.map((detail, index) => ({
            id: `detail-${index}`,
            label: detailLabel(detail.name),
            value: <code className="text-xs">{detail.value}</code>,
        })),
    ];
    const delivery =
        event.delivery.state === 'kept'
            ? e.kept
            : event.delivery.state === 'sent'
              ? e.sent(moment(event.delivery.at))
              : e.refused(moment(event.delivery.at));
    return (
        <>
            <Head title={words} />
            <PageHeader
                title={words}
                description={`${moment(event.recordedAt)} · ${id}`}
                primary={<CopyButton text={id} label={e.copyId} />}
            />
            <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
                <Card>
                    <CardHeader>
                        <CardTitle>{e.happened}</CardTitle>
                    </CardHeader>
                    <CardContent>
                        <DefinitionList items={happened} />
                    </CardContent>
                </Card>
                <div className="flex flex-col gap-4">
                    <Card>
                        <CardHeader>
                            <CardTitle>{e.from}</CardTitle>
                        </CardHeader>
                        <CardContent>
                            <DefinitionList
                                items={[
                                    {
                                        id: 'address',
                                        label: e.address,
                                        value: event.address ? (
                                            <code className="text-xs">{event.address}</code>
                                        ) : (
                                            e.noAddress
                                        ),
                                    },
                                ]}
                            />
                        </CardContent>
                    </Card>
                    <Card>
                        <CardHeader>
                            <CardTitle>{e.record}</CardTitle>
                        </CardHeader>
                        <CardContent>
                            <DefinitionList
                                items={[
                                    { id: 'repository', label: e.repository, value: delivery },
                                    { id: 'id', label: e.id, value: <code className="text-xs">{id}</code> },
                                ]}
                            />
                        </CardContent>
                    </Card>
                </div>
            </div>
        </>
    );
}
