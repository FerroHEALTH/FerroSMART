// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Button,
    Card,
    CardContent,
    CardHeader,
    CardTitle,
    ConfirmDialog,
    CopyButton,
    DefinitionList,
    Dialog,
    DialogContent,
    DialogDescription,
    DialogFooter,
    DialogHeader,
    DialogTitle,
    PageHeader,
    PageTabs,
    StatusBadge,
    toast,
    useFormat,
    type Definition,
    type MenuAction,
} from '@ferrohealth/ui';
import { Head, router, setLayoutProps } from '@inertiajs/react';
import { useState, type ReactNode } from 'react';

import { useConsoleMessages } from '@/lang';
import { lookup } from '@/lib/lookup';
import type { AppShown } from '@/types/apps';

/** A value drawn in monospace, as an address or an id is. */
function Mono({ children }: Readonly<{ children: ReactNode }>) {
    return <code className="text-xs break-all">{children}</code>;
}

/** A list of addresses, one to a line, or `none` when it is empty. */
function Addresses({ values, none }: Readonly<{ values: readonly string[]; none: string }>) {
    if (values.length === 0) return <span className="text-muted-foreground">{none}</span>;
    return (
        <span className="flex flex-col gap-1">
            {values.map((value) => (
                <Mono key={value}>{value}</Mono>
            ))}
        </span>
    );
}

/** The facts of the app's registration, in the order of the canvas. */
function useFacts(app: AppShown): Definition[] {
    const p = useConsoleMessages().app;
    const { moment } = useFormat();
    const grants = app.grantTypes.map((grant) => p.grantWords[grant] ?? grant).join(', ');
    const keySet =
        app.keySet.at === 'url' ? (
            <Mono>{app.keySet.url}</Mono>
        ) : app.keySet.at === 'registered' ? (
            p.keys(app.keySet.keys)
        ) : (
            <span className="text-muted-foreground">{p.none}</span>
        );
    const bound = [app.dpop ? p.dpop : null, app.mtls ? p.mtls : null].filter((word) => word !== null);
    return [
        { id: 'client-id', label: p.clientId, value: <Mono>{app.clientId}</Mono> },
        { id: 'auth', label: p.auth, value: p.methods[app.authMethod] ?? app.authMethod },
        { id: 'grants', label: p.grantTypes, value: grants.charAt(0).toUpperCase() + grants.slice(1) },
        { id: 'keys', label: p.keySet, value: keySet },
        { id: 'redirect', label: p.redirect, value: <Addresses values={app.redirectUris} none={p.none} /> },
        {
            id: 'launch',
            label: p.launch,
            value: app.launchUri ? (
                <Mono>{app.launchUri}</Mono>
            ) : (
                <span className="text-muted-foreground">{p.none}</span>
            ),
        },
        { id: 'resources', label: p.resources, value: <Addresses values={app.resources} none={p.none} /> },
        {
            id: 'upstreams',
            label: p.upstreams,
            value: app.upstreams.length > 0 ? app.upstreams.join(', ') : p.everyProvider,
        },
        { id: 'pushed', label: p.pushed, value: app.pushed ? p.required : p.notRequired },
        { id: 'bound', label: p.bound, value: bound.length > 0 ? bound.join(', ') : p.notBound },
        { id: 'by', label: p.registeredBy, value: p.by[app.registeredBy] },
        {
            id: 'registered',
            label: p.registered,
            value: p.registeredOn(moment(app.registeredAt), moment(app.changedAt)),
        },
    ];
}

/** The new secret, shown once in a dialog with its copy button. */
function SecretShown({ secret, onDone }: Readonly<{ secret: string | null; onDone: () => void }>) {
    const p = useConsoleMessages().app;
    return (
        <Dialog open={secret !== null} onOpenChange={(open) => (open ? undefined : onDone())}>
            <DialogContent>
                <DialogHeader>
                    <DialogTitle>{p.secretShown}</DialogTitle>
                    <DialogDescription>{p.secretShownLine}</DialogDescription>
                </DialogHeader>
                <Mono>{secret}</Mono>
                <DialogFooter>
                    {secret ? <CopyButton text={secret} label={p.copySecret} /> : null}
                    <Button type="button" onClick={onDone}>
                        {p.done}
                    </Button>
                </DialogFooter>
            </DialogContent>
        </Dialog>
    );
}

/** One app's page: its header, its views and its Overview. */
export default function AppShow({ app }: Readonly<{ app: AppShown }>) {
    const t = useConsoleMessages();
    const a = t.apps;
    const p = t.app;
    const { number, moment } = useFormat();
    const facts = useFacts(app);
    const [asked, setAsked] = useState<'disable' | 'secret' | null>(null);
    const [busy, setBusy] = useState(false);
    const [secret, setSecret] = useState<string | null>(null);
    const here = `/apps/${encodeURIComponent(app.clientId)}`;
    setLayoutProps({ crumbs: [{ title: t.nav.apps, href: '/apps' }, { title: app.name }] });
    const change = (to: 'disable' | 'enable') => {
        setBusy(true);
        router.post(`${here}/${to}`, {}, { preserveScroll: true, onFinish: () => setBusy(false) });
        setAsked(null);
    };
    const issue = async () => {
        setBusy(true);
        const answer = await lookup<{ secret: string }>(`${here}/secret`, {});
        setBusy(false);
        setAsked(null);
        if ('found' in answer) setSecret(answer.found.secret);
        else toast.error(answer.unanswered === 'refused' ? p.secretRefused : p.secretUnavailable);
    };
    const more: MenuAction[] = [
        { id: 'audit', label: p.auditTrail, href: `/audit?client=${encodeURIComponent(app.clientId)}` },
        ...(app.usesSecret ? [{ id: 'secret', label: p.newSecret, onSelect: () => setAsked('secret') }] : []),
        app.disabledAt === null
            ? { id: 'disable', label: p.disable, onSelect: () => setAsked('disable') }
            : { id: 'enable', label: p.enable, onSelect: () => change('enable') },
    ];
    const summary = [
        a.kinds[app.kind],
        p.grants(app.liveGrants, number(app.liveGrants)),
        p.consents(app.remembered, number(app.remembered)),
    ].join(' · ');
    return (
        <>
            <Head title={app.name} />
            <PageHeader title={app.name} description={summary} more={more}>
                <span className="flex flex-wrap items-center gap-2">
                    {app.disabledAt === null ? (
                        <StatusBadge tone="ok">{a.enabled}</StatusBadge>
                    ) : (
                        <StatusBadge tone="neutral">{p.disabledSince(moment(app.disabledAt))}</StatusBadge>
                    )}
                </span>
            </PageHeader>
            <PageTabs label={p.views} tabs={[{ title: p.overview, href: here, isActive: true }]} />
            <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
                <Card>
                    <CardContent>
                        <DefinitionList items={facts} />
                    </CardContent>
                </Card>
                <Card>
                    <CardHeader>
                        <CardTitle>{p.scopeCeiling}</CardTitle>
                    </CardHeader>
                    <CardContent>
                        {app.scopes.length > 0 ? (
                            <ul className="flex flex-col gap-1">
                                {app.scopes.map((scope) => (
                                    <li key={scope}>
                                        <Mono>{scope}</Mono>
                                    </li>
                                ))}
                            </ul>
                        ) : (
                            <p className="text-muted-foreground">{p.noScopes}</p>
                        )}
                    </CardContent>
                </Card>
            </div>
            <ConfirmDialog
                open={asked === 'disable'}
                onOpenChange={(open) => setAsked(open ? 'disable' : null)}
                title={p.disableTitle(app.name)}
                description={p.disableLine}
                confirmLabel={p.disableConfirm}
                onConfirm={() => change('disable')}
                destructive
                processing={busy}
            />
            <ConfirmDialog
                open={asked === 'secret'}
                onOpenChange={(open) => setAsked(open ? 'secret' : null)}
                title={p.secretTitle}
                description={p.secretLine}
                confirmLabel={p.secretConfirm}
                onConfirm={() => void issue()}
                processing={busy}
            />
            <SecretShown secret={secret} onDone={() => setSecret(null)} />
        </>
    );
}
