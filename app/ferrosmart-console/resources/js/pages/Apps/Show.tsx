// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Button,
    Card,
    CardContent,
    CardHeader,
    CardTitle,
    ConfirmDialog,
    DefinitionList,
    PageHeader,
    PageTabs,
    Sheet,
    SheetContent,
    SheetDescription,
    SheetHeader,
    SheetTitle,
    StatusBadge,
    toast,
    useFormat,
    type Definition,
    type MenuAction,
} from '@ferrohealth/ui';
import { Head, router, setLayoutProps, usePage } from '@inertiajs/react';
import { useState, type ReactNode } from 'react';

import { AppForm } from '@/components/AppForm';
import { ActivityView, GrantsView, KeysView } from '@/components/AppRecords';
import { RedirectsView, ScopesView } from '@/components/AppViews';
import { SecretShown } from '@/components/SecretShown';
import { useConsoleMessages } from '@/lang';
import { lookup } from '@/lib/lookup';
import type { AppShown, CeilingRow, Grants, KeysShown, Paging, Provider, Saved } from '@/types/apps';
import type { Trail } from '@/types/audit';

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

/** The views of an app's page, chosen by the address's `view`. */
type View = 'overview' | 'redirects' | 'scopes' | 'keys' | 'grants' | 'activity';

/** The views the address can name besides the Overview. */
const VIEWS: readonly View[] = ['redirects', 'scopes', 'keys', 'grants', 'activity'];

/** The view the address `url` names; the Overview when it names none. */
function viewOf(url: string): View {
    const view = new URLSearchParams(url.split('?')[1] ?? '').get('view');
    return VIEWS.find((one) => one === view) ?? 'overview';
}

/** The Overview: the registration's facts beside its scope ceiling. */
function Overview({ app }: Readonly<{ app: AppShown }>) {
    const p = useConsoleMessages().app;
    const facts = useFacts(app);
    return (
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
    );
}

/** One app's page: its header, its views and the sheet that edits its registration. */
export default function AppShow({
    app,
    providers,
    keys,
    scopes,
    grants,
    activity,
    paging,
}: Readonly<{
    app: AppShown;
    providers: Provider[];
    keys: KeysShown | null;
    scopes: CeilingRow[] | null;
    grants: Grants | null;
    activity: Trail | null;
    paging: Paging;
}>) {
    const t = useConsoleMessages();
    const a = t.apps;
    const p = t.app;
    const r = t.registration;
    const { number, moment } = useFormat();
    const view = viewOf(usePage().url);
    const [asked, setAsked] = useState<'disable' | 'secret' | 'delete' | null>(null);
    const [editing, setEditing] = useState(false);
    const [busy, setBusy] = useState(false);
    const [secret, setSecret] = useState<{ secret: string; issued: 'new' | 'saved' } | null>(null);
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
        if ('found' in answer) setSecret({ secret: answer.found.secret, issued: 'new' });
        else toast.error(answer.unanswered === 'refused' ? p.secretRefused : p.secretUnavailable);
    };
    const remove = async () => {
        setBusy(true);
        const answer = await lookup<{ clientId: string }>(`${here}/delete`, {});
        setBusy(false);
        setAsked(null);
        if ('found' in answer) {
            toast.success(p.deleted(app.name));
            router.visit('/apps');
        } else toast.error(answer.unanswered === 'refused' ? p.deleteRefused : p.deleteUnavailable);
    };
    const saved = (answer: Saved) => {
        setEditing(false);
        toast.success(r.saved);
        if (answer.secret) setSecret({ secret: answer.secret, issued: 'saved' });
        router.reload();
    };
    const more: MenuAction[] = [
        { id: 'audit', label: p.auditTrail, href: `/audit?client=${encodeURIComponent(app.clientId)}` },
        ...(app.usesSecret ? [{ id: 'secret', label: p.newSecret, onSelect: () => setAsked('secret') }] : []),
        app.disabledAt === null
            ? { id: 'disable', label: p.disable, onSelect: () => setAsked('disable') }
            : { id: 'enable', label: p.enable, onSelect: () => change('enable') },
        { id: 'delete', label: p.delete, destructive: true, onSelect: () => setAsked('delete') },
    ];
    const summary = [
        a.kinds[app.kind],
        p.grants(app.liveGrants, number(app.liveGrants)),
        p.consents(app.remembered, number(app.remembered)),
    ].join(' · ');
    const tabs = [
        { title: p.overview, href: here, isActive: view === 'overview' },
        { title: p.redirectsView, href: `${here}?view=redirects`, isActive: view === 'redirects' },
        { title: p.scopesView, href: `${here}?view=scopes`, isActive: view === 'scopes' },
        ...(app.keySet.at === 'none'
            ? []
            : [{ title: p.keysView, href: `${here}?view=keys`, isActive: view === 'keys' }]),
        {
            title: p.grantsView,
            href: `${here}?view=grants`,
            isActive: view === 'grants',
            count: number(app.liveGrants),
        },
        { title: p.activityView, href: `${here}?view=activity`, isActive: view === 'activity' },
    ];
    return (
        <>
            <Head title={app.name} />
            <PageHeader
                title={app.name}
                description={summary}
                secondary={
                    <Button type="button" variant="outline" onClick={() => setEditing(true)}>
                        {p.edit}
                    </Button>
                }
                more={more}
            >
                <span className="flex flex-wrap items-center gap-2">
                    {app.disabledAt === null ? (
                        <StatusBadge tone="ok">{a.enabled}</StatusBadge>
                    ) : (
                        <StatusBadge tone="neutral">{p.disabledSince(moment(app.disabledAt))}</StatusBadge>
                    )}
                </span>
            </PageHeader>
            <PageTabs label={p.views} tabs={tabs} />
            {view === 'redirects' ? <RedirectsView app={app} onEdit={() => setEditing(true)} /> : null}
            {view === 'scopes' && scopes ? <ScopesView scopes={scopes} onEdit={() => setEditing(true)} /> : null}
            {view === 'keys' && keys ? <KeysView app={app} keys={keys} /> : null}
            {view === 'grants' && grants ? <GrantsView app={app} grants={grants} paging={paging} /> : null}
            {view === 'activity' && activity ? <ActivityView app={app} activity={activity} paging={paging} /> : null}
            {view === 'overview' ? <Overview app={app} /> : null}
            <Sheet open={editing} onOpenChange={setEditing}>
                <SheetContent size="lg" className="overflow-y-auto">
                    <SheetHeader>
                        <SheetTitle>{r.editTitle(app.name)}</SheetTitle>
                        <SheetDescription>{r.editLine}</SheetDescription>
                    </SheetHeader>
                    <div className="px-4 pb-4">
                        <AppForm
                            form={{ registers: false, app }}
                            providers={providers}
                            onSaved={saved}
                            onCancel={() => setEditing(false)}
                        />
                    </div>
                </SheetContent>
            </Sheet>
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
            <ConfirmDialog
                open={asked === 'delete'}
                onOpenChange={(open) => setAsked(open ? 'delete' : null)}
                title={p.deleteTitle(app.name)}
                description={p.deleteLine(
                    app.liveGrants,
                    p.grants(app.liveGrants, number(app.liveGrants)),
                    app.remembered,
                    p.consents(app.remembered, number(app.remembered)),
                )}
                confirmLabel={p.deleteConfirm}
                onConfirm={() => void remove()}
                destructive
                typeToConfirm={app.clientId}
                typeToConfirmLabel={p.deleteType}
                processing={busy}
            />
            <SecretShown
                secret={secret?.secret ?? null}
                title={secret?.issued === 'saved' ? r.secretShown : p.secretShown}
                line={secret?.issued === 'saved' ? r.secretShownLine : p.secretShownLine}
                onDone={() => setSecret(null)}
            />
        </>
    );
}
