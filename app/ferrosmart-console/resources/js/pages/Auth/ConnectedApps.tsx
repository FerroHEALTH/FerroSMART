// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Alert,
    AlertDescription,
    AlertTitle,
    Avatar,
    AvatarFallback,
    Button,
    Card,
    CardContent,
    ConfirmDialog,
    CopyButton,
    Item,
    ItemActions,
    ItemContent,
    ItemDescription,
    ItemGroup,
    ItemMedia,
    ItemTitle,
    OpenPageLayout,
    PageHeader,
    Separator,
    StatusBadge,
    Toaster,
} from '@ferrohealth/ui';
import { Form, Head, router, usePage } from '@inertiajs/react';
import { useState } from 'react';

import { CsrfField } from '@/components/CsrfField';
import { Notice } from '@/components/Notice';
import { ScopeList } from '@/components/ScopeList';
import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';
import type { Scope } from '@/types/global';

/** An app the person allowed (`views::manage::ConnectedAppShown`). */
type ConnectedApp = {
    clientId: string;
    name: string;
    remembered: boolean;
    servers: { address: string; scopes: Scope[] }[];
    access: 'offline' | 'online' | null;
    organisation: boolean;
    firstParty: boolean;
};

/** The connected apps page (`views::manage::ConnectedApps`). */
export type ConnectedAppsProps = {
    challenge: string;
    person: string | null;
    subject: string;
    apps: ConnectedApp[];
    recentPatients: number;
    endsWithin: number;
    confirming: string | null;
};

/**
 * The person's own management page: the apps they allowed with what each reaches and how long it
 * stays connected, Disconnect behind a confirmation, the recent patients to forget and their
 * identifier at this server. Done ends the visit (13.34, The management page).
 */
export default function ConnectedApps({ apps }: Readonly<{ apps: ConnectedAppsProps }>) {
    const words = useConsoleMessages();
    const t = words.manage;
    const { product, language } = useAuthFrame();
    const organisation = usePage().props.site?.organisation;
    const [leaving, setLeaving] = useState<ConnectedApp | null>(null);
    const [processing, setProcessing] = useState(false);
    // One server needs no name; with more of them each app says where its access holds.
    const several = new Set(apps.apps.flatMap((app) => app.servers.map((server) => server.address))).size > 1;
    const note = (app: ConnectedApp) =>
        app.firstParty
            ? t.notes.firstParty
            : app.organisation
              ? t.notes.organisation
              : app.access
                ? t.notes[app.access]
                : app.remembered
                  ? t.notes.remembered
                  : t.notes.token(apps.endsWithin);
    const disconnect = (app: ConnectedApp) =>
        router.post(
            '/interaction/disconnect',
            { challenge: apps.challenge, client_id: app.clientId },
            {
                onStart: () => setProcessing(true),
                onFinish: () => {
                    setProcessing(false);
                    setLeaving(null);
                },
            },
        );
    return (
        <OpenPageLayout
            product={{ ...product, name: words.product }}
            organisation={organisation || undefined}
            language={language}
        >
            <Head title={t.title} />
            <PageHeader title={t.title} description={t.line(apps.endsWithin)} />
            <Notice />
            <Card>
                <CardContent className="flex flex-col gap-4">
                    {apps.apps.length > 0 ? (
                        <ItemGroup className="gap-2">
                            {apps.apps.map((app) => (
                                <Item
                                    key={app.clientId}
                                    role="listitem"
                                    variant="outline"
                                    size="sm"
                                    className="items-start sm:flex-nowrap"
                                >
                                    <ItemMedia>
                                        <Avatar className="size-8 rounded-lg">
                                            <AvatarFallback className="rounded-lg">
                                                {app.name.slice(0, 1).toUpperCase()}
                                            </AvatarFallback>
                                        </Avatar>
                                    </ItemMedia>
                                    <ItemContent className="min-w-0 max-sm:contents">
                                        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 max-sm:flex-1">
                                            <ItemTitle className="line-clamp-none">{app.name}</ItemTitle>
                                            <StatusBadge tone={app.access || !app.remembered ? 'ok' : 'neutral'}>
                                                {app.access || !app.remembered ? t.connected : t.remembered}
                                            </StatusBadge>
                                        </div>
                                        {app.servers.map((server) => (
                                            <div
                                                key={server.address}
                                                className="flex flex-col gap-1 text-sm text-muted-foreground max-sm:order-1 max-sm:basis-full"
                                            >
                                                {several ? (
                                                    <span className="wrap-anywhere">{t.at(server.address)}</span>
                                                ) : null}
                                                <ScopeList scopes={server.scopes} />
                                            </div>
                                        ))}
                                        <ItemDescription className="line-clamp-none max-sm:order-1 max-sm:basis-full">
                                            {note(app)}
                                        </ItemDescription>
                                        {apps.confirming === app.clientId ? (
                                            <div className="max-sm:order-1 max-sm:basis-full">
                                                <Confirmation
                                                    challenge={apps.challenge}
                                                    app={app}
                                                    endsWithin={apps.endsWithin}
                                                />
                                            </div>
                                        ) : null}
                                    </ItemContent>
                                    <ItemActions className="shrink-0">
                                        <form action="/interaction/disconnect" method="post">
                                            <CsrfField />
                                            <input type="hidden" name="challenge" value={apps.challenge} />
                                            <input type="hidden" name="client_id" value={app.clientId} />
                                            <input type="hidden" name="ask" value="1" />
                                            <Button
                                                type="submit"
                                                variant="outline"
                                                size="sm"
                                                onClick={(event) => {
                                                    event.preventDefault();
                                                    setLeaving(app);
                                                }}
                                            >
                                                {t.disconnect}
                                            </Button>
                                        </form>
                                    </ItemActions>
                                </Item>
                            ))}
                        </ItemGroup>
                    ) : (
                        <p className="text-sm text-muted-foreground">{t.none}</p>
                    )}
                    <Separator />
                    <div className="flex items-start justify-between gap-3">
                        <div className="flex min-w-0 flex-col gap-1 text-sm">
                            <span className="font-medium">{t.recent}</span>
                            <span className="text-muted-foreground">
                                {apps.recentPatients > 0 ? t.recentLine(apps.recentPatients) : t.recentNone}
                            </span>
                        </div>
                        {apps.recentPatients > 0 ? (
                            <Form action="/interaction/forget" method="post">
                                {({ processing: forgetting }) => (
                                    <>
                                        <CsrfField />
                                        <input type="hidden" name="challenge" value={apps.challenge} />
                                        <Button type="submit" variant="outline" size="sm" disabled={forgetting}>
                                            {t.forget}
                                        </Button>
                                    </>
                                )}
                            </Form>
                        ) : null}
                    </div>
                    <div className="flex flex-col gap-1 text-sm">
                        <span className="font-medium">{t.subject}</span>
                        <span className="text-muted-foreground">{t.subjectLine}</span>
                        <span className="flex min-w-0 items-center gap-2">
                            <code className="truncate font-mono text-xs">{apps.subject}</code>
                            <CopyButton text={apps.subject} label={t.copy} iconOnly />
                        </span>
                    </div>
                    <Form action="/interaction/done" method="post">
                        {({ processing: ending }) => (
                            <>
                                <CsrfField />
                                <input type="hidden" name="challenge" value={apps.challenge} />
                                <Button type="submit" className="w-full" disabled={ending}>
                                    {t.done}
                                </Button>
                            </>
                        )}
                    </Form>
                </CardContent>
            </Card>
            <p className="text-sm text-muted-foreground">{t.logged}</p>
            <ConfirmDialog
                open={leaving !== null}
                onOpenChange={(open) => {
                    if (!open) setLeaving(null);
                }}
                title={t.disconnectTitle(leaving?.name ?? '')}
                description={t.disconnectLine(apps.endsWithin)}
                confirmLabel={t.disconnect}
                onConfirm={() => {
                    if (leaving) disconnect(leaving);
                }}
                destructive
                processing={processing}
            />
            <Toaster />
        </OpenPageLayout>
    );
}

/**
 * The confirmation of a disconnect the person asked for on a page that runs no script, drawn in the
 * app's row in place of the dialog: Cancel draws the page again, Disconnect posts the change.
 */
function Confirmation({
    challenge,
    app,
    endsWithin,
}: Readonly<{ challenge: string; app: ConnectedApp; endsWithin: number }>) {
    const t = useConsoleMessages().manage;
    const title = t.disconnectTitle(app.name);
    return (
        <section aria-label={title} className="mt-2">
            <Alert>
                <AlertTitle>{title}</AlertTitle>
                <AlertDescription>{t.disconnectLine(endsWithin)}</AlertDescription>
                <div className="mt-3 flex flex-wrap justify-end gap-2">
                    <form action="/interaction" method="get">
                        <input type="hidden" name="challenge" value={challenge} />
                        <Button type="submit" variant="outline" size="sm">
                            {t.cancel}
                        </Button>
                    </form>
                    <form action="/interaction/disconnect" method="post">
                        <CsrfField />
                        <input type="hidden" name="challenge" value={challenge} />
                        <input type="hidden" name="client_id" value={app.clientId} />
                        <Button type="submit" variant="destructive" size="sm">
                            {t.disconnect}
                        </Button>
                    </form>
                </div>
            </Alert>
        </section>
    );
}
