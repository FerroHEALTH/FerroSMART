// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    AuthHeading,
    AuthLayout,
    Avatar,
    AvatarFallback,
    Button,
    ConfirmDialog,
    CopyButton,
    Item,
    ItemActions,
    ItemContent,
    ItemDescription,
    ItemGroup,
    ItemMedia,
    ItemTitle,
    Separator,
    StatusBadge,
    Toaster,
} from '@ferrohealth/ui';
import { Form, Head, router } from '@inertiajs/react';
import { useState } from 'react';

import { Notice } from '@/components/Notice';
import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';

/** An app the person allowed (`views::manage::ConnectedAppShown`). */
type ConnectedApp = {
    clientId: string;
    name: string;
    scopes: { scope: string; words: string; operations: string[] }[];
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
};

/**
 * The person's own management page: the apps they allowed with what each reaches and how long it
 * stays connected, Disconnect behind a confirmation, the recent patients to forget and their
 * identifier at this server. Done ends the visit (13.34, The management page).
 */
export default function ConnectedApps({ apps }: Readonly<{ apps: ConnectedAppsProps }>) {
    const t = useConsoleMessages().manage;
    const [leaving, setLeaving] = useState<ConnectedApp | null>(null);
    const [processing, setProcessing] = useState(false);
    const note = (app: ConnectedApp) =>
        app.firstParty
            ? t.notes.firstParty
            : app.organisation
              ? t.notes.organisation
              : app.access
                ? t.notes[app.access]
                : t.notes.remembered;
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
        <AuthLayout {...useAuthFrame()} size="lg" hint={t.logged}>
            <Head title={t.title} />
            <AuthHeading title={t.title} line={t.line} />
            <Notice />
            {apps.apps.length > 0 ? (
                <ItemGroup className="gap-2">
                    {apps.apps.map((app) => (
                        <Item
                            key={app.clientId}
                            role="listitem"
                            variant="outline"
                            size="sm"
                            className="flex-nowrap items-start"
                        >
                            <ItemMedia>
                                <Avatar className="size-8 rounded-lg">
                                    <AvatarFallback className="rounded-lg">
                                        {app.name.slice(0, 1).toUpperCase()}
                                    </AvatarFallback>
                                </Avatar>
                            </ItemMedia>
                            <ItemContent className="min-w-0">
                                <ItemTitle className="line-clamp-none flex-wrap">
                                    {app.name}
                                    <StatusBadge tone={app.access ? 'ok' : 'neutral'}>
                                        {app.access ? t.connected : t.remembered}
                                    </StatusBadge>
                                </ItemTitle>
                                {app.scopes.length > 0 ? (
                                    <ItemDescription className="line-clamp-none">
                                        {app.scopes.map((scope) => scope.words).join(', ')}
                                    </ItemDescription>
                                ) : null}
                                <ItemDescription className="line-clamp-none">{note(app)}</ItemDescription>
                            </ItemContent>
                            <ItemActions className="shrink-0">
                                <Button type="button" variant="outline" size="sm" onClick={() => setLeaving(app)}>
                                    {t.disconnect}
                                </Button>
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
                        <input type="hidden" name="challenge" value={apps.challenge} />
                        <Button type="submit" className="w-full" disabled={ending}>
                            {t.done}
                        </Button>
                    </>
                )}
            </Form>
            <ConfirmDialog
                open={leaving !== null}
                onOpenChange={(open) => {
                    if (!open) setLeaving(null);
                }}
                title={t.disconnectTitle(leaving?.name ?? '')}
                description={t.disconnectLine}
                confirmLabel={t.disconnect}
                onConfirm={() => {
                    if (leaving) disconnect(leaving);
                }}
                destructive
                processing={processing}
            />
            <Toaster />
        </AuthLayout>
    );
}
