// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    ActionMenu,
    Button,
    ConfirmDialog,
    DefinitionList,
    Sheet,
    SheetContent,
    SheetDescription,
    SheetFooter,
    SheetHeader,
    SheetTitle,
    Skeleton,
    StatusBadge,
    toast,
    useFormat,
} from '@ferrohealth/ui';
import { router } from '@inertiajs/react';
import { useCallback, useEffect, useState, type ReactNode } from 'react';

import { useConsoleMessages } from '@/lang';
import { lookup, type Answer } from '@/lib/lookup';
import type { Party } from '@/types/launches';
import type { Ended, PersonRow, PersonShown } from '@/types/people';

/** A person the sheet is open for: their pairwise subject and, from the People list, their row. */
export type Opened = { sub: string; row: PersonRow | null };

/** An app by its registered name, or by its id once it is no longer registered. */
export function appName(app: Party): string {
    return app.name ?? app.clientId;
}

/** One titled part of the sheet. */
function Part({ title, children }: Readonly<{ title: string; children: ReactNode }>) {
    return (
        <section className="flex flex-col gap-2">
            <h3 className="text-sm font-medium">{title}</h3>
            {children}
        </section>
    );
}

/** One app in a part: its name, a line under it, what it holds and its ⋯ menu. */
function Entry({
    app,
    server,
    line,
    badge,
    menu,
}: Readonly<{ app: Party; server: string; line: string; badge?: ReactNode; menu: ReactNode }>) {
    return (
        <li className="flex items-center gap-3 rounded-md border px-3 py-2">
            <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span className="font-medium break-words">{appName(app)}</span>
                    {badge}
                </span>
                <span className="text-xs text-muted-foreground">{line}</span>
                <span className="text-xs wrap-anywhere text-muted-foreground">{server}</span>
            </div>
            {menu}
        </li>
    );
}

/**
 * The person sheet: the apps that hold live access for the person and the consents they remembered,
 * with a revoke, a withdraw and the end of their sessions. The person travels in each request's body.
 */
export function PersonSheet({ opened, onClose }: Readonly<{ opened: Opened | null; onClose: () => void }>) {
    const t = useConsoleMessages();
    const s = t.person;
    const { moment } = useFormat();
    const [held, setHeld] = useState<Answer<PersonShown> | null>(null);
    const [ending, setEnding] = useState(false);
    const [busy, setBusy] = useState(false);
    const sub = opened?.sub ?? null;
    const read = useCallback(async (subject: string) => {
        setHeld(await lookup<PersonShown>('/people/person', { subject }));
    }, []);
    useEffect(() => {
        setHeld(null);
        if (sub !== null) void read(sub);
    }, [sub, read]);
    if (opened === null) return null;
    const change = async (path: string, body: Record<string, string>, done: (ended: Ended) => string) => {
        setBusy(true);
        const answer = await lookup<Ended>(path, { subject: opened.sub, ...body });
        setBusy(false);
        setEnding(false);
        if ('found' in answer) {
            toast.success(done(answer.found));
            void read(opened.sub);
            router.reload();
        } else toast.error(answer.unanswered === 'refused' ? s.refused : s.unavailable);
    };
    const row = opened.row;
    const summary = row
        ? [
              row.upstream,
              row.roles.join(', ') || null,
              row.authorizedAt ? s.lastAuthorized(moment(row.authorizedAt)) : null,
              row.acr ? s.level(row.acr) : null,
          ]
              .filter((part): part is string => part !== null)
              .join(' · ')
        : null;
    return (
        <>
            <Sheet open onOpenChange={(open) => (open ? undefined : onClose())}>
                <SheetContent size="lg" className="overflow-y-auto">
                    <SheetHeader>
                        <SheetTitle>{s.title}</SheetTitle>
                        {summary ? <SheetDescription>{summary}</SheetDescription> : null}
                    </SheetHeader>
                    <div className="flex flex-col gap-6 px-4 pb-4">
                        {held === null ? (
                            <div className="flex flex-col gap-2" aria-busy="true">
                                <span className="sr-only">{s.reading}</span>
                                <Skeleton className="h-14 w-full" />
                                <Skeleton className="h-14 w-full" />
                            </div>
                        ) : null}
                        {held !== null && 'unanswered' in held ? (
                            <p className="text-sm text-muted-foreground">{s.unreadable}</p>
                        ) : null}
                        {held !== null && 'found' in held ? (
                            <>
                                <Part title={s.access}>
                                    {held.found.access.length === 0 ? (
                                        <p className="text-sm text-muted-foreground">{s.accessNone}</p>
                                    ) : (
                                        <ul className="flex flex-col gap-2">
                                            {held.found.access.map((grant) => (
                                                <Entry
                                                    key={grant.grantId}
                                                    app={grant.app}
                                                    server={grant.server}
                                                    line={[
                                                        s.scopes(grant.scopes),
                                                        s.since(moment(grant.since)),
                                                        grant.lastUsedAt ? s.lastUsed(moment(grant.lastUsedAt)) : null,
                                                    ]
                                                        .filter((part): part is string => part !== null)
                                                        .join(', ')}
                                                    badge={
                                                        grant.access ? (
                                                            <StatusBadge
                                                                tone={grant.access === 'offline' ? 'warn' : 'info'}
                                                            >
                                                                {t.app.accessWords[grant.access] ?? grant.access}
                                                            </StatusBadge>
                                                        ) : null
                                                    }
                                                    menu={
                                                        <ActionMenu
                                                            label={s.actions(appName(grant.app))}
                                                            size="icon-sm"
                                                            actions={[
                                                                {
                                                                    id: 'revoke',
                                                                    label: s.revoke,
                                                                    destructive: true,
                                                                    onSelect: () =>
                                                                        void change(
                                                                            '/people/revoke',
                                                                            { grant: grant.grantId },
                                                                            () => s.revoked(appName(grant.app)),
                                                                        ),
                                                                },
                                                            ]}
                                                        />
                                                    }
                                                />
                                            ))}
                                        </ul>
                                    )}
                                </Part>
                                <Part title={s.consents}>
                                    {held.found.consents.length === 0 ? (
                                        <p className="text-sm text-muted-foreground">{s.consentsNone}</p>
                                    ) : (
                                        <ul className="flex flex-col gap-2">
                                            {held.found.consents.map((consent) => (
                                                <Entry
                                                    key={`${consent.app.clientId} ${consent.server}`}
                                                    app={consent.app}
                                                    server={consent.server}
                                                    line={s.remembered(moment(consent.grantedAt), consent.scopes)}
                                                    menu={
                                                        <ActionMenu
                                                            label={s.actions(appName(consent.app))}
                                                            size="icon-sm"
                                                            actions={[
                                                                {
                                                                    id: 'withdraw',
                                                                    label: s.withdraw,
                                                                    destructive: true,
                                                                    onSelect: () =>
                                                                        void change(
                                                                            '/people/withdraw',
                                                                            { app: consent.app.clientId },
                                                                            (ended) =>
                                                                                s.withdrawn(
                                                                                    appName(consent.app),
                                                                                    ended.grants,
                                                                                ),
                                                                        ),
                                                                },
                                                            ]}
                                                        />
                                                    }
                                                />
                                            ))}
                                        </ul>
                                    )}
                                </Part>
                            </>
                        ) : null}
                        <Part title={s.identifiers}>
                            <DefinitionList
                                items={[
                                    {
                                        id: 'pairwise',
                                        label: s.pairwise,
                                        value: <code className="text-xs break-all">{opened.sub}</code>,
                                    },
                                ]}
                            />
                        </Part>
                    </div>
                    <SheetFooter>
                        <Button type="button" variant="destructive" onClick={() => setEnding(true)} disabled={busy}>
                            {s.endSessions}
                        </Button>
                    </SheetFooter>
                </SheetContent>
            </Sheet>
            <ConfirmDialog
                open={ending}
                onOpenChange={setEnding}
                title={s.endTitle}
                description={s.endLine}
                confirmLabel={s.endConfirm}
                onConfirm={() =>
                    void change('/people/end-sessions', {}, (ended) => s.ended(ended.sessions, ended.grants))
                }
                destructive
                processing={busy}
            />
        </>
    );
}

/** A person by their pairwise subject, cut to its start, as a button that opens their sheet. */
export function Subject({ sub, onOpen }: Readonly<{ sub: string; onOpen: () => void }>) {
    return (
        <button
            type="button"
            onClick={onOpen}
            title={sub}
            className="inline-block max-w-36 truncate align-bottom text-left font-mono text-xs underline-offset-4 hover:underline"
        >
            {sub}
        </button>
    );
}

/** A value the read did not answer. */
export function Missing() {
    return <span className="text-muted-foreground">–</span>;
}
