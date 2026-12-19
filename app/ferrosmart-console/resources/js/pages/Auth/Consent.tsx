// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Button,
    Checkbox,
    Collapsible,
    CollapsibleContent,
    CollapsibleTrigger,
    Field,
    FieldContent,
    FieldDescription,
    FieldGroup,
    FieldLabel,
    FieldLegend,
    FieldSet,
    AuthLayout,
    Switch,
} from '@ferrohealth/ui';
import { Form, Head, usePage } from '@inertiajs/react';
import { ChevronDownIcon, ClockIcon } from 'lucide-react';
import { useState } from 'react';

import { AppMark } from '@/components/AppMark';
import { AppLinks } from '@/components/AppLinks';
import { Notice } from '@/components/Notice';
import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';
import type { App } from '@/types/global';

/** A scope as the consent page shows it (`views::Scope`). */
export type Scope = { scope: string; words: string; operations: string[] };

/** The consent of a `consent` challenge (`views::Consent`). */
export type ConsentProps = {
    challenge: string;
    app: App;
    person: string | null;
    audience: string;
    asksConsent: boolean;
    scopes: Scope[];
    fixed: Scope[];
    lasting: 'token' | 'online' | 'offline';
    rememberAllowed: boolean;
    remembered: boolean;
    consentText: string | null;
};

/**
 * Asks the person whether an app may use their data: each resource scope with a box they may untick,
 * the scopes every login shares behind a disclosure, how long the access lasts, and whether to
 * remember the choice. Allow is the one primary button (13.34, The decision; 13.6 item 3).
 */
export default function Consent({ consent }: Readonly<{ consent: ConsentProps }>) {
    const t = useConsoleMessages().consent;
    const organisation = usePage().props.site?.organisation ?? '';
    const [off, setOff] = useState<ReadonlySet<string>>(new Set());
    const [remember, setRemember] = useState(consent.rememberAllowed);
    const app = consent.app;
    const kept = consent.asksConsent ? consent.scopes.filter((scope) => !off.has(scope.scope)) : [];
    const title = t.title(app.name);
    const signedIn = [consent.person ? t.signedInAs(consent.person) : '', organisation].filter(Boolean).join(' · ');
    const allow = kept.length === consent.scopes.length ? t.allow : t.allowSome(kept.length, consent.scopes.length);
    const flip = (scope: string, checked: boolean) =>
        setOff((now) => {
            const next = new Set(now);
            if (checked) next.delete(scope);
            else next.add(scope);
            return next;
        });
    return (
        <AuthLayout {...useAuthFrame()} hint={t.logged}>
            <Head title={title} />
            <div className="flex items-start gap-3">
                <AppMark app={app} />
                <div className="flex min-w-0 flex-col gap-1">
                    <h1 className="text-xl font-semibold">{title}</h1>
                    {signedIn ? <p className="text-sm text-muted-foreground">{signedIn}</p> : null}
                </div>
            </div>
            <Notice />
            {consent.asksConsent && consent.scopes.length > 0 ? (
                <FieldSet>
                    <FieldLegend variant="label">{t.access}</FieldLegend>
                    <FieldDescription>{t.untick}</FieldDescription>
                    <FieldGroup className="gap-3">
                        {consent.scopes.map((scope, index) => (
                            <Field key={scope.scope} orientation="horizontal">
                                <Checkbox
                                    id={`scope-${index}`}
                                    aria-labelledby={`scope-${index}-label`}
                                    checked={!off.has(scope.scope)}
                                    onCheckedChange={(checked) => flip(scope.scope, checked)}
                                />
                                <FieldContent>
                                    <FieldLabel
                                        id={`scope-${index}-label`}
                                        htmlFor={`scope-${index}`}
                                        className="font-normal"
                                    >
                                        {scope.words}
                                    </FieldLabel>
                                </FieldContent>
                                {scope.operations.length > 0 ? (
                                    <span className="shrink-0 text-right text-sm text-muted-foreground">
                                        {t.operations(scope.operations)}
                                    </span>
                                ) : null}
                            </Field>
                        ))}
                    </FieldGroup>
                </FieldSet>
            ) : null}
            {consent.lasting === 'token' ? null : (
                <div className="flex items-start gap-3 text-sm">
                    <ClockIcon aria-hidden className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                    <div className="flex flex-col">
                        <span>{t.lasting[consent.lasting].title}</span>
                        <span className="text-muted-foreground">{t.lasting[consent.lasting].line(app.name)}</span>
                    </div>
                </div>
            )}
            {consent.fixed.length > 0 ? (
                <Collapsible>
                    <CollapsibleTrigger className="group flex w-full items-center justify-between gap-2 text-left text-sm font-medium">
                        {t.alwaysShared(app.name)}
                        <ChevronDownIcon
                            aria-hidden
                            className="size-4 shrink-0 transition-transform group-data-[panel-open]:rotate-180"
                        />
                    </CollapsibleTrigger>
                    <CollapsibleContent>
                        <ul className="mt-2 flex list-disc flex-col gap-1 pl-5 text-sm text-muted-foreground">
                            {consent.fixed.map((scope) => (
                                <li key={scope.scope}>
                                    {scope.words} <span className="font-mono text-xs">({scope.scope})</span>
                                </li>
                            ))}
                        </ul>
                    </CollapsibleContent>
                </Collapsible>
            ) : null}
            {consent.asksConsent && consent.rememberAllowed ? (
                <Field orientation="horizontal">
                    <Switch
                        id="remember"
                        aria-labelledby="remember-label"
                        checked={remember}
                        onCheckedChange={setRemember}
                    />
                    <FieldContent>
                        <FieldLabel id="remember-label" htmlFor="remember" className="font-normal">
                            {t.remember(app.name)}
                        </FieldLabel>
                        <FieldDescription>{t.withdraw}</FieldDescription>
                    </FieldContent>
                </Field>
            ) : null}
            {consent.consentText ? <p className="text-sm text-muted-foreground">{consent.consentText}</p> : null}
            <div className="sticky bottom-0 -mx-6 flex flex-col-reverse gap-3 border-t bg-card px-6 pt-4 sm:static sm:mx-0 sm:flex-row sm:justify-end sm:border-0 sm:px-0 sm:pt-0">
                <Form action="/interaction/consent" method="post">
                    {({ processing }) => (
                        <>
                            <input type="hidden" name="challenge" value={consent.challenge} />
                            <input type="hidden" name="decision" value="reject" />
                            <Button type="submit" variant="outline" className="w-full" disabled={processing}>
                                {t.deny}
                            </Button>
                        </>
                    )}
                </Form>
                <Form action="/interaction/consent" method="post">
                    {({ processing }) => (
                        <>
                            <input type="hidden" name="challenge" value={consent.challenge} />
                            <input type="hidden" name="decision" value="accept" />
                            {kept.map((scope) => (
                                <input key={scope.scope} type="hidden" name="scope[]" value={scope.scope} />
                            ))}
                            {consent.asksConsent && consent.rememberAllowed && remember ? (
                                <input type="hidden" name="remember" value="1" />
                            ) : null}
                            <Button type="submit" className="w-full" disabled={processing}>
                                {allow}
                            </Button>
                        </>
                    )}
                </Form>
            </div>
            <AppLinks app={app} />
        </AuthLayout>
    );
}
