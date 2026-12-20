// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AuthHeading, AuthLayout, Button, Item, ItemContent, ItemGroup, ItemTitle } from '@ferrohealth/ui';
import { Form, Head } from '@inertiajs/react';
import { LogOutIcon } from 'lucide-react';

import { CsrfField } from '@/components/CsrfField';
import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';

/** An app the logout reaches (`views::LogoutAppShown`). */
type LogoutApp = { name: string; stops: boolean };

/** The confirmation of a `logout` challenge (`views::LogoutConfirm`). */
export type LogoutConfirmProps = {
    challenge: string;
    deployment: string;
    appAsked: boolean;
    askedBy: string | null;
    returnsToApp: boolean;
    apps: LogoutApp[];
};

/**
 * Asks the person to confirm a logout: each app they use with whether the logout stops it (an
 * `offline_access` grant keeps working), then Log out or Stay signed in (13.34, Logout).
 */
export default function LogoutConfirm({ confirm }: Readonly<{ confirm: LogoutConfirmProps }>) {
    const t = useConsoleMessages().logout;
    const title = t.title(confirm.deployment);
    const asked = confirm.askedBy ? t.askedBy(confirm.askedBy) : confirm.appAsked ? t.asked : '';
    const hint = [asked, confirm.returnsToApp ? t.returns : ''].join(' ').trim();
    return (
        <AuthLayout {...useAuthFrame()} size="md" hint={hint || undefined}>
            <Head title={title} />
            <AuthHeading icon={<LogOutIcon aria-hidden />} title={title} line={t.line} />
            {confirm.apps.length > 0 ? (
                <ItemGroup aria-label={t.apps} className="gap-0 rounded-lg border">
                    {confirm.apps.map((app, index) => (
                        <Item
                            key={`${index}-${app.name}`}
                            role="listitem"
                            size="sm"
                            className="flex-nowrap gap-3 rounded-none border-0 not-last:border-b not-last:border-border"
                        >
                            <ItemContent className="min-w-0">
                                <ItemTitle className="line-clamp-none text-muted-foreground font-normal">
                                    {app.name}
                                </ItemTitle>
                            </ItemContent>
                            <span className="max-w-1/2 text-right text-sm">{app.stops ? t.stops : t.keeps}</span>
                        </Item>
                    ))}
                </ItemGroup>
            ) : null}
            <div className="flex flex-col gap-3">
                <Decision challenge={confirm.challenge} decision="accept" label={t.confirm} />
                <Decision challenge={confirm.challenge} decision="reject" label={t.stay} variant="outline" />
            </div>
        </AuthLayout>
    );
}

/** One decision on the logout, posted with the challenge. */
function Decision({
    challenge,
    decision,
    label,
    variant,
}: Readonly<{ challenge: string; decision: 'accept' | 'reject'; label: string; variant?: 'outline' }>) {
    return (
        <Form action="/interaction/logout" method="post">
            {({ processing }) => (
                <>
                    <CsrfField />
                    <input type="hidden" name="challenge" value={challenge} />
                    <input type="hidden" name="decision" value={decision} />
                    <Button type="submit" variant={variant} className="w-full" disabled={processing}>
                        {label}
                    </Button>
                </>
            )}
        </Form>
    );
}
