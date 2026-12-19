// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AuthHeading, AuthLayout, Button } from '@ferrohealth/ui';
import { Form, Head } from '@inertiajs/react';
import { LogOutIcon } from 'lucide-react';

import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';

/** The confirmation of a `logout` challenge (`views::LogoutConfirm`). */
export type LogoutConfirmProps = {
    challenge: string;
    deployment: string;
    appAsked: boolean;
    returnsToApp: boolean;
};

/** Asks the person to confirm a logout: Log out ends their apps' sessions, Stay signed in keeps them. */
export default function LogoutConfirm({ confirm }: Readonly<{ confirm: LogoutConfirmProps }>) {
    const t = useConsoleMessages().logout;
    const title = t.title(confirm.deployment);
    const hint = [confirm.appAsked ? t.asked : '', confirm.returnsToApp ? t.returns : ''].join(' ').trim();
    return (
        <AuthLayout {...useAuthFrame()} hint={hint || undefined}>
            <Head title={title} />
            <AuthHeading icon={<LogOutIcon aria-hidden />} title={title} line={t.line} />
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
