// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AuthHeading, AuthLayout, Button, ChoiceField } from '@ferrohealth/ui';
import { Form, Head, usePage } from '@inertiajs/react';
import { useState } from 'react';

import { CsrfField } from '@/components/CsrfField';
import { Notice } from '@/components/Notice';
import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';
import type { App } from '@/types/global';

/** The chooser of a `login` challenge (`views::SignIn`). */
export type SignInProps = {
    challenge: string;
    app: App | null;
    ways: { name: string; label: string; wallet: boolean }[];
};

/**
 * The account chooser: one card per provider the app may use. The person signs in at the provider
 * they choose, never here, so the page draws no credential field (RFC 9700 §2.4).
 */
export default function SignIn({ signIn }: Readonly<{ signIn: SignInProps }>) {
    const t = useConsoleMessages().signIn;
    const organisation = usePage().props.site?.organisation ?? '';
    const [way, setWay] = useState(signIn.ways[0]?.name ?? '');
    const app = signIn.app;
    const title = app ? t.title(app.name) : t.titleNoApp;
    const registered = app
        ? app.registeredByAdmin
            ? t.registeredBy(app.name, organisation)
            : t.registeredBySelf(app.name)
        : '';
    return (
        <AuthLayout {...useAuthFrame()} size="md" hint={`${t.hint} ${t.logged} ${registered}`.trim()}>
            <Head title={title} />
            <AuthHeading title={title} line={t.line} />
            <Notice />
            <Form action="/interaction/login" method="post" className="flex flex-col gap-6">
                {({ processing }) => (
                    <>
                        <CsrfField />
                        <input type="hidden" name="challenge" value={signIn.challenge} />
                        <ChoiceField
                            legend={t.legend}
                            name="upstream"
                            choices={signIn.ways.map((choice) => ({
                                value: choice.name,
                                title: choice.label,
                                description: choice.wallet ? t.wallet : undefined,
                            }))}
                            value={way}
                            onChange={setWay}
                        />
                        <Button type="submit" className="w-full" disabled={processing || way === ''}>
                            {t.continue}
                        </Button>
                    </>
                )}
            </Form>
        </AuthLayout>
    );
}
