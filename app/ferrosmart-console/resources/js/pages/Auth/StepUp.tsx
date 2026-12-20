// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AuthHeading, AuthLayout, Badge, Button, ChoiceField } from '@ferrohealth/ui';
import { Form, Head } from '@inertiajs/react';
import { ShieldAlertIcon } from 'lucide-react';
import { useState } from 'react';

import { CsrfField } from '@/components/CsrfField';
import { Notice } from '@/components/Notice';
import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';
import type { App, Level } from '@/types/global';

/** A step-up of a `login` challenge (`views::StepUp`). */
export type StepUpProps = {
    challenge: string;
    app: App | null;
    reached: Level | null;
    needed: Level;
    ways: { name: string; label: string; wallet: boolean }[];
};

/**
 * The person's login fell short of the level of assurance the app needs (13.28): the page shows the
 * level reached beside the level needed and offers the providers that reach it. Continue is the one
 * primary button; Cancel tells the app the login was too weak.
 */
export default function StepUp({ stepUp }: Readonly<{ stepUp: StepUpProps }>) {
    const t = useConsoleMessages().stepUp;
    const [way, setWay] = useState(stepUp.ways[0]?.name ?? '');
    const levels = useConsoleMessages().levels;
    return (
        <AuthLayout {...useAuthFrame()} size="md" hint={`${t.secondStep} ${t.eidas}`}>
            <Head title={t.title} />
            <AuthHeading
                icon={<ShieldAlertIcon aria-hidden />}
                title={t.title}
                line={stepUp.app ? t.line(stepUp.app.name) : t.lineNoApp}
            />
            <Notice />
            <dl className="grid grid-cols-[1fr_auto] items-center gap-x-4 gap-y-2 text-sm">
                <dt className="text-muted-foreground">{t.yours}</dt>
                <dd>
                    <Badge variant="outline">{stepUp.reached ? levels[stepUp.reached] : t.unknown}</Badge>
                </dd>
                <dt className="text-muted-foreground">{t.needed}</dt>
                <dd>
                    <Badge variant="outline">{levels[stepUp.needed]}</Badge>
                </dd>
            </dl>
            <Form action="/interaction/login" method="post" className="flex flex-col gap-6">
                {({ processing }) => (
                    <>
                        <CsrfField />
                        <input type="hidden" name="challenge" value={stepUp.challenge} />
                        <ChoiceField
                            legend={t.legend}
                            name="upstream"
                            choices={stepUp.ways.map((choice) => ({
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
            <Form action="/interaction/step-up" method="post">
                {({ processing }) => (
                    <>
                        <CsrfField />
                        <input type="hidden" name="challenge" value={stepUp.challenge} />
                        <Button type="submit" variant="outline" className="w-full" disabled={processing}>
                            {t.cancel}
                        </Button>
                    </>
                )}
            </Form>
        </AuthLayout>
    );
}
