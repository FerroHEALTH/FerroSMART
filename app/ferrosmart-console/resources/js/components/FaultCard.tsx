// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AuthHeading, AuthLayout, Button } from '@ferrohealth/ui';
import { Head } from '@inertiajs/react';
import { ShieldAlertIcon } from 'lucide-react';

import { Reference } from '@/components/Reference';
import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';
import type { App, Fault } from '@/types/global';

/** A fault of an authorization, for the app it names when FerroSMART names one. */
export function FaultCard({
    fault,
    app,
    roles = [],
    back,
}: Readonly<{ fault: Fault; app?: App; roles?: string[]; back?: string | null }>) {
    const t = useConsoleMessages();
    const words = t.refused.faults[fault];
    const name = app?.name ?? t.product;
    const title = words.title(name);
    const noScope = fault === 'no_scope';
    return (
        <AuthLayout {...useAuthFrame()} hint={noScope ? t.refused.rolesHint : t.refused.nothingShared}>
            <Head title={title} />
            <AuthHeading icon={<ShieldAlertIcon aria-hidden />} title={title} line={words.line} />
            {noScope && roles.length > 0 ? (
                <p className="text-center text-sm">{t.refused.roles(roles.join(', '))}</p>
            ) : null}
            {!noScope ? (
                <details className="rounded-md border p-3 text-sm">
                    <summary className="cursor-pointer font-medium">{t.refused.details}</summary>
                    <p className="mt-2 font-mono text-xs break-all">
                        {fault}
                        {app ? ` (${app.clientId})` : ''}
                    </p>
                    <div className="mt-2">
                        <Reference />
                    </div>
                </details>
            ) : null}
            {back && app ? (
                <Button render={<a href={back} />} className="w-full">
                    {t.refused.back(app.name)}
                </Button>
            ) : null}
        </AuthLayout>
    );
}
