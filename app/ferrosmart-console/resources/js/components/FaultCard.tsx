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
    const noScope = fault === 'no_scope';
    // With no role to ask for, the app's own registration does not allow what it asks.
    const needsRole = noScope && roles.length > 0;
    const words = noScope && !needsRole ? t.refused.notAllowed : t.refused.faults[fault];
    const name = app?.name ?? t.product;
    const title = words.title(name);
    return (
        <AuthLayout {...useAuthFrame()} hint={needsRole ? t.refused.rolesHint : t.refused.nothingShared}>
            <Head title={title} />
            <AuthHeading icon={<ShieldAlertIcon aria-hidden />} title={title} line={words.line} />
            {needsRole ? <p className="text-center text-sm">{t.refused.roles(roles.join(', '))}</p> : null}
            {!needsRole ? (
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
