// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AuthHeading, AuthLayout, Button } from '@ferrohealth/ui';
import { Head, router } from '@inertiajs/react';
import { CloudOffIcon } from 'lucide-react';

import { Reference } from '@/components/Reference';
import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';

/** The page drawn when FerroSMART could not be read; `reason` names why. */
export default function Unavailable({ reason }: Readonly<{ reason: 'unreachable' }>) {
    const t = useConsoleMessages().unavailable;
    return (
        <AuthLayout {...useAuthFrame()}>
            <Head title={t.title} />
            <AuthHeading icon={<CloudOffIcon aria-hidden />} title={t.title} line={t[reason]} />
            <Reference />
            <Button className="w-full" onClick={() => router.reload()}>
                {t.retry}
            </Button>
        </AuthLayout>
    );
}
