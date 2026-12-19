// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AuthHeading, AuthLayout } from '@ferrohealth/ui';
import { Head } from '@inertiajs/react';
import { CircleAlertIcon, CompassIcon } from 'lucide-react';

import { Reference } from '@/components/Reference';
import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';

/** The page every error renders: an address no route names, or a failure of the console itself. */
export default function Error({ error }: Readonly<{ error: { status: number; message: string } }>) {
    const t = useConsoleMessages().error;
    const missing = error.status === 404;
    const title = missing ? t.notFound : t.failed;
    return (
        <AuthLayout {...useAuthFrame()}>
            <Head title={title} />
            <AuthHeading
                icon={missing ? <CompassIcon aria-hidden /> : <CircleAlertIcon aria-hidden />}
                title={title}
                line={missing ? t.notFoundLine : t.failedLine}
            />
            <Reference />
        </AuthLayout>
    );
}
