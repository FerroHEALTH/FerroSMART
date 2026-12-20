// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AuthHeading, AuthLayout } from '@ferrohealth/ui';
import { Head } from '@inertiajs/react';
import { ShieldCheckIcon } from 'lucide-react';

import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';

/** The page a declined logout ends on: the person stays signed in. */
export default function Stayed() {
    const t = useConsoleMessages().stayed;
    return (
        <AuthLayout {...useAuthFrame()} hint={t.hint}>
            <Head title={t.title} />
            <AuthHeading icon={<ShieldCheckIcon aria-hidden />} title={t.title} line={t.line} />
        </AuthLayout>
    );
}
