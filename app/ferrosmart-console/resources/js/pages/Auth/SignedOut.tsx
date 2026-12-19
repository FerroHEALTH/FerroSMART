// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AuthHeading, AuthLayout } from '@ferrohealth/ui';
import { Head, router } from '@inertiajs/react';
import { LogOutIcon } from 'lucide-react';
import { useEffect } from 'react';

import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';

/** The page a logout ends on. It clears the encrypted history, so no earlier page reads back. */
export default function SignedOut() {
    const t = useConsoleMessages().signedOut;
    useEffect(() => {
        router.clearHistory();
    }, []);
    return (
        <AuthLayout {...useAuthFrame()} hint={t.hint}>
            <Head title={t.title} />
            <AuthHeading icon={<LogOutIcon aria-hidden />} title={t.title} line={t.line} />
        </AuthLayout>
    );
}
