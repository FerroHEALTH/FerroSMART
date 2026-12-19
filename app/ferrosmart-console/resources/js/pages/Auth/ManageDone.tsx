// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AuthHeading, AuthLayout } from '@ferrohealth/ui';
import { Head, router } from '@inertiajs/react';
import { CheckIcon } from 'lucide-react';
import { useEffect } from 'react';

import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';

/** The page a management visit ends on. It clears the encrypted history, so no earlier page reads back. */
export default function ManageDone() {
    const t = useConsoleMessages().manage;
    useEffect(() => {
        router.clearHistory();
    }, []);
    return (
        <AuthLayout {...useAuthFrame()}>
            <Head title={t.doneTitle} />
            <AuthHeading icon={<CheckIcon aria-hidden />} title={t.doneTitle} line={t.doneLine} />
        </AuthLayout>
    );
}
