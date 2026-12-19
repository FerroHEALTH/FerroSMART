// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AuthHeading, AuthLayout } from '@ferrohealth/ui';
import { Head } from '@inertiajs/react';
import { TimerOffIcon } from 'lucide-react';

import { Reference } from '@/components/Reference';
import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';

/** The page of a challenge that is unknown, expired or used: the sign-in ended and nothing was shared. */
export default function Ended() {
    const t = useConsoleMessages().ended;
    return (
        <AuthLayout {...useAuthFrame()} hint={t.hint}>
            <Head title={t.title} />
            <AuthHeading icon={<TimerOffIcon aria-hidden />} title={t.title} line={t.line} />
            <Reference />
        </AuthLayout>
    );
}
