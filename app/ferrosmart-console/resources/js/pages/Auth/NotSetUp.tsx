// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AuthHeading, AuthLayout, Button } from '@ferrohealth/ui';
import { Head } from '@inertiajs/react';
import { KeyRoundIcon } from 'lucide-react';

import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';
import { BOOK } from '@/lib/book';

/** The first page of a console whose configuration holds no operator sign-in. */
export default function NotSetUp() {
    const t = useConsoleMessages().notSetUp;
    return (
        <AuthLayout {...useAuthFrame()}>
            <Head title={t.title} />
            <AuthHeading icon={<KeyRoundIcon aria-hidden />} title={t.title} line={t.line} />
            <Button className="w-full" render={<a href={`${BOOK}operate/console.html#turn-on-the-sign-in`} />}>
                {t.guide}
            </Button>
        </AuthLayout>
    );
}
