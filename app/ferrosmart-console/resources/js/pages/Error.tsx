// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AuthHeading, AuthLayout, ForbiddenPage, NotFoundPage, UnavailablePage, useFormat } from '@ferrohealth/ui';
import { Head, router, usePage } from '@inertiajs/react';
import { CircleAlertIcon, CompassIcon } from 'lucide-react';
import type { ReactNode } from 'react';

import { Reference } from '@/components/Reference';
import { ConsoleLayout } from '@/layouts/ConsoleLayout';
import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';

type Failure = { status: number; message: string };

/** The page an operator meets in the console frame: 403, 404, or FerroSMART unavailable. */
function OperatorError({ error }: Readonly<{ error: Failure }>) {
    const t = useConsoleMessages().error;
    const { requestId, at } = usePage().props;
    const { moment } = useFormat();
    const common = { requestId: requestId ?? undefined, at: at ? moment(at) : undefined };
    let title: string;
    let page: ReactNode;
    if (error.status === 403 || error.status === 401) {
        title = t.forbidden;
        page = (
            <ForbiddenPage
                {...common}
                title={title}
                description={t.forbiddenLine}
                back={{ label: t.back, href: '/' }}
            />
        );
    } else if (error.status === 404) {
        title = t.notFound;
        page = (
            <NotFoundPage
                {...common}
                title={title}
                description={t.notFoundLine}
                links={[{ label: t.back, href: '/' }]}
            />
        );
    } else {
        title = t.unavailable;
        page = (
            <UnavailablePage
                {...common}
                code={error.status === 500 ? 500 : 503}
                title={title}
                description={t.unavailableLine}
                onRetry={() => router.reload()}
            />
        );
    }
    return (
        <ConsoleLayout crumbs={[{ title }]}>
            <Head title={title} />
            {page}
        </ConsoleLayout>
    );
}

/** The page every error renders: in the console frame for a signed-in operator, else in the sign-in frame. */
export default function Error({ error }: Readonly<{ error: Failure }>) {
    const t = useConsoleMessages().error;
    const { operator } = usePage().props;
    const frame = useAuthFrame();
    if (operator) return <OperatorError error={error} />;
    const missing = error.status === 404;
    const title = missing ? t.notFound : t.failed;
    return (
        <AuthLayout {...frame}>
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
