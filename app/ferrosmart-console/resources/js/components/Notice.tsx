// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { Alert, AlertDescription } from '@ferrohealth/ui';
import { usePage } from '@inertiajs/react';

import { useConsoleMessages } from '@/lang';

/** The notice the server left for this page once, such as a refused choice. */
export function Notice() {
    const { notice } = usePage().props;
    const words = useConsoleMessages().notices;
    const text = notice ? words[notice] : undefined;
    return text ? (
        <Alert role="status">
            <AlertDescription>{text}</AlertDescription>
        </Alert>
    ) : null;
}
