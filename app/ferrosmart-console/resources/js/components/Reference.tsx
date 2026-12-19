// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { DefinitionList, useFormat } from '@ferrohealth/ui';
import { usePage } from '@inertiajs/react';

import { useConsoleMessages } from '@/lang';

/** The reference and the time a person gives the service desk; the time is the server's, so both renders agree. */
export function Reference() {
    const t = useConsoleMessages();
    const { requestId, at } = usePage().props;
    const format = useFormat();
    return (
        <DefinitionList
            items={[
                ...(requestId ? [{ id: 'reference', label: t.reference, value: <code>{requestId}</code> }] : []),
                { id: 'time', label: t.time, value: at ? format.moment(at) : null },
            ]}
        />
    );
}
