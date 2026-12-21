// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { StatusBadge, useFormat } from '@ferrohealth/ui';

import { useConsoleMessages } from '@/lang';
import type { ConsoleMessages } from '@/lang/en';
import { daysUntil, standing } from '@/lib/trust';
import type { DocumentShown, ProviderShown } from '@/types/trust';

/** Where a provider stands, as a badge: failing, out of date, expiring or reachable. */
export function ProviderBadge({ provider, now }: Readonly<{ provider: ProviderShown; now: string }>) {
    const { upstreams: u } = useConsoleMessages();
    const { duration } = useFormat();
    const state = standing(provider, now);
    if (state === 'failing') return <StatusBadge tone="bad">{u.failingState}</StatusBadge>;
    if (state === 'stale') return <StatusBadge tone="bad">{u.staleState}</StatusBadge>;
    if (state === 'expiring' && provider.certificatesEnd)
        return (
            <StatusBadge tone="warn">
                {u.expiresIn(duration(daysUntil(provider.certificatesEnd, now) * 86_400))}
            </StatusBadge>
        );
    return <StatusBadge tone="ok">{u.reachable}</StatusBadge>;
}

/** One document's last read in a line: when, whether it read, and when its certificate or list ends. */
export function documentLine(
    document: DocumentShown,
    u: ConsoleMessages['upstreams'],
    format: ReturnType<typeof useFormat>,
): string {
    const parts = [
        document.ok ? u.readOk(format.moment(document.readAt)) : u.readFailed(format.moment(document.readAt)),
    ];
    if (!document.ok && document.lastGoodReadAt) parts.push(u.lastGood(format.moment(document.lastGoodReadAt)));
    if (document.certificatesEnd) parts.push(u.expires(format.date(document.certificatesEnd)));
    if (document.validUntil) parts.push(`${u.validUntil} ${format.date(document.validUntil)}`);
    return parts.join(', ');
}
