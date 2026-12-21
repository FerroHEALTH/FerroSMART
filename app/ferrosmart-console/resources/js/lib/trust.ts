// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

/** The days before a certificate ends at which a page names it. */
export const WARN_DAYS = 30;

/** Whole days from `now` until `iso`, at least zero. */
export function daysUntil(iso: string, now: string): number {
    return Math.max(0, Math.floor((Date.parse(iso) - Date.parse(now)) / 86_400_000));
}

/** Where a provider stands, from its documents: the worst first. */
export type Standing = 'failing' | 'stale' | 'expiring' | 'ok';

/** Where a provider with these documents stands at `now`. */
export function standing(
    provider: Readonly<{ ok: boolean; certificatesEnd: string | null; validUntil: string | null }>,
    now: string,
): Standing {
    if (!provider.ok) return 'failing';
    if (provider.validUntil && Date.parse(provider.validUntil) < Date.parse(now)) return 'stale';
    if (provider.certificatesEnd && daysUntil(provider.certificatesEnd, now) <= WARN_DAYS) return 'expiring';
    return 'ok';
}
