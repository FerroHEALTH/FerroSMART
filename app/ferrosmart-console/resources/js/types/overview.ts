// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

/** A count over the last 24 hours and the same 24 hours a week before (`views::overview::Window`). */
export type Window = { last_24h: number; week_before: number };

/** The tokens issued over one period, a count per step (`views::overview::Series`). */
export type Series = { period: string; from: string | null; step_hours: number; counts: number[] };

/** `GET /admin/overview` as the page reads it (`views::overview::Overview`). */
export type Overview = {
    clients: { registered: number; disabled: number };
    people: number;
    grants: { live: number; offline: number };
    sign_ins: Window;
    tokens: Window;
    refused: Window;
    launches: { last_24h: number };
    issued: Series[];
};

/** An identity provider and the state of its documents (`views::overview::Provider`). */
export type Provider = {
    name: string;
    label: string;
    protocol: string;
    ok: boolean;
    certificates_end: string | null;
    valid_until: string | null;
};

/** A signing key and where it stands in its rotation (`views::overview::Key`). */
export type Key = { state: string; alg: string | null; kid: string | null };

/** A card read on its own: its items, or the status its read failed with (`views::overview::Part`). */
export type Part<T> = { state: 'read'; items: T[] } | { state: 'failed'; status: number };
