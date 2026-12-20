// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

/** One record of the trail (`views::audit::AuditEntry`). */
export type AuditEntry = {
    id: number;
    recordedAt: string;
    event: string;
    outcome: string;
    subject: string | null;
    clientId: string | null;
    clientName: string | null;
};

/** A page of the trail and how many records match (`handlers::audit::Trail`). */
export type Trail = { total: number; rows: AuditEntry[] };

/** The trail's filters and page (`handlers::audit::Filters`). */
export type Filters = {
    from: string | null;
    to: string | null;
    event: string | null;
    outcome: string | null;
    client: string | null;
    page: number;
    size: 25 | 50 | 100;
};

/** An app the App filter offers (`views::audit::AppChoice`). */
export type AppChoice = { clientId: string; clientName: string };

/** Where a record stands with the Audit Record Repository (`views::audit::Delivery`). */
export type Delivery = { state: 'kept' } | { state: 'sent'; at: string } | { state: 'refused'; at: string };

/** One event as its page shows it (`views::audit::AuditEventShown`). */
export type AuditEventShown = AuditEntry & {
    description: string | null;
    address: string | null;
    details: { name: string; value: string }[];
    delivery: Delivery;
};
