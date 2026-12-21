// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

/** What a launch record says happened (`views::launches::Step`). */
export type LaunchStep = 'launch-registered' | 'launch-redeemed' | 'launch-refused';

/** A client a row names (`views::launches::Party`). */
export type Party = { clientId: string; name: string | null };

/** One launch record (`views::launches::LaunchRow`). */
export type LaunchRow = {
    id: number;
    recordedAt: string;
    step: LaunchStep;
    ehr: Party | null;
    app: Party | null;
    resource: string | null;
    reason: string | null;
};

/** A page of launch records and how many match (`handlers::launches::Launches`). */
export type Launches = { total: number; rows: LaunchRow[] };
