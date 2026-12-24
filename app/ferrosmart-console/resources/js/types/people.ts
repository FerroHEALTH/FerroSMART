// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import type { Party } from '@/types/launches';

/** A page of rows and how many match (`views::people::Shown`). */
export type Shown<T> = { total: number; rows: T[] };

/** One person (`views::people::PersonRow`). */
export type PersonRow = {
    sub: string;
    upstream: string | null;
    roles: string[];
    acr: string | null;
    grants: number;
    consents: number;
    authorizedAt: string | null;
};

/** One grant that holds live access (`views::people::GrantRow`). */
export type GrantRow = {
    grantId: string;
    sub: string;
    clientId: string;
    clientName: string | null;
    scope: string;
    dpop: boolean;
    access: string | null;
    issuedAt: string;
};

/** One live access token (`views::people::TokenRow`). */
export type TokenRow = {
    jti: string;
    sub: string;
    clientId: string;
    clientName: string | null;
    grantId: string | null;
    issuedAt: string;
    expiresAt: string;
};

/** One refresh token chain (`views::people::ChainRow`). */
export type ChainRow = {
    grantId: string;
    sub: string;
    clientId: string;
    clientName: string | null;
    access: string | null;
    usedAt: string | null;
    expiresAt: string;
    uses: number;
};

/** One session at an identity provider (`views::people::SessionRow`). */
export type SessionRow = {
    sub: string | null;
    upstream: string;
    acr: string | null;
    seenAt: string;
    endedAt: string | null;
    grants: number;
};

/** The Sessions and tokens page's views (`handlers::sessions::View`). */
export type SessionsView = 'grants' | 'access' | 'refresh' | 'provider';

/** How many rows each view holds (`handlers::sessions::Counts`). */
export type Counts = Record<SessionsView, number>;

/** One app with access, as the person sheet shows it (`views::people::AccessShown`). */
export type AccessShown = {
    grantId: string;
    app: Party;
    access: string | null;
    server: string;
    scopes: number;
    since: string;
    lastUsedAt: string | null;
};

/** One remembered consent (`views::people::ConsentShown`). */
export type ConsentShown = { app: Party; server: string; scopes: number; grantedAt: string };

/** What the person sheet shows (`views::people::PersonShown`). */
export type PersonShown = { access: AccessShown[]; consents: ConsentShown[] };

/** What a change of a person's access ended (`handlers::people::Ended`). */
export type Ended = { grants: number; sessions: number };
