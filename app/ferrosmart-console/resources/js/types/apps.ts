// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

/** What an app is (`views::apps::Kind`). */
export type AppKind = 'ehrLauncher' | 'backendService' | 'firstParty' | 'public' | 'confidential';

/** Who registered an app. */
export type RegisteredBy = 'admin' | 'self';

/** One row of the Apps list (`views::apps::AppRow`). */
export type AppRow = {
    clientId: string;
    name: string;
    kind: AppKind;
    registeredBy: RegisteredBy;
    liveGrants: number;
    disabled: boolean;
};

/** A page of the list and how many apps are registered (`handlers::apps::Apps`). */
export type Apps = { total: number; rows: AppRow[] };

/** The list's page (`handlers::apps::Paging`). */
export type Paging = { page: number; size: 25 | 50 | 100 };

/** Where an app's public keys are (`views::apps::KeySet`). */
export type KeySet = { at: 'url'; url: string } | { at: 'registered'; keys: number } | { at: 'none' };

/** An app's page (`views::apps::AppShown`). */
export type AppShown = {
    clientId: string;
    name: string;
    kind: AppKind;
    registeredBy: RegisteredBy;
    liveGrants: number;
    remembered: number;
    disabledAt: string | null;
    authMethod: string;
    grantTypes: string[];
    keySet: KeySet;
    redirectUris: string[];
    launchUri: string | null;
    resources: string[];
    upstreams: string[];
    scopes: string[];
    pushed: boolean;
    dpop: boolean;
    mtls: boolean;
    usesSecret: boolean;
    registeredAt: string;
    changedAt: string;
};
