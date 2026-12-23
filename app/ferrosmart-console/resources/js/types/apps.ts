// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import type { ScopeRow } from '@/types/policy';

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

/** A page of the list, how many apps match and how many are registered (`handlers::apps::Apps`). */
export type Apps = { total: number; registered: number; rows: AppRow[] };

/** What the list is narrowed to (`views::apps::Narrowed`). */
export type Narrowed = {
    search: string | null;
    kind: AppKind | null;
    disabled: boolean | null;
    by: RegisteredBy | null;
};

/** One scope of an app's ceiling, with what FerroSMART's list says of it (`views::policy::CeilingRow`). */
export type CeilingRow = { scope: string; row: ScopeRow | null };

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
    postLogoutRedirectUris: string[];
    logoUri: string | null;
    policyUri: string | null;
    tosUri: string | null;
    resources: string[];
    upstreams: string[];
    scopes: string[];
    firstParty: boolean;
    pushed: boolean;
    dpop: boolean;
    mtls: boolean;
    usesSecret: boolean;
    registeredAt: string;
    changedAt: string;
};

/** What the operator registers (`views::registration::Shape`). */
export type RegistrationShape = 'confidential' | 'public' | 'backendService' | 'ehrLauncher';

/** How a confidential app authenticates (`views::registration::Authentication`). */
export type RegistrationAuthentication = 'private_key_jwt' | 'client_secret_basic';

/** A provider the form offers (`views::registration::Provider`). */
export type Provider = { name: string; label: string };

/** The form field a refusal names (`views::registration::Field`). */
export type RefusedField =
    | 'clientId'
    | 'redirectUris'
    | 'postLogoutRedirectUris'
    | 'launchUri'
    | 'jwksUri'
    | 'logoUri'
    | 'policyUri'
    | 'tosUri'
    | 'resources';

/** A refusal as the form shows it (`views::registration::Problem`). */
export type Problem = { error: string; description: string | null; field: RefusedField | null };

/** A saved registration (`views::registration::Saved`). */
export type Saved = { clientId: string; secret: string | null };

/** One public key of an app, never its key material (`views::apps::PublicKey`). */
export type PublicKey = { kid: string | null; kty: string; alg: string | null; use: string | null };

/** What the Keys view shows (`views::apps::KeysShown`). */
export type KeysShown = { state: 'listed'; keys: PublicKey[] } | { state: 'unreadable' };

/** One row of the Grants view (`views::apps::GrantRow`). */
export type GrantRow = {
    grantId: string;
    subject: string;
    access: 'offline' | 'online' | null;
    scopes: number;
    since: string;
};

/** A page of the Grants view and how many live grants the app holds (`handlers::apps::Grants`). */
export type Grants = { total: number; rows: GrantRow[] };
