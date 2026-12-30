// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

/** A role the console draws for (`views::operator::Role`): `user/admin` granted, or not. */
export type Role = 'admin' | 'person';

/** The signed-in operator (`views::operator::Operator`). */
export type Operator = { name: string | null; role: Role };

/** A product of the family the site runs beside FerroSMART (`config::Sibling`). */
export type Sibling = { id: string; name: string; url: string };

/** The person's choices (`preferences::Preferences`). */
export type Preferences = {
    language: 'en' | 'nl' | null;
    density: 'comfortable' | 'compact';
    dateFormat: 'medium' | 'iso' | 'short';
    timeZone: string | null;
    singleKeyShortcuts: boolean;
};

/** The props every page shares (`HandleInertiaRequests::share`). Optional: an error page may lack one. */
export type SharedProps = {
    locale: 'en' | 'nl';
    product: { version: string };
    site: { organisation: string; time_zone: string; products: Sibling[] };
    operator: Operator | null;
    session: { secondsLeft: number } | null;
    preferences: Preferences;
    notice: string | null;
    requestId: string | null;
    at: string;
    csrfToken: string | null;
};

/** An app as a page names it (`views::App`). */
export type App = {
    clientId: string;
    name: string;
    home: string | null;
    logo: string | null;
    policy: string | null;
    terms: string | null;
    registeredByAdmin: boolean;
};

/** An eIDAS level of assurance (`interaction::Level`). */
export type Level = 'low' | 'substantial' | 'high';

/** A fault FerroSMART names (`interaction::Fault`). */
export type Fault =
    | 'unknown_client'
    | 'unknown_redirect'
    | 'lapsed'
    | 'other_browser'
    | 'bad_request'
    | 'no_own_record'
    | 'record_refused'
    | 'assurance'
    | 'refused'
    | 'server_error'
    | 'no_scope';

/** A scope with its words and what it lets an app do (`views::ScopeShown`). */
export type Scope = { scope: string; words: string; operations: string[] };

/** A masked identifier and its sealed value, which only a reveal opens (`views::picker::SealedIdentifier`). */
export type SealedIdentifier = { last: string; sealed: string };

/** A patient as the launch picker names them (`views::picker::PatientShown`). */
export type PatientShown = {
    id: string;
    name: string | null;
    birthDate: string | null;
    sex: string | null;
    identifier: SealedIdentifier | null;
    created: string | null;
    inactive: boolean;
    /** Whether the record was merged into another, so it is no choice. */
    merged: boolean;
    /** The record to choose in place of a merged one; null when the person may not see it. */
    mergedInto: PatientShown | null;
};

/** An encounter as the launch picker names it (`views::picker::EncounterShown`). */
export type EncounterShown = { id: string; kind: string; start: string | null; status: string | null };

/** A purpose of use a resource server lists (`interaction::PurposeOfUse`). */
export type Purpose = { code: string; display: string };

/** What a consent needs chosen first (`views::picker::Picker`). */
export type Picker = {
    needsPatient: boolean;
    needsEncounter: boolean;
    purposes: Purpose[];
    purpose: Purpose | null;
    searchBy: ('name' | 'identifier')[];
    recent: PatientShown[];
    assigned: PatientShown[];
    /** Whether more patients are assigned to the person than `assigned` holds. */
    assignedMore: boolean;
    patient: string | null;
};

declare module '@inertiajs/core' {
    export interface InertiaConfig {
        sharedPageProps: SharedProps;
    }
}
