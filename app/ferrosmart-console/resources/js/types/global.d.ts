// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

/** The props every page shares (`HandleInertiaRequests::share`). Optional: an error page may lack one. */
export type SharedProps = {
    locale: 'en' | 'nl';
    product: { version: string };
    site: { organisation: string; time_zone: string };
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
    | 'assurance'
    | 'refused'
    | 'server_error'
    | 'no_scope';

/** A masked identifier and its sealed value, which only a reveal opens (`views::picker::SealedIdentifier`). */
export type SealedIdentifier = { last: string; sealed: string };

/** A patient as the launch picker names them (`views::picker::PatientShown`). */
export type PatientShown = {
    /** The patient sealed to the challenge, which a step posts. */
    sealed: string;
    name: string | null;
    birthDate: string | null;
    sex: string | null;
    identifier: SealedIdentifier | null;
    created: string | null;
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
};

/** Why a step of the launch picker asks again (`views::picker::Problem`). */
export type PickerProblem =
    | 'refused'
    | 'unavailable'
    | 'purposeFirst'
    | 'emptySearch'
    | 'choosePatient'
    | 'chooseEncounter';

/** A patients search as the page shows it again (`views::picker::Searched`). */
export type Searched = { name: string | null; identifier: string | null; found: PatientShown[] | null };

/** Where a consent stands: the step drawn and what the earlier steps chose (`views::picker::Step`). */
export type ConsentStep =
    | { name: 'patient'; purpose: string | null; search: Searched | null; problem: PickerProblem | null }
    | {
          name: 'encounter';
          patient: PatientShown | null;
          purpose: string | null;
          encounters: EncounterShown[];
          problem: PickerProblem | null;
      }
    | { name: 'allow'; patient: PatientShown | null; encounter: string | null; purpose: string | null };

declare module '@inertiajs/core' {
    export interface InertiaConfig {
        sharedPageProps: SharedProps;
    }
}
