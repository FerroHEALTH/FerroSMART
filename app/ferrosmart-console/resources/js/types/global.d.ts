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

declare module '@inertiajs/core' {
    export interface InertiaConfig {
        sharedPageProps: SharedProps;
    }
}
