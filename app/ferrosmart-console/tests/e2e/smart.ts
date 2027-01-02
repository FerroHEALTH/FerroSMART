// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

// The FerroSMART the screens read, on loopback in CI only: its token endpoint answers the console's
// client, and its interaction API answers one invented challenge of each kind, named by the
// challenge's first word. Every decision sends the browser to `/returned`, and `GET /decided` answers the
// last decision's path and body, so a test reads what the console passed on. No specification governs
// the stub itself: our own test design; the documents follow `docs/architecture.md` 13.34. It is the
// operator's OpenID Provider too: `/authorize` answers at once with a code, and the code exchange
// answers a `user/admin` token and an ID Token, which the admin API reads of 13.27 accept.

import { generateKeyPairSync, sign } from 'node:crypto';
import { createServer } from 'node:http';

import { serves } from '../served/served.ts';

/** Where FerroSMART listens; the console's `[ferrosmart]` names the same address. */
const BASE = 'http://127.0.0.1:18080';

/** A record in use, as FerroSMART says it (FHIR R4 `Patient.active`, `Patient.link`). */
const inUse = { active: true, merged: false, merged_into: null };

const jordan = {
    id: 'pat-1',
    name: 'Jordan Sample',
    birth_date: '1958-03-12',
    gender: 'female',
    identifier: 'MRN-400-118',
    ...inUse,
};

/** The invented patients the picker's stub answers: two in use, one inactive and one merged into the first. */
const patients = [
    jordan,
    {
        id: 'pat-2',
        name: 'Robin Sample',
        birth_date: '1984-07-02',
        gender: 'male',
        identifier: 'MRN-400-562',
        ...inUse,
    },
    {
        id: 'pat-3',
        name: 'Alex Sampleton',
        birth_date: '2011-01-30',
        gender: 'female',
        identifier: 'MRN-401-007',
        ...inUse,
        active: false,
    },
    {
        id: 'pat-4',
        name: 'Jordan Sample-Test',
        birth_date: '1958-03-12',
        gender: 'female',
        identifier: 'MRN-399-871',
        active: true,
        merged: true,
        merged_into: jordan,
    },
];

/** The encounters of every invented patient. */
const encounters = [
    { id: 'enc-1', kind: 'Inpatient stay, Ward 4B', start: '2026-12-17T08:12:00Z', status: 'in-progress' },
    { id: 'enc-2', kind: 'Outpatient visit', start: '2026-11-02T10:30:00Z', status: 'finished' },
];

/** The 20 patients a search for `Many` shows, one with a name as long as real records have shown. */
const many = Array.from({ length: 20 }, (_, index) => ({
    id: `pat-many-${index}`,
    name:
        index === 1
            ? 'Wilhelmina Theodora van Voorbeeld-Verzonnen tot Nergenshuizen en Elders, also Mina Voorbeeld'
            : `Robin Many-${index + 1}`,
    birth_date: `19${40 + index}-05-${10 + index}`,
    gender: index % 2 === 0 ? 'female' : 'male',
    identifier: `MRN-500-${100 + index}`,
    ...inUse,
}));

const app = {
    client_id: 'ward-board',
    client_name: 'Ward Board',
    client_uri: null,
    logo_uri: null,
    policy_uri: null,
    tos_uri: null,
    registered_by: 'admin',
};

/** An app that registered itself (RFC 7591 §3), with a name as long as such an app may choose. */
const selfRegistered = {
    ...app,
    client_id: 'self-registered-app',
    client_name: 'Example Hospital Official Patient Portal and Appointments',
    client_uri: 'https://portal.example/about',
    policy_uri: 'https://portal.example/privacy',
    registered_by: 'self',
};

/** The challenge document each invented challenge answers, by its first word. */
const challenges: Record<string, object> = {
    login: {
        kind: 'login',
        client: app,
        upstreams: [
            { name: 'hospital', label: 'Hospital account', protocol: 'oidc' },
            { name: 'wallet', label: 'EUDI Wallet', protocol: 'openid4vp' },
            { name: 'region', label: 'Partner region login', protocol: 'saml' },
        ],
        login_hint: null,
        ui_locales: null,
        expires_at: 1_900_000_000,
        presentation: null,
    },
    logout: {
        kind: 'logout',
        client_id: 'ward-board',
        deployment: 'Example Hospital',
        person_known: true,
        returns_to_app: true,
        apps: [
            { client_id: 'ward-board', client_name: 'Ward Board', stops: true },
            { client_id: 'task-console', client_name: 'FerroTASK console', stops: true },
            { client_id: 'medication-review', client_name: 'Medication Review', stops: false },
        ],
        expires_at: 1_900_000_000,
    },
    consent: {
        kind: 'consent',
        consent: true,
        client: {
            ...app,
            client_uri: 'https://wardboard.example/about',
            policy_uri: 'https://wardboard.example/privacy',
            tos_uri: 'https://wardboard.example/terms',
        },
        person: { name: 'Sam Example' },
        aud: `${BASE}/fhir`,
        locale: 'en',
        scopes: [
            { scope: 'openid', fixed: true, words: 'Your name, from your hospital account', operations: [] },
            { scope: 'fhirUser', fixed: true, words: 'Your record as a care provider', operations: [] },
            { scope: 'online_access', fixed: true, words: 'Access while you are signed in', operations: [] },
            {
                scope: 'patient/Observation.rs',
                fixed: false,
                words: 'Patient · Measurements and test results',
                operations: ['Read', 'Search'],
            },
            {
                scope: 'patient/Condition.rs',
                fixed: false,
                words: 'Patient · Health problems and diagnoses',
                operations: ['Read', 'Search'],
            },
            {
                scope: 'patient/MedicationRequest.rs',
                fixed: false,
                words: 'Patient · Medicines',
                operations: ['Read', 'Search'],
            },
            {
                scope: 'patient/CarePlan.cru',
                fixed: false,
                words: 'Patient · Care plans',
                operations: ['Create', 'Read', 'Update'],
            },
        ],
        remembered: false,
        remembered_scopes: [],
        remember_allowed: true,
        fhir_user_unknown: false,
        own_record_merged: false,
        representative: false,
        prompt: [],
        consent_text: null,
        expires_at: 1_900_000_000,
        needs: [],
        patient: null,
        purpose: null,
        purposes: [],
        patients: null,
        search_by: [],
    },
    picker: {
        kind: 'consent',
        consent: false,
        basis: 'administrative',
        client: app,
        person: { name: 'Sam Example' },
        aud: `${BASE}/fhir`,
        locale: 'en',
        scopes: [
            { scope: 'openid', fixed: true, words: 'Your name, from your hospital account', operations: [] },
            { scope: 'launch/patient', fixed: true, words: 'The patient you choose', operations: [] },
            {
                scope: 'patient/Observation.rs',
                fixed: false,
                words: 'Patient · Measurements and test results',
                operations: ['Read', 'Search'],
            },
        ],
        remembered: false,
        remembered_scopes: [],
        remember_allowed: true,
        fhir_user_unknown: false,
        own_record_merged: false,
        representative: false,
        prompt: [],
        consent_text: null,
        expires_at: 1_900_000_000,
        needs: ['patient', 'encounter', 'purpose'],
        patient: null,
        purpose: null,
        purposes: [
            { code: 'TREAT', display: 'Treatment' },
            { code: 'ETREAT', display: 'Emergency treatment' },
            { code: 'COC', display: 'Care coordination' },
        ],
        patients: { recent: patients.slice(0, 3), assigned: patients.slice(1), assigned_more: true },
        search_by: ['name', 'identifier'],
    },
    ehrlaunch: {
        kind: 'consent',
        consent: true,
        basis: null,
        client: app,
        person: { name: 'Sam Example' },
        aud: `${BASE}/fhir`,
        locale: 'en',
        scopes: [
            { scope: 'openid', fixed: true, words: 'Who you are, by OpenID Connect', operations: [] },
            {
                scope: 'patient/Observation.rs?category=vital-signs',
                fixed: false,
                words: 'Patient · Measurements and test results (Observation), only where category is vital-signs',
                operations: ['Read', 'Search'],
            },
        ],
        remembered: false,
        remembered_scopes: [],
        remember_allowed: true,
        fhir_user_unknown: false,
        representative: false,
        prompt: [],
        consent_text: null,
        expires_at: 1_900_000_000,
        needs: ['encounter'],
        patient: 'pat-3',
        patient_details: {
            id: 'pat-3',
            name: null,
            birth_date: '2011-01-30',
            gender: 'female',
            identifier: null,
            ...inUse,
        },
        purpose: null,
        purposes: [],
        patients: null,
        search_by: [],
    },
    stepup: {
        kind: 'login',
        client: app,
        upstreams: [
            { name: 'strong', label: 'Hospital account with second step', protocol: 'oidc' },
            { name: 'wallet', label: 'EUDI Wallet', protocol: 'openid4vp' },
        ],
        login_hint: null,
        ui_locales: null,
        expires_at: 1_900_000_000,
        presentation: null,
        step_up: { reached: 'low', needed: 'substantial' },
    },
    manage: {
        kind: 'manage',
        person: { name: 'Sam Example', sub: 'synthetic-subject-4f1c9a' },
        locale: 'en',
        apps: [
            {
                client_id: 'ward-board',
                client_name: 'Ward Board',
                remembered: false,
                servers: [
                    {
                        aud: `${BASE}/fhir`,
                        scopes: [
                            { scope: 'openid', fixed: true, words: 'Your name and identity', operations: [] },
                            {
                                scope: 'user/Observation.rs',
                                fixed: false,
                                words: 'Observations',
                                operations: ['read', 'search'],
                            },
                            {
                                scope: 'user/Patient.rs',
                                fixed: false,
                                words: 'Patient details',
                                operations: ['read', 'search'],
                            },
                        ],
                    },
                ],
                access: 'online',
                organisation: true,
                first_party: false,
            },
            {
                client_id: 'med-review',
                client_name: 'Medication Review',
                remembered: true,
                servers: [
                    {
                        aud: `${BASE}/fhir`,
                        scopes: [
                            {
                                scope: 'user/MedicationRequest.rs',
                                fixed: false,
                                words: 'Medication orders',
                                operations: ['read', 'search'],
                            },
                        ],
                    },
                    {
                        aud: `${BASE}/openehr`,
                        scopes: [
                            {
                                scope: 'user/MedicationRequest.cruds',
                                fixed: false,
                                words: 'Medication orders',
                                operations: ['create', 'read', 'update', 'delete', 'search'],
                            },
                        ],
                    },
                ],
                access: 'offline',
                organisation: false,
                first_party: false,
            },
            {
                client_id: 'growth-charts',
                client_name: 'Growth Charts',
                remembered: true,
                servers: [
                    {
                        aud: `${BASE}/fhir`,
                        scopes: [
                            { scope: 'user/Observation.rs', fixed: false, words: 'Observations', operations: ['read'] },
                        ],
                    },
                ],
                access: null,
                organisation: false,
                first_party: false,
            },
            {
                client_id: 'one-visit',
                client_name: 'Regional Discharge Summary Viewer for Referring Practices',
                remembered: false,
                servers: [
                    {
                        aud: `${BASE}/fhir`,
                        scopes: [
                            {
                                scope: 'user/*.rs',
                                fixed: false,
                                words: 'User · Every kind of data this server holds, now or later',
                                operations: ['read', 'search'],
                            },
                        ],
                    },
                ],
                access: null,
                organisation: false,
                first_party: false,
            },
        ],
        recent_patients: 6,
        access_token_lifetime: 300,
        expires_at: 1_900_000_000,
    },
    wallet: {
        kind: 'login',
        client: app,
        upstreams: [{ name: 'wallet', label: 'EUDI Wallet', protocol: 'openid4vp' }],
        login_hint: null,
        ui_locales: null,
        expires_at: 1_900_000_000,
        presentation: {
            upstream: 'wallet',
            state: 'waiting',
            link: 'eu-eaap://?client_id=x509_hash%3Asynthetic&request_uri=https%3A%2F%2Fsmart.example.org%2Fwallet%2Frequest%2Fsynthetic',
            page: `${BASE}/wallet`,
            claims: ['family_name', 'given_name', 'birthdate', 'personal_administrative_number', 'issuing_country'],
        },
        step_up: null,
    },
    presented: {
        kind: 'login',
        client: app,
        upstreams: [{ name: 'wallet', label: 'EUDI Wallet', protocol: 'openid4vp' }],
        login_hint: null,
        ui_locales: null,
        expires_at: 1_900_000_000,
        presentation: { upstream: 'wallet', state: 'presented', link: null, page: null, claims: [] },
        step_up: null,
    },
    noscope: {
        kind: 'error',
        error: 'no_scope',
        client: app,
        roles: ['ward-nurse', 'clinician'],
        redirect_to: `${BASE}/returned?error=access_denied`,
        expires_at: 1_900_000_000,
    },
    redirect: {
        kind: 'error',
        error: 'unknown_redirect',
        client: app,
        roles: [],
        redirect_to: null,
        expires_at: 1_900_000_000,
    },
};

challenges.notallowed = { ...challenges.noscope, roles: [] };
challenges.selflogin = { ...challenges.login, client: selfRegistered };
// NOTE: docs/architecture.md 13.6 item 14, no remembered consent for an app that registered itself.
challenges.selfconsent = { ...challenges.consent, client: selfRegistered, remember_allowed: false };
// NOTE: docs/architecture.md 13.6 item 4, a patient's own record that was merged into another.
challenges.mergedrecord = { ...challenges.consent, own_record_merged: true };
challenges.selfpicker = { ...challenges.picker, client: selfRegistered, consent: true, remember_allowed: false };

/** An openEHR record as FerroSMART lists it: a number, its EHR and since when, and no name. */
const records = [
    { id: 'SYNTHETIC-700-341', since: '2019-05-14T09:00:00Z' },
    { id: 'SYNTHETIC-700-872', since: '2021-11-02T09:00:00Z' },
].map(({ id, since }) => ({
    id,
    name: null,
    birth_date: null,
    gender: null,
    identifier: id,
    time_created: since,
    ...inUse,
}));
// NOTE: docs/architecture.md 13.6 item 16, a person who opens records on the record server's word.
challenges.represent = {
    ...challenges.consent,
    person: { name: 'Sam Example' },
    representative: true,
    remember_allowed: false,
    needs: ['patient'],
    patients: { recent: records, assigned: [], assigned_more: false },
    search_by: ['identifier'],
};
// NOTE: docs/architecture.md 13.6 item 4, an openEHR server that asks why a record is opened.
challenges.openehr = {
    ...challenges.picker,
    needs: ['patient', 'purpose'],
    patients: { recent: [], assigned: [], assigned_more: false },
    search_by: ['identifier'],
};
challenges.openehrnl = { ...challenges.openehr, locale: 'nl' };
challenges.paired = { ...challenges.openehr, search_by: ['name', 'identifier'] };
challenges.representnl = { ...challenges.represent, locale: 'nl' };
challenges.representlaunch = {
    ...challenges.consent,
    representative: true,
    remember_allowed: false,
};
challenges.recordrefused = { ...challenges.redirect, error: 'record_refused' };

/** The last decision the console passed on: its path and its JSON body. */
let decided: { path: string; body: unknown } | null = null;

function json(response: import('node:http').ServerResponse, status: number, body: object) {
    response.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    response.end(JSON.stringify(body));
}

/** FerroSMART's key for the operator's ID Tokens, made when the stub starts (ES256). */
const signing = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const jwk = { ...signing.publicKey.export({ format: 'jwk' }), kid: 'stub-1', use: 'sig', alg: 'ES256' };

/** Now plus `days`, as an ISO instant. */
function inDays(days: number): string {
    return new Date(Date.now() + days * 86_400_000).toISOString();
}

/** A synthetic base64url value of `length` characters, the same every run. */
function filler(seed: string, length: number): string {
    return seed.repeat(Math.ceil(length / seed.length)).slice(0, length);
}

/** The token signing ring the admin API lists: each key's public half and where it stands. */
const ring = [
    {
        state: 'active',
        jwk: { kty: 'RSA', use: 'sig', alg: 'RS256', kid: '9pLdx4Qe2mTsZa2W', n: filler('u1Qex9Kw', 512), e: 'AQAB' },
        published_at: inDays(-40),
        active_at: inDays(-37),
        signs_until: inDays(50),
    },
    {
        state: 'next',
        jwk: { kty: 'RSA', use: 'sig', alg: 'RS256', kid: 'vB7nK2cYp0hRUe4M', n: filler('q7HcL2tA', 512), e: 'AQAB' },
        published_at: inDays(-11),
        signs_from: inDays(50),
    },
    {
        state: 'active',
        jwk: { kty: 'AKP', use: 'sig', alg: 'ML-DSA-65', kid: 'Tm0sW8vNa3fJKk1J', pub: filler('Zr4dmB0Q', 64) },
        published_at: inDays(-40),
        active_at: inDays(-37),
        signs_until: inDays(50),
    },
    {
        state: 'next',
        jwk: { kty: 'AKP', use: 'sig', alg: 'ML-DSA-65', kid: 'Rx8eG5uLd9yQPo6C', pub: filler('kP2wVn7S', 64) },
        published_at: inDays(-11),
        signs_from: inDays(50),
    },
    { state: 'active', jwk, published_at: inDays(-40), active_at: inDays(-37) },
];

/** The operator's access token the stub issues at the sign-in, and the admin API's only key. */
const OPERATOR = 'synthetic-operator-token';

/** The operators a sign-in can be of: the usual one, or one FerroSMART answers in another way. */
const OPERATORS = {
    usual: OPERATOR,
    empty: 'synthetic-operator-of-an-empty-server',
    refused: 'synthetic-operator-without-the-scope',
    silent: 'synthetic-operator-of-a-silent-server',
};

/** The operator the next sign-in is of, which `POST /next?operator=` names. */
let nextOperator: keyof typeof OPERATORS = 'usual';

/** The nonce of the last authorization request, which the next ID Token carries. */
let nonce = '';

/** An ES256 compact JWS of `claims` (RFC 7515 §3.1, RFC 7518 §3.4). */
function signed(claims: object): string {
    const part = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
    const input = `${part({ alg: 'ES256', kid: 'stub-1', typ: 'JWT' })}.${part(claims)}`;
    const signature = sign('sha256', Buffer.from(input), { key: signing.privateKey, dsaEncoding: 'ieee-p1363' });
    return `${input}.${signature.toString('base64url')}`;
}

/** The counts of one period of the issued-tokens chart: a day's curve, invented and the same every run. */
function counts(points: number, perDay: number, size: number): number[] {
    return Array.from({ length: points }, (_, index) =>
        Math.round(
            size * (1.4 + Math.sin(((index % perDay) / perDay) * 2 * Math.PI - Math.PI / 2) + (index % 3) * 0.1),
        ),
    );
}

/** The start of a period of `points` steps of `hours` that ends now. */
function from(points: number, hours: number): string {
    return new Date(Date.now() - (points - 1) * hours * 3_600_000).toISOString();
}

/** The audit trail's newest records, invented, a few minutes apart before now. */
const auditEvents = [
    ['token', '0', 'synthetic-subject-sam', 'ward-board', 'Ward Board'],
    ['consent-remembered', '0', 'synthetic-subject-sam', 'ward-board', 'Ward Board'],
    ['login', '0', 'synthetic-subject-sam', 'ward-board', 'Ward Board'],
    ['grant-revoked', '0', 'synthetic-subject-admin', 'admin', 'Administrator'],
    ['token', '4', null, 'growth-curves', 'Growth Curves'],
    ['client-updated', '0', 'synthetic-subject-admin', 'admin', 'Administrator'],
    ['login', '4', 'synthetic-subject-drew', 'ward-board', 'Ward Board'],
].map(([event, outcome, subject, clientId, clientName], index) => ({
    id: 5521 - index,
    recorded_at: new Date(Date.now() - (index + 1) * 47_000).toISOString(),
    event,
    outcome,
    ...(subject ? { subject } : {}),
    client_id: clientId,
    client_name: clientName,
}));

/** The EHR launches' records, invented, newest first, a few seconds to minutes apart before now. */
const launchEvents = (
    [
        ['launch-redeemed', 'acme-ehr', 'ward-board', 14, null],
        ['launch-registered', 'acme-ehr', 'ward-board', 18, null],
        ['launch-redeemed', 'acme-ehr', 'medication-review', 40, null],
        ['launch-registered', 'acme-ehr', 'medication-review', 46, null],
        ['launch-registered', 'acme-ehr', 'growth-curves', 101, null],
        [
            'launch-refused',
            null,
            'ward-board',
            245,
            'the launch is unknown, used, lapsed or for another app or resource server',
        ],
        ['launch-redeemed', 'acme-ehr', 'ward-board', 382, null],
        ['launch-registered', 'acme-ehr', 'ward-board', 390, null],
    ] as const
).map(([event, ehr, app, seconds, reason], index) => ({
    id: 6120 - index,
    recorded_at: new Date(Date.now() - seconds * 1000).toISOString(),
    event,
    outcome: event === 'launch-refused' ? '4' : '0',
    client_id: event === 'launch-redeemed' || !ehr ? app : ehr,
    details: [
        ...(reason
            ? [
                  { name: 'error', value: 'invalid_request' },
                  { name: 'reason', value: reason },
              ]
            : []),
        ...(ehr ? [{ name: 'ehr', value: ehr }] : []),
        { name: 'app', value: app },
        ...(reason ? [] : [{ name: 'resource', value: 'https://fhir.example.org' }]),
        ...(event === 'launch-redeemed' ? [{ name: 'form', value: 'registered' }] : []),
    ],
}));

/** Ward Board's 96 live grants, newest first, invented: people a few hours apart, a few with offline access. */
const wardGrants = Array.from({ length: 96 }, (_, index) => ({
    grant_id: `G-${(0x81f2 - index * 23).toString(16).toUpperCase()}`,
    sub: `synthetic-subject-${['sam', 'robin', 'casey', 'alex', 'morgan', 'drew'][index % 6]}-${index}`,
    client_id: 'ward-board',
    aud: 'https://fhir.example.org',
    scope: ['openid fhirUser launch user/Observation.rs', 'openid launch user/Observation.rs'][index % 2],
    basis: 'page',
    ...(index % 5 === 3 ? { access: 'offline' } : { access: 'online' }),
    issued_at: new Date(Date.now() - (index + 1) * 2_700_000).toISOString(),
}));

/** A moment `minutes` before now. */
const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();

/** A moment `minutes` after now. */
const ahead = (minutes: number) => new Date(Date.now() + minutes * 60_000).toISOString();

/** The people FerroSMART holds, invented: pairwise subjects, providers, roles and counts. */
const people = (
    [
        ['u7Q2kXmN4c0pR8sVwz1eLtA5yHbJ3gDfK9oUiE6', 'Hospital account', ['ward-nurse'], 'substantial', 3, 2, 10],
        ['b81LqZ0wRtY4nM2kXs7pV9cJ5dHgA3fE1uQ6oI8', 'Hospital account', ['clinician', 'prescriber'], 'high', 5, 3, 22],
        ['Kp3vN7cYe2wQ9mR5tL1xZ8bF4gJ6hD0sA2uE7oI', 'Hospital account', ['clinician'], 'substantial', 2, 1, 64],
        ['Wz5tH1mQa9eR3kL7nX2cV8bJ4gF6dS0pA1uY5oI', 'EUDI Wallet', ['patient'], 'high', 1, 1, 185],
        ['Fd9oR2sLx4wQ8mN6tK1zV3bJ7gH5cA0pE2uY9iO', 'Partner region login', ['partner-gp'], 'substantial', 1, 0, 1300],
        ['Qa6eJ3uVb7wR1mK9tL5xN2cF8gH4dS0pZ3oY6iE', 'Hospital account', ['ward-nurse'], 'substantial', 0, 2, 2900],
        ['Hn2wX8pKd1qR6mL4tV9zN3cJ7gF5bS0aE2uY8oI', 'Hospital account', ['clinician'], 'substantial', 0, 0, 7300],
        ['Ls4yT6gMc3wQ1mR8nK5xV2bJ9hF7dA0pE4uZ6oI', 'Partner region login', ['partner-gp'], 'low', 0, 0, 13000],
    ] as const
).map(([sub, upstream, roles, acr, grants, consents, minutes]) => ({
    sub,
    upstream,
    roles,
    acr,
    grants,
    consents,
    authorized_at: ago(minutes),
}));

/** The subject of the `index`th invented person. */
const person = (index: number) => people[index]?.sub ?? '';

/** The grants that hold live access, invented, newest first. */
const liveGrants = (
    [
        ['G-81F2', 0, 'ward-board', 'Ward Board', 'online', true, 10],
        ['G-81E9', 1, 'medication-review', 'Medication Review', 'offline', true, 27],
        ['G-81D0', 2, 'ward-board', 'Ward Board', 'online', true, 112],
        ['G-81C4', 3, 'growth-curves', 'Growth Curves', 'online', false, 185],
        ['G-8190', 5, 'task-console', 'FerroTASK console', 'online', false, 365],
        ['G-8172', 4, 'ward-board', 'Ward Board', 'online', true, 1300],
        ['G-7F31', 1, 'task-console', 'FerroTASK console', 'offline', false, 25_000],
        ['G-7E08', 0, 'medication-review', 'Medication Review', 'offline', true, 25_100],
    ] as const
).map(([grant_id, who, client_id, client_name, access, dpop, minutes]) => ({
    grant_id,
    sub: person(who),
    client_id,
    client_name,
    scope: 'openid fhirUser launch user/Observation.rs',
    dpop,
    access,
    issued_at: ago(minutes),
}));

/** The live access tokens, invented, newest first. */
const accessTokens = liveGrants.slice(0, 7).map((grant, index) => ({
    jti: `AT-${(0x9f21 - index * 5).toString(16).toUpperCase()}`,
    sub: grant.sub,
    client_id: grant.client_id,
    client_name: grant.client_name,
    grant_id: grant.grant_id,
    issued_at: ago(index * 6 + 1),
    expires_at: ahead(59 - index * 6),
}));

/** The refresh token chains, invented. */
const refreshChains = liveGrants
    .filter((grant) => grant.access !== null)
    .slice(0, 7)
    .map((grant, index) => ({
        grant_id: grant.grant_id,
        sub: grant.sub,
        client_id: grant.client_id,
        client_name: grant.client_name,
        access: grant.access,
        used_at: ago(index * 4 + 1),
        expires_at: grant.access === 'offline' ? ahead(120_000 + index * 1_000) : ahead(480),
        uses: [6, 41, 4, 9, 120, 88, 12][index] ?? 1,
    }));

/** The sessions at the identity providers, invented, the one seen last first. */
const providerSessions = (
    [
        [0, 'Hospital account', 'substantial', 1, 3, null],
        [2, 'Hospital account', 'substantial', 2, 1, null],
        [3, 'EUDI Wallet', 'high', 6, 1, null],
        [5, 'Hospital account', 'substantial', 10, 1, null],
        [null, 'Partner region login', 'low', 12, 0, 12],
        [4, 'Hospital account', 'substantial', 1300, 0, 1290],
    ] as const
).map(([who, upstream, acr, minutes, grants, ended]) => ({
    ...(who === null ? {} : { sub: person(who) }),
    upstream,
    acr,
    seen_at: ago(minutes),
    grants,
    ...(ended === null ? {} : { ended_at: ago(ended) }),
}));

/** A person's grants and remembered consents, as `GET /admin/subjects/{sub}/grants` writes them. */
const subjectGrants = (sub: string) => ({
    subject: sub,
    grants: liveGrants
        .filter((grant) => grant.sub === sub)
        .map((grant) => ({
            grant_id: grant.grant_id,
            sub,
            client_id: grant.client_id,
            aud: 'https://fhir.example.org',
            scope: grant.scope,
            issued_at: grant.issued_at,
            access: grant.access,
        })),
    consents: [
        {
            client_id: 'medication-review',
            aud: 'https://fhir.example.org',
            scope: 'openid launch user/MedicationRequest.rs',
            granted_at: ago(25_100),
        },
        {
            client_id: 'task-console',
            aud: 'https://fhir.example.org',
            scope: 'openid fhirUser',
            granted_at: ago(53_000),
        },
    ],
});

/** One record of the trail with its AuditEvent, as `GET /admin/audit/{id}` writes it. */
function auditRecord(id: string): object | null {
    const entry = auditEvents.find((event) => String(event.id) === id);
    if (!entry) return null;
    return {
        ...entry,
        delivered_at: new Date(Date.parse(entry.recorded_at) + 1000).toISOString(),
        document: {
            resourceType: 'AuditEvent',
            agent: [{ requestor: true, network: { address: '192.0.2.17', type: '2' } }],
            entity: [
                {
                    detail: [
                        { type: 'grant', valueString: 'G-8172' },
                        { type: 'scope', valueString: 'openid fhirUser launch user/Observation.rs' },
                    ],
                },
            ],
        },
    };
}

/** One registered app of the stub: what sets it apart from the rest. */
type Registered = {
    id: string;
    name: string;
    method: string;
    scope: string;
    grants: string[];
    by: 'admin' | 'self';
    live: number;
    disabled?: boolean;
    firstParty?: boolean;
};

/** An app as `GET /admin/clients` writes it, with `ward-board` registered in full. */
function registered(app: Registered): object {
    const full = app.id === 'ward-board';
    return {
        client_id: app.id,
        client_name: app.name,
        token_endpoint_auth_method: app.method,
        ...(app.method === 'private_key_jwt' ? { jwks_uri: `https://${app.id}.example.org/jwks.json` } : {}),
        redirect_uris: app.grants.includes('authorization_code')
            ? [`https://${app.id}.example.org/callback`, ...(app.by === 'self' ? ['com.example.app:/callback'] : [])]
            : [],
        post_logout_redirect_uris: [],
        ...(full ? { launch_uri: 'https://ward-board.example.org/launch' } : {}),
        upstreams: full ? ['hospital', 'wallet'] : [],
        resources: full ? ['https://fhir.example.org', 'https://openehr.example.org'] : [],
        scope: app.scope,
        grant_types: app.grants,
        first_party: app.firstParty === true,
        require_pushed_authorization_requests: full,
        dpop_bound_access_tokens: full,
        tls_client_certificate_bound_access_tokens: false,
        id_token_signed_response_alg: 'RS256',
        registered_by: app.by,
        ...(app.disabled ? { disabled_at: '2026-11-09T10:00:00Z' } : {}),
        live_grants: app.live,
        registered_at: '2026-10-03T09:00:00Z',
        changed_at: '2026-12-02T09:00:00Z',
    };
}

const code = ['authorization_code'];
const backend = ['client_credentials'];

/** The registry, invented. */
const registry = [
    {
        id: 'ward-board',
        name: 'Ward Board',
        method: 'private_key_jwt',
        scope: 'openid fhirUser launch online_access user/Observation.rs user/Condition.rs user/CarePlan.cruds',
        grants: ['authorization_code', 'refresh_token'],
        by: 'admin',
        live: 96,
    },
    {
        id: 'medication-review',
        name: 'Medication Review',
        method: 'private_key_jwt',
        scope: 'openid launch user/MedicationRequest.rs',
        grants: code,
        by: 'admin',
        live: 58,
    },
    {
        id: 'ferrotask-console',
        name: 'FerroTASK console',
        method: 'private_key_jwt',
        scope: 'openid fhirUser',
        grants: code,
        by: 'admin',
        live: 41,
        firstParty: true,
    },
    {
        id: 'acme-ehr',
        name: 'Acme EHR',
        method: 'private_key_jwt',
        scope: 'system/launch.c',
        grants: backend,
        by: 'admin',
        live: 0,
    },
    {
        id: 'growth-curves',
        name: 'Growth Curves, an app for the growth of children by Example Hospital Official Patient Portal',
        method: 'none',
        scope: 'openid launch/patient patient/Observation.rs',
        grants: code,
        by: 'self',
        live: 22,
    },
    {
        id: 'quality-batch',
        name: 'Nightly quality report',
        method: 'client_secret_basic',
        scope: 'system/Observation.rs',
        grants: backend,
        by: 'admin',
        live: 0,
    },
    {
        id: 'diet-planner',
        name: 'Diet Planner',
        method: 'none',
        scope: 'openid launch/patient patient/NutritionOrder.rs',
        grants: code,
        by: 'self',
        live: 0,
        disabled: true,
    },
    {
        id: 'admin',
        name: 'Administrator',
        method: 'private_key_jwt',
        scope: 'system/admin',
        grants: backend,
        by: 'admin',
        live: 0,
    },
].map((app) => registered(app as Registered));

/** The admin API's answers the overview reads (`docs/architecture.md` 13.27), invented. */
/** The scopes of the stub, each with its words, invented: [scope, words, operations, roles, apps, live grants]. */
const policyScopes: [string, string, string[], string[], string[], number][] = [
    ['openid', 'Who you are', [], [], ['ward-board', 'task-console', 'medication-review'], 1842],
    ['fhirUser', 'Your role as a care provider', [], [], ['ward-board', 'task-console'], 1630],
    ['launch', 'The patient open in your EHR', [], [], ['ward-board'], 1204],
    ['offline_access', 'Keep access after you sign out', [], [], ['ward-board', 'medication-review'], 58],
    [
        'user/Observation.rs',
        'Measurements and test results',
        ['Read', 'Search'],
        ['clinician', 'ward-nurse'],
        ['ward-board'],
        240,
    ],
    ['user/Condition.rs', 'Health problems and diagnoses', ['Read', 'Search'], ['clinician'], ['ward-board'], 198],
    [
        'user/MedicationRequest.cruds',
        'Prescriptions',
        ['Create', 'Read', 'Change', 'Delete', 'Search'],
        ['prescriber'],
        ['medication-review'],
        41,
    ],
    [
        'user/CarePlan.cruds',
        'Care plans',
        ['Create', 'Read', 'Change', 'Delete', 'Search'],
        ['clinician', 'ward-nurse'],
        ['ward-board'],
        96,
    ],
    ['patient/*.rs', 'All of your own record', ['Read', 'Search'], [], ['ward-board'], 12],
];

/** The roles of the stub, invented. */
const policyRoles = [
    {
        role: 'clinician',
        scopes: ['user/Observation.rs', 'user/Condition.rs', 'user/CarePlan.cruds', 'offline_access'],
        people: 412,
    },
    { role: 'ward-nurse', scopes: ['user/Observation.rs', 'user/CarePlan.cruds'], people: 688 },
    { role: 'prescriber', scopes: ['user/MedicationRequest.cruds'], people: 157 },
];

/** A scope of the stub in the words the consent page shows. */
function policyWords([scope, words, operations]: (typeof policyScopes)[number]) {
    const fixed = ['openid', 'fhirUser', 'launch', 'offline_access'].includes(scope);
    return { scope, fixed, words, operations };
}

const admin: Record<string, () => object> = {
    scopes: () => ({
        locales: ['en', 'nl'],
        locale: 'en',
        scopes: policyScopes.map((row) => ({ ...policyWords(row), roles: row[3], clients: row[4], grants: row[5] })),
    }),
    roles: () => ({
        roles: policyRoles,
        upstreams: [
            {
                name: 'hospital',
                label: 'Hospital account',
                role_claims: ['realm_access.roles'],
                fhir_user_claim: 'fhir_user',
            },
            { name: 'partner', label: 'Partner region login', role_claims: ['roles'], fhir_user_claim: null },
            { name: 'wallet', label: 'EUDI Wallet', role_claims: [], fhir_user_claim: null },
        ],
    }),
    settings: () => ({
        settings: [
            { key: 'ferrosmart.name', value: 'Acme Hospital', source: 'file' },
            { key: 'ferrosmart.issuer', value: 'https://smart.acme.example', source: 'file' },
            { key: 'ferrosmart.assurance_minimum', value: 'substantial', source: 'default' },
            { key: 'ferrosmart.require_pushed_authorization_requests', value: false, source: 'default' },
            { key: 'ferrosmart.access_token_lifetime', value: 300, source: 'default' },
            { key: 'ferrosmart.online_idle', value: 28_800, source: 'file' },
            { key: 'ferrosmart.refresh_idle', value: 2_592_000, source: 'default' },
            { key: 'ferrosmart.role_access_lifetime', value: 43_200, source: 'default' },
            { key: 'ferrosmart.picker.recent_retention', value: 7_776_000, source: 'default' },
            { key: 'ferrosmart.registration.open', value: false, source: 'default' },
            { key: 'ferrosmart.registration.scope', value: [], source: 'default' },
            {
                key: 'ferrosmart.branding.consent_text',
                value: "We log every access in your record's audit trail.",
                source: 'file',
            },
            { key: 'ferrosmart.branding.smart_style_url', value: '', source: 'default' },
            {
                key: 'ferrosmart.interaction.url',
                value: 'https://console.acme.example/interaction',
                source: 'environment',
            },
            { key: 'ferrosmart.interaction.client_id', value: 'ferrosmart-console', source: 'environment' },
            { key: 'ferrosmart.audit.feed.url', value: 'https://audit.acme.example/fhir/AuditEvent', source: 'file' },
        ],
    }),
    overview: () => ({
        clients: { registered: 24, disabled: 1 },
        people: 1284,
        grants: { live: 312, offline: 58 },
        sign_ins: { last_24h: 1842, week_before: 1738 },
        tokens: { last_24h: 48210, week_before: 47264 },
        refused: { last_24h: 27, week_before: 39 },
        launches: { last_24h: 96 },
        issued: [
            { period: '24h', from: from(24, 1), step_hours: 1, counts: counts(24, 24, 1400) },
            { period: '7d', from: from(42, 4), step_hours: 4, counts: counts(42, 6, 5600) },
            { period: '30d', from: from(30, 24), step_hours: 24, counts: counts(30, 7, 33000) },
        ],
    }),
    upstreams: () => ({
        upstreams: [
            {
                name: 'hospital',
                label: 'Hospital account',
                protocol: 'oidc',
                issuer: 'https://login.example.org/realms/staff',
                clients: ['ward-board', 'med-chart', 'lab-viewer', 'quality-batch'],
                documents: [
                    { document: 'openid_configuration', read_at: new Date().toISOString(), ok: true },
                    { document: 'jwks', read_at: new Date().toISOString(), ok: true, certificates_expire_at: [] },
                ],
            },
            {
                name: 'partner',
                label: 'Partner region login',
                protocol: 'saml',
                issuer: 'https://idp.region.example.org/saml',
                clients: ['ward-board'],
                documents: [
                    {
                        document: 'saml_metadata',
                        read_at: inDays(-0.3),
                        ok: true,
                        last_good_read_at: inDays(-0.3),
                        valid_until: inDays(20),
                        certificates_expire_at: [inDays(12.5)],
                    },
                ],
            },
            {
                name: 'wallet',
                label: 'EUDI Wallet',
                protocol: 'openid4vp',
                issuer: 'https://smart.example.org',
                clients: ['med-chart'],
                documents: [
                    {
                        document: 'pid_providers_list',
                        read_at: inDays(-0.05),
                        ok: true,
                        valid_until: inDays(60),
                    },
                ],
            },
        ],
    }),
    clients: () => ({ clients: registry }),
    people: () => ({ total: 1284, people }),
    grants: () => ({ total: 312, grants: liveGrants }),
    'access-tokens': () => ({ total: 2940, tokens: accessTokens }),
    'refresh-tokens': () => ({ total: 371, chains: refreshChains }),
    sessions: () => ({ total: 204, sessions: providerSessions }),
    audit: () => ({ total: 48920, events: auditEvents }),
    keys: () => ({ rotation_period: 7_776_000, retirement: 3960, keys: ring }),
};

/** Answers the operator's sign-in and the admin API, or says the request is none of them. */
function operator(
    request: import('node:http').IncomingMessage,
    response: import('node:http').ServerResponse,
    url: URL,
): boolean {
    if (request.method === 'GET' && url.pathname === '/.well-known/oauth-authorization-server') {
        json(response, 200, {
            issuer: BASE,
            authorization_endpoint: `${BASE}/authorize`,
            token_endpoint: `${BASE}/token`,
            jwks_uri: `${BASE}/jwks`,
            response_types_supported: ['code'],
            code_challenge_methods_supported: ['S256'],
            token_endpoint_auth_methods_supported: ['private_key_jwt'],
            token_endpoint_auth_signing_alg_values_supported: ['ES256'],
        });
        return true;
    }
    if (request.method === 'GET' && url.pathname === '/jwks') {
        response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'public, max-age=3600' });
        response.end(JSON.stringify({ keys: ring.map((key) => key.jwk) }));
        return true;
    }
    if (request.method === 'GET' && url.pathname === '/authorize') {
        nonce = url.searchParams.get('nonce') ?? '';
        const back = new URL(url.searchParams.get('redirect_uri') ?? `${BASE}/returned`);
        back.searchParams.set('code', 'synthetic-operator-code');
        back.searchParams.set('state', url.searchParams.get('state') ?? '');
        response.writeHead(302, { location: back.toString(), 'cache-control': 'no-store' });
        response.end();
        return true;
    }
    const [, first, second, third, fourth] = url.pathname.split('/');
    if (first === 'admin' && second === 'clients' && third && fourth) {
        const known = registry.some((app) => 'client_id' in app && app.client_id === third);
        if (request.headers.authorization !== `Bearer ${OPERATOR}`) json(response, 401, { error: 'invalid_token' });
        else if (!known) json(response, 404, { error: 'not_found' });
        else if (request.method === 'GET' && fourth === 'consent') {
            const held = policyRoles.find((role) => role.role === url.searchParams.get('role'))?.scopes ?? [];
            const offered = policyScopes.filter(
                (row) => row[4].includes(third) && (policyWords(row).fixed || held.includes(row[0])),
            );
            json(response, 200, {
                client_id: third,
                role: url.searchParams.get('role'),
                locale: 'en',
                scopes: offered.map(policyWords),
            });
        } else if (request.method === 'GET' && fourth === 'grants')
            json(response, 200, {
                client_id: third,
                grants: third === 'ward-board' ? wardGrants : [],
                remembered: third === 'ward-board' ? 212 : 0,
            });
        else if (request.method === 'GET' && fourth === 'keys')
            json(response, 200, {
                client_id: third,
                source: 'jwks_uri',
                jwks_uri: `https://${third}.example.org/jwks.json`,
                keys: [
                    { kid: 'wb-2026-10', kty: 'EC', alg: 'ES384', use: 'sig' },
                    { kid: 'wb-2026-04', kty: 'EC', alg: 'ES384', use: 'sig' },
                ],
            });
        else if (request.method === 'POST' && fourth === 'secret')
            json(response, 200, {
                client_id: third,
                client_secret: 'synthetic-new-secret',
                client_secret_expires_at: 0,
            });
        else if (request.method === 'POST' && (fourth === 'disable' || fourth === 'enable')) {
            const off = registry.some((app) => 'client_id' in app && app.client_id === third && 'disabled_at' in app);
            if (off === (fourth === 'disable'))
                json(response, 409, {
                    error: 'unchanged',
                    error_description: off ? 'the client is disabled already' : 'the client is not disabled',
                });
            else json(response, 200, { client_id: third });
        } else json(response, 404, { error: 'not_found' });
        return true;
    }
    if (first === 'admin' && second === 'subjects' && third && fourth) {
        const known = people.some((each) => each.sub === decodeURIComponent(third));
        if (request.headers.authorization !== `Bearer ${OPERATOR}`) json(response, 401, { error: 'invalid_token' });
        else if (!known) json(response, 404, { error: 'not_found' });
        else if (request.method === 'GET' && fourth === 'grants')
            json(response, 200, subjectGrants(decodeURIComponent(third)));
        else if (request.method === 'DELETE' && fourth === 'grants') {
            response.writeHead(204, { 'cache-control': 'no-store' });
            response.end();
        } else if (request.method === 'DELETE' && fourth === 'consents')
            json(response, 200, { remembered: 1, grants: 1 });
        else if (request.method === 'DELETE' && fourth === 'sessions') json(response, 200, { sessions: 1, grants: 2 });
        else json(response, 404, { error: 'not_found' });
        return true;
    }
    if (first === 'register' && second && request.method === 'DELETE') {
        if (request.headers.authorization !== `Bearer ${OPERATOR}`) json(response, 401, { error: 'invalid_token' });
        else {
            response.writeHead(204, { 'cache-control': 'no-store' });
            response.end();
        }
        return true;
    }
    if (first === 'register' && (request.method === 'POST' || request.method === 'PUT')) {
        let text = '';
        request.on('data', (chunk: Buffer) => (text += chunk.toString()));
        request.on('end', () => {
            const document = JSON.parse(text) as {
                client_id?: string;
                launch_uri?: string;
                redirect_uris?: string[];
                jwks_uri?: string;
                jwks?: object;
                token_endpoint_auth_method?: string;
            };
            if (request.headers.authorization !== `Bearer ${OPERATOR}`) {
                json(response, 401, { error: 'invalid_token' });
            } else if ((document.redirect_uris ?? []).some((uri) => uri.startsWith('http:'))) {
                json(response, 400, {
                    error: 'invalid_redirect_uri',
                    error_description: 'a redirect URI uses http, which only a loopback address may',
                });
            } else if (request.method === 'POST' && document.client_id === 'ward-board') {
                json(response, 409, {
                    error: 'client_exists',
                    error_description: 'a client is registered as `ward-board` already',
                    member: 'client_id',
                });
            } else if (request.method === 'POST' && document.launch_uri === 'https://ward-board.example.org/launch') {
                json(response, 409, {
                    error: 'launch_uri_taken',
                    error_description: 'another client registers the launch URL',
                    member: 'launch_uri',
                });
            } else if (
                request.method === 'PUT' &&
                document.token_endpoint_auth_method === 'private_key_jwt' &&
                !document.jwks_uri &&
                !document.jwks
            ) {
                json(response, 400, {
                    error: 'invalid_client_metadata',
                    error_description:
                        'a confidential asymmetric client registers exactly one of `jwks_uri` and a JWK Set by value',
                    member: 'jwks_uri',
                });
            } else {
                json(response, request.method === 'POST' ? 201 : 200, {
                    ...document,
                    client_id: second ?? document.client_id ?? 'synthetic-new-app',
                    ...(document.token_endpoint_auth_method === 'client_secret_basic'
                        ? { client_secret: 'synthetic-registered-secret', client_secret_expires_at: 0 }
                        : {}),
                });
            }
        });
        return true;
    }
    if (request.method === 'GET' && first === 'admin' && second === 'audit' && third) {
        const record = auditRecord(third);
        if (request.headers.authorization !== `Bearer ${OPERATOR}`) json(response, 401, { error: 'invalid_token' });
        else if (record) json(response, 200, record);
        else json(response, 404, { error: 'not_found' });
        return true;
    }
    const events = url.searchParams.get('event');
    if (request.method === 'GET' && first === 'admin' && second === 'audit' && events?.startsWith('launch-')) {
        const kinds = events.split(',');
        const launches = launchEvents.filter((launch) => kinds.includes(launch.event));
        if (request.headers.authorization !== `Bearer ${OPERATOR}`) json(response, 401, { error: 'invalid_token' });
        else json(response, 200, { total: launches.length, events: launches });
        return true;
    }
    const client = url.searchParams.get('client');
    if (request.method === 'GET' && first === 'admin' && second === 'audit' && client) {
        const events = auditEvents.filter((event) => event.client_id === client);
        if (request.headers.authorization !== `Bearer ${OPERATOR}`) json(response, 401, { error: 'invalid_token' });
        else json(response, 200, { total: events.length, events });
        return true;
    }
    if (request.method === 'GET' && first === 'admin' && second && admin[second]) {
        if (request.headers.authorization !== `Bearer ${OPERATOR}`) {
            json(response, 401, { error: 'invalid_token' });
        } else {
            json(response, 200, admin[second]());
        }
        return true;
    }
    return false;
}

/** The lists of a FerroSMART nobody has used yet. */
const nothing: Record<string, object> = {
    clients: { clients: [] },
    people: { total: 0, people: [] },
    grants: { total: 0, grants: [] },
    'access-tokens': { total: 0, tokens: [] },
    'refresh-tokens': { total: 0, chains: [] },
    sessions: { total: 0, sessions: [] },
    audit: { total: 0, events: [] },
    upstreams: { upstreams: [] },
};

/** `value` with every number in it 0, as the counts of an unused server are. */
function zeroed(value: unknown): unknown {
    if (typeof value === 'number') return 0;
    if (Array.isArray(value)) return value.map(zeroed);
    if (value === null || typeof value !== 'object') return value;
    return Object.fromEntries(
        Object.entries(value).map(([key, held]) => [key, key === 'step_hours' ? held : zeroed(held)]),
    );
}

/** Answers an admin read of an operator that is not the usual one, and says whether it did. */
function otherOperator(
    request: import('node:http').IncomingMessage,
    response: import('node:http').ServerResponse,
    url: URL,
): boolean {
    const [, first, second] = url.pathname.split('/');
    if (first !== 'admin' || !second) return false;
    const bearer = request.headers.authorization;
    if (bearer === `Bearer ${OPERATORS.refused}`) json(response, 403, { error: 'insufficient_scope' });
    else if (bearer === `Bearer ${OPERATORS.silent}`) response.destroy();
    else if (bearer === `Bearer ${OPERATORS.empty}`) {
        const usual = admin[second]?.() ?? {};
        json(response, 200, nothing[second] ?? (second === 'overview' ? (zeroed(usual) as object) : usual));
    } else return false;
    return true;
}

/** The operator's tokens at the code exchange: `user/admin` and an ID Token for the last nonce. */
function operatorTokens(response: import('node:http').ServerResponse) {
    const now = Math.floor(Date.now() / 1000);
    json(response, 200, {
        access_token: OPERATORS[nextOperator],
        token_type: 'Bearer',
        expires_in: 3600,
        scope: 'openid user/admin',
        id_token: signed({
            iss: BASE,
            aud: 'ferrosmart-console',
            sub: 'synthetic-operator',
            nonce,
            iat: now,
            exp: now + 300,
            name: 'Sam Example',
        }),
    });
    nextOperator = 'usual';
}

const server = createServer((request, response) => {
    const url = new URL(request.url ?? '/', BASE);
    const parts = url.pathname.split('/').filter(Boolean);
    if (request.method === 'GET' && (url.pathname === '/up' || url.pathname === '/returned')) {
        response.writeHead(200, { 'content-type': 'text/plain' });
        response.end('returned');
        return;
    }
    if (request.method === 'GET' && url.pathname === '/decided') {
        json(response, 200, decided ?? {});
        return;
    }
    if (request.method === 'POST' && url.pathname === '/next') {
        const asked = url.searchParams.get('operator') ?? '';
        nextOperator = asked in OPERATORS ? (asked as keyof typeof OPERATORS) : 'usual';
        json(response, 200, { operator: nextOperator });
        return;
    }
    if (!serves(request.method ?? 'GET', url.pathname)) {
        console.error(`FerroSMART serves no ${request.method} ${url.pathname}`);
        json(response, 500, { error: 'no_such_route' });
        return;
    }
    if (otherOperator(request, response, url)) return;
    if (operator(request, response, url)) return;
    if (request.method === 'POST' && url.pathname === '/token') {
        let text = '';
        request.on('data', (chunk: Buffer) => (text += chunk.toString()));
        request.on('end', () => {
            if (new URLSearchParams(text).get('grant_type') === 'authorization_code') {
                operatorTokens(response);
                return;
            }
            json(response, 200, {
                access_token: 'synthetic-console-token',
                token_type: 'Bearer',
                expires_in: 300,
                scope: 'system/interaction',
            });
        });
        return;
    }
    if (parts[0] === 'interaction' && parts[1] === 'challenges' && parts[2]) {
        const document = challenges[parts[2].split('-')[0] ?? ''];
        if (!document) {
            json(response, 404, { error: 'not_found' });
        } else if (request.method === 'GET' && parts.length === 3) {
            json(response, 200, document);
        } else if (request.method === 'POST' && parts[3] === 'done') {
            response.writeHead(204, { 'cache-control': 'no-store' });
            response.end();
        } else if (request.method === 'POST' && (parts[3] === 'disconnect' || parts[3] === 'forget')) {
            json(response, 200, document);
        } else if (request.method === 'GET' && parts[3] === 'patients' && parts.length === 4) {
            const asked = new URL(request.url ?? '/', BASE).searchParams;
            const name = asked.get('name');
            const number = asked.get('identifier');
            const reason = request.headers['x-access-reason'];
            if (name === 'Broken') json(response, 502, { error: 'server_error' });
            else if (name === 'Closed') json(response, 403, { error: 'access_denied' });
            else if (parts[2].startsWith('openehr') && number?.startsWith('ask') && reason === undefined)
                json(response, 403, { error: 'reason_required' });
            else if (number === 'ask-closed') json(response, 403, { error: 'access_denied' });
            else if (parts[2].startsWith('openehr'))
                json(response, 200, { patients: records.slice(0, 1), more: false });
            else if (name === 'Many') json(response, 200, { patients: many, more: true });
            else if (number === 'limited') json(response, 429, { error: 'too_many_lookups' });
            else if (parts[2].startsWith('represent'))
                json(response, 200, { patients: records.filter((record) => record.id === number), more: false });
            else json(response, 200, { patients, more: false });
        } else if (request.method === 'GET' && parts[3] === 'patients' && parts[5] === 'encounters') {
            json(response, 200, { encounters, more: true });
        } else if (request.method === 'POST' && parts.length === 4) {
            let text = '';
            request.on('data', (chunk: Buffer) => (text += chunk.toString()));
            request.on('end', () => {
                decided = {
                    path: `${(parts[2] ?? '').split('-')[0]}/${parts[3]}`,
                    body: text ? JSON.parse(text) : null,
                };
                const choice = decided.body as { patient?: string; reason?: string } | null;
                if (decided.path === 'paired/accept' && !choice?.reason)
                    json(response, 403, { error: 'reason_required' });
                else json(response, 200, { redirect_to: `${BASE}/returned` });
            });
        } else {
            json(response, 404, { error: 'not_found' });
        }
        return;
    }
    json(response, 404, { error: 'not_found' });
});

server.listen(Number(new URL(BASE).port), '127.0.0.1');
