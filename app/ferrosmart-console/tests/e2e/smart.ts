// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

// The FerroSMART the screens read, on loopback in CI only: its token endpoint answers the console's
// client, and its interaction API answers one invented challenge of each kind, named by the
// challenge's first word. Every decision sends the browser to `/returned`, and `GET /decided` answers the
// last decision's path and body, so a test reads what the console passed on. No specification governs
// the stub itself: our own test design; the documents follow `docs/architecture.md` 13.34.

import { createServer } from 'node:http';

/** Where FerroSMART listens; the console's `[ferrosmart]` names the same address. */
const BASE = 'http://127.0.0.1:18080';

/** The invented patients the picker's stub answers, by name, birth date and sex. */
const patients = [
    { id: 'pat-1', name: 'Jordan Sample', birth_date: '1958-03-12', gender: 'female', identifier: 'MRN-400-118' },
    { id: 'pat-2', name: 'Robin Sample', birth_date: '1984-07-02', gender: 'male', identifier: 'MRN-400-562' },
    { id: 'pat-3', name: 'Alex Sampleton', birth_date: '2011-01-30', gender: 'female', identifier: 'MRN-401-007' },
    { id: 'pat-4', name: 'Kim Sample-Test', birth_date: '1947-09-09', gender: 'male', identifier: 'MRN-399-871' },
];

/** The encounters of every invented patient. */
const encounters = [
    { id: 'enc-1', kind: 'Inpatient stay, Ward 4B', start: '2026-12-17T08:12:00Z', status: 'in-progress' },
    { id: 'enc-2', kind: 'Outpatient visit', start: '2026-11-02T10:30:00Z', status: 'finished' },
];

const app = {
    client_id: 'ward-board',
    client_name: 'Ward Board',
    client_uri: null,
    logo_uri: null,
    policy_uri: null,
    tos_uri: null,
    registered_by: 'admin',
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
        patients: { recent: patients.slice(0, 3), assigned: patients.slice(1) },
        search_by: ['name', 'identifier'],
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
                access: 'online',
                organisation: true,
                first_party: false,
            },
            {
                client_id: 'med-review',
                client_name: 'Medication Review',
                scopes: [
                    {
                        scope: 'user/MedicationRequest.rs',
                        fixed: false,
                        words: 'Medication orders',
                        operations: ['read', 'search'],
                    },
                ],
                access: 'offline',
                organisation: false,
                first_party: false,
            },
            {
                client_id: 'growth-charts',
                client_name: 'Growth Charts',
                scopes: [{ scope: 'user/Observation.rs', fixed: false, words: 'Observations', operations: ['read'] }],
                access: null,
                organisation: false,
                first_party: false,
            },
        ],
        recent_patients: 6,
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

/** The last decision the console passed on: its path and its JSON body. */
let decided: { path: string; body: unknown } | null = null;

function json(response: import('node:http').ServerResponse, status: number, body: object) {
    response.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    response.end(JSON.stringify(body));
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
    if (request.method === 'POST' && url.pathname === '/token') {
        json(response, 200, {
            access_token: 'synthetic-console-token',
            token_type: 'Bearer',
            expires_in: 300,
            scope: 'system/interaction',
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
            json(response, 200, { patients });
        } else if (request.method === 'GET' && parts[3] === 'patients' && parts[5] === 'encounters') {
            json(response, 200, { encounters });
        } else if (request.method === 'POST' && parts.length === 4) {
            let text = '';
            request.on('data', (chunk: Buffer) => (text += chunk.toString()));
            request.on('end', () => {
                decided = {
                    path: `${(parts[2] ?? '').split('-')[0]}/${parts[3]}`,
                    body: text ? JSON.parse(text) : null,
                };
                json(response, 200, { redirect_to: `${BASE}/returned` });
            });
        } else {
            json(response, 404, { error: 'not_found' });
        }
        return;
    }
    json(response, 404, { error: 'not_found' });
});

server.listen(Number(new URL(BASE).port), '127.0.0.1');
