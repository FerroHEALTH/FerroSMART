// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

// The FerroSMART the screens read, on loopback in CI only: its token endpoint answers the console's
// client, and its interaction API answers one invented challenge of each kind, named by the
// challenge's first word. Every decision sends the browser to `/returned`. No specification governs
// the stub itself: our own test design; the documents follow `docs/architecture.md` 13.34.

import { createServer } from 'node:http';

/** Where FerroSMART listens; the console's `[ferrosmart]` names the same address. */
const BASE = 'http://127.0.0.1:18080';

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
        expires_at: 1_900_000_000,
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
        } else if (request.method === 'POST' && parts.length === 4) {
            json(response, 200, { redirect_to: `${BASE}/returned` });
        } else {
            json(response, 404, { error: 'not_found' });
        }
        return;
    }
    json(response, 404, { error: 'not_found' });
});

server.listen(Number(new URL(BASE).port), '127.0.0.1');
