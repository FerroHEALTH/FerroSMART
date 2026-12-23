// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

// The routes FerroSMART serves, which its stub answers and no others. A stub that answers a route the
// server does not serve hides a page that never works. They are the operations of the server's own
// OpenAPI documents, which its suite holds against what it serves, and the routes `beside.txt` names beside them.
// `served.rs` holds the Rust suite to the same routes. No specification governs this: our own test
// design.

import { readFileSync } from 'node:fs';

/** The OpenAPI documents, each with the path its routes stand below. */
const DOCUMENTS: [string, URL][] = [['', new URL('../../../ferrosmart/openapi.json', import.meta.url)]];

/** The operations a path of an OpenAPI document may hold (OpenAPI 3.1, Path Item Object). */
const METHODS = new Set(['get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace']);

/** One route: its method and the segments of its path. */
type Route = { method: string; segments: string[] };

const routes: Route[] = [
    ...DOCUMENTS.flatMap(([base, file]) => {
        const { paths } = JSON.parse(readFileSync(file, 'utf8')) as { paths: Record<string, object> };
        return Object.entries(paths).flatMap(([path, item]) =>
            Object.keys(item)
                .filter((name) => METHODS.has(name))
                .map((name) => ({ method: name.toUpperCase(), segments: (base + path).split('/') })),
        );
    }),
    ...readFileSync(new URL('beside.txt', import.meta.url), 'utf8')
        .split('\n')
        .filter((line) => line !== '' && !line.startsWith('#'))
        .map((line) => {
            const [method = '', path = ''] = line.split(' ');
            return { method, segments: path.split('/') };
        }),
];

/** Whether the server serves `method` on `path`; a parameter takes any one segment that is not empty. */
export function serves(method: string, path: string): boolean {
    const asked = path.split('/');
    return routes.some(
        (route) =>
            route.method === method &&
            route.segments.length === asked.length &&
            route.segments.every((segment, index) =>
                segment.startsWith('{') ? asked[index] !== '' : segment === asked[index],
            ),
    );
}
