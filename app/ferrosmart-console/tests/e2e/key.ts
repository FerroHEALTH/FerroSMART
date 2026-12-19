// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

// Writes the console's client key for the screens, made when the run starts and never committed.

import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';

const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
mkdirSync('test-results', { recursive: true });
writeFileSync('test-results/console-key.pem', privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
