// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { defineConfig, devices } from '@playwright/test';

// The console over the stub FerroSMART of `tests/e2e/smart.ts`, which answers one invented challenge
// of each kind. It runs in CI only: no browser runs on a shared machine. The screenshots under
// `screens/` are the pages a reviewer checks against the design.
/** The environment of a console on `port` over the configuration `file`. */
const consoleOn = (port: string, file: string) => ({
    APP_ENV: 'production',
    APP_DEBUG: 'false',
    APP_URL: `http://127.0.0.1:${port}`,
    APP_KEY: 'base64:c3ludGhldGljLXNjcmVlbnMta2V5LTMyLWJ5dGVzISE=',
    SERVER_HOST: '127.0.0.1',
    SERVER_PORT: port,
    INERTIA_SSR: 'true',
    FERROSMART_CONSOLE_CONFIG: file,
});

export default defineConfig({
    testDir: 'tests/e2e',
    outputDir: 'test-results/playwright',
    fullyParallel: false,
    workers: 1,
    forbidOnly: true,
    reporter: [['list'], ['html', { open: 'never' }]],
    use: { baseURL: 'http://127.0.0.1:8000', trace: 'retain-on-failure' },
    projects: [
        {
            name: 'desktop',
            testIgnore: /no-script/,
            use: { ...devices['Desktop Chrome'], viewport: { width: 1440, height: 900 } },
        },
        {
            name: 'desktop-dark',
            testIgnore: /no-script/,
            use: { ...devices['Desktop Chrome'], viewport: { width: 1440, height: 900 }, colorScheme: 'dark' },
        },
        { name: 'phone', testIgnore: /no-script/, use: { ...devices['Pixel 7'] } },
        // A browser that runs no script, served the pages the SSR server renders.
        {
            name: 'no-script',
            testMatch: /no-script/,
            use: { ...devices['Desktop Chrome'], javaScriptEnabled: false },
        },
    ],
    webServer: [
        // The SSR server of `npm run build:ssr`, on 127.0.0.1:13714, where the console sends each page.
        {
            command: 'node bootstrap/ssr/app.js',
            url: 'http://127.0.0.1:13714/health',
            timeout: 30_000,
            reuseExistingServer: false,
        },
        {
            command: 'node tests/e2e/smart.ts',
            url: 'http://127.0.0.1:18080/up',
            timeout: 30_000,
            reuseExistingServer: false,
        },
        {
            command: 'node tests/e2e/key.ts && cargo run --locked -p ferrosmart-console',
            url: 'http://127.0.0.1:8000/up',
            timeout: 600_000,
            reuseExistingServer: false,
            env: consoleOn('8000', 'tests/e2e/console.toml'),
        },
        // The console with no operator sign-in, for its first page alone.
        {
            command: 'cargo run --locked -p ferrosmart-console',
            url: 'http://127.0.0.1:8001/up',
            timeout: 600_000,
            reuseExistingServer: false,
            env: consoleOn('8001', 'tests/e2e/no-sign-in.toml'),
        },
    ],
});
