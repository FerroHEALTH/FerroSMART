// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { defineConfig, devices } from '@playwright/test';

// The console over the stub FerroSMART of `tests/e2e/smart.ts`, which answers one invented challenge
// of each kind. It runs in CI only: no browser runs on a shared machine. The screenshots under
// `screens/` are the pages a reviewer checks against the design.
export default defineConfig({
    testDir: 'tests/e2e',
    outputDir: 'test-results/playwright',
    fullyParallel: false,
    workers: 1,
    forbidOnly: true,
    reporter: [['list'], ['html', { open: 'never' }]],
    use: { baseURL: 'http://127.0.0.1:8000', trace: 'retain-on-failure' },
    projects: [
        { name: 'desktop', use: { ...devices['Desktop Chrome'], viewport: { width: 1440, height: 900 } } },
        {
            name: 'desktop-dark',
            use: { ...devices['Desktop Chrome'], viewport: { width: 1440, height: 900 }, colorScheme: 'dark' },
        },
        { name: 'phone', use: { ...devices['Pixel 7'] } },
    ],
    webServer: [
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
            env: {
                APP_ENV: 'production',
                APP_DEBUG: 'false',
                APP_URL: 'http://127.0.0.1:8000',
                APP_KEY: 'base64:c3ludGhldGljLXNjcmVlbnMta2V5LTMyLWJ5dGVzISE=',
                SERVER_HOST: '127.0.0.1',
                SERVER_PORT: '8000',
                INERTIA_SSR: 'false',
                OTEL_SDK_DISABLED: 'true',
                FERROSMART_CONSOLE_CONFIG: 'tests/e2e/console.toml',
            },
        },
    ],
});
