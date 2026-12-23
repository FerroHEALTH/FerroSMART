// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { expect, test } from '@playwright/test';

// A browser that runs no script: every page arrives rendered on the server, and each decision is a
// plain form post the console answers with a 303 back to FerroSMART (docs/architecture.md 13.34,
// The console's pages without script). The `no-script` project runs this file alone.

/** An invented challenge of each kind the stub FerroSMART answers. */
const challenge = (kind: string) => `/interaction?challenge=${kind}-challenge-for-the-screens`;

const returned = 'http://127.0.0.1:18080/returned';

test('the sign-in chooser continues with the account it starts from', async ({ page }) => {
    await page.goto(challenge('login'));
    await expect(page.getByRole('heading', { level: 1, name: 'Sign in to Ward Board' })).toBeVisible();
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page).toHaveURL(returned);
});

test('allow on the consent goes back to FerroSMART', async ({ page }) => {
    await page.goto(challenge('consent'));
    await expect(page.getByRole('heading', { level: 1, name: 'Allow Ward Board to use your data?' })).toBeVisible();
    await page.getByRole('button', { name: 'Allow', exact: true }).click();
    await expect(page).toHaveURL(returned);
});

test('the consent page says without script that an app registered itself', async ({ page }) => {
    await page.goto(challenge('selfconsent'));
    await expect(page.locator('[data-slot="notice-band"]')).toContainText('No administrator has checked them.');
});

test('deny on the consent goes back to FerroSMART', async ({ page }) => {
    await page.goto(challenge('consent'));
    await page.getByRole('button', { name: 'Deny' }).click();
    await expect(page).toHaveURL(returned);
});

test('log out and stay signed in each go back to FerroSMART', async ({ page }) => {
    for (const label of ['Log out', 'Stay signed in']) {
        await page.goto(challenge('logout'));
        await page.getByRole('button', { name: label, exact: true }).click();
        await expect(page).toHaveURL(returned);
    }
});

test('cancel on the step-up goes back to FerroSMART', async ({ page }) => {
    await page.goto(challenge('stepup'));
    await page.getByRole('button', { name: 'Cancel' }).click();
    await expect(page).toHaveURL(returned);
});

/** What the stub FerroSMART last received from the console. */
async function decided(page: import('@playwright/test').Page): Promise<{ path?: string; body?: unknown }> {
    return (await page.request.get('http://127.0.0.1:18080/decided')).json();
}

test('the sign-in chooser posts the account the person picks', async ({ page }) => {
    await page.goto(challenge('login'));
    await page.getByText('EUDI Wallet', { exact: true }).click();
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page).toHaveURL(returned);
    expect(await decided(page)).toEqual({ path: 'login/login', body: { upstream: 'wallet' } });
});

test('the step-up posts the account the person picks', async ({ page }) => {
    await page.goto(challenge('stepup'));
    await page.getByText('EUDI Wallet', { exact: true }).click();
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page).toHaveURL(returned);
    expect(await decided(page)).toEqual({ path: 'stepup/login', body: { upstream: 'wallet' } });
});

test('allow posts the scopes left ticked and remember turned off', async ({ page }) => {
    await page.goto(challenge('consent'));
    await page.getByText('Patient · Care plans', { exact: true }).click();
    await page.getByText('Remember this choice for Ward Board', { exact: true }).click();
    await page.getByRole('button', { name: /^Allow/ }).click();
    await expect(page).toHaveURL(returned);
    expect(await decided(page)).toMatchObject({
        path: 'consent/accept',
        body: {
            scope: 'patient/Observation.rs patient/Condition.rs patient/MedicationRequest.rs',
            remember: false,
        },
    });
});

test('disconnect asks in the row, then disconnects with a notice', async ({ page }) => {
    await page.goto(challenge('manage'));
    await page.getByRole('button', { name: 'Disconnect' }).nth(1).click();
    const confirmation = page.getByRole('region', { name: 'Disconnect Medication Review?' });
    await expect(confirmation).toBeVisible();
    await confirmation.getByRole('button', { name: 'Disconnect' }).click();
    await expect(page.getByText('The app is disconnected.')).toBeVisible();
});

test('cancel on the disconnect confirmation keeps the app', async ({ page }) => {
    await page.goto(challenge('manage'));
    await page.getByRole('button', { name: 'Disconnect' }).nth(1).click();
    await page
        .getByRole('region', { name: 'Disconnect Medication Review?' })
        .getByRole('button', { name: 'Cancel' })
        .click();
    await expect(page.getByRole('region', { name: 'Disconnect Medication Review?' })).toHaveCount(0);
    await expect(page.getByText('The app is disconnected.')).toHaveCount(0);
});
