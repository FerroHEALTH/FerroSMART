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
