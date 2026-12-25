// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { expect, test, type Page } from '@playwright/test';

import { captureState } from './capture';

// The states of an operator's page beside its usual one: nothing to list, a refused operator, a
// FerroSMART that does not answer, a list no row matches and a page that loads.

/** Signs in as the operator the stub FerroSMART is `operator` to. */
async function signIn(page: Page, operator: 'usual' | 'empty' | 'refused' | 'silent') {
    await page.request.post(`http://127.0.0.1:18080/next?operator=${operator}`);
    await page.goto('/sign-in');
}

test('an unused server says what comes first', async ({ page }) => {
    await signIn(page, 'empty');
    await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
    await captureState(page, 'empty-overview');
    await page.goto('/apps');
    await expect(page.getByText('No apps yet').first()).toBeVisible();
    await expect(page.getByText('No app matches these filters')).toHaveCount(0);
    await captureState(page, 'empty-apps');
    for (const [address, heading, name] of [
        ['/people', 'People', 'empty-people'],
        ['/sessions', 'Sessions and tokens', 'empty-sessions'],
        ['/launches', 'EHR launches', 'empty-launches'],
        ['/audit', 'Audit trail', 'empty-audit'],
        ['/upstreams', 'Identity providers', 'empty-upstreams'],
    ] as const) {
        await page.goto(address);
        await expect(page.getByRole('heading', { level: 1, name: heading })).toBeVisible();
        await captureState(page, name);
    }
});

test('a console with no sign-in says so and names the page of the book', async ({ page }) => {
    await page.goto('http://127.0.0.1:8001/');
    await expect(page.getByRole('heading', { level: 1, name: 'No sign-in is set up for operators' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'How to set it up' })).toHaveAttribute(
        'href',
        'https://ferrosmart.eu/docs/operate/console.html#turn-on-the-sign-in',
    );
    await captureState(page, 'no-sign-in');
});

test('an operator without the scope reads that FerroSMART refused', async ({ page }) => {
    await signIn(page, 'refused');
    await page.goto('/apps');
    await expect(page.getByText(/^Error 403/)).toBeVisible();
    // The sidebar keeps its own link to the page.
    await expect(page.getByRole('main').getByRole('link', { name: 'Register app' })).toHaveCount(0);
    await captureState(page, 'refused');
});

test('a FerroSMART that does not answer is said to be unreachable', async ({ page }) => {
    await signIn(page, 'silent');
    await page.goto('/apps');
    await expect(page.getByRole('button', { name: 'Try again' })).toBeVisible();
    await captureState(page, 'unavailable');
});

test('the apps are searched and filtered', async ({ page }) => {
    await signIn(page, 'usual');
    await page.goto('/apps?kind=ehrLauncher');
    await expect(page.getByRole('link', { name: 'Acme EHR' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Ward Board' })).toHaveCount(0);
    await page.goto('/apps');
    await page.getByPlaceholder('Search apps').fill('ward');
    await page.getByPlaceholder('Search apps').press('Enter');
    await expect(page.getByRole('link', { name: 'Acme EHR' })).toHaveCount(0);
    await expect(page.getByRole('link', { name: 'Ward Board' })).toBeVisible();
    await page.goto('/apps?search=nothing-like-it');
    await expect(page.getByText('No app matches these filters').first()).toBeVisible();
    await captureState(page, 'apps-no-match');
});

test('a page that takes long to load is drawn as loading', async ({ page }) => {
    await signIn(page, 'usual');
    await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
    let release = () => {};
    const held = new Promise<void>((resolve) => (release = resolve));
    await page.route('**/keys', async (route) => {
        await held;
        await route.continue();
    });
    await page.getByRole('main').locator('a[href="/keys"]').first().click();
    await expect(page.locator('output[aria-busy="true"]')).toBeVisible();
    // The held request keeps the network busy, so the page is photographed without waiting for it.
    await page.screenshot({
        path: `screens/${test.info().project.name}/state-loading.png`,
        animations: 'disabled',
    });
    release();
    await expect(page.getByRole('heading', { level: 1, name: 'Signing keys' })).toBeVisible();
    await expect(page.locator('output[aria-busy="true"]')).toHaveCount(0);
});
