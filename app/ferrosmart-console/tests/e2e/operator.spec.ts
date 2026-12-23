// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { expect, test, type Page } from '@playwright/test';

import { capture } from './capture';

/** Signs the operator in at the stub FerroSMART, which answers `/authorize` at once. */
async function signIn(page: Page) {
    await page.goto('/sign-in');
    await expect(page).toHaveURL('http://127.0.0.1:8000/');
}

test('the overview', async ({ page }) => {
    await signIn(page);
    await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
    await expect(page.getByText('1,842', { exact: true }).filter({ visible: true })).toHaveCount(1);
    await expect(page.getByText(/Partner region login certificate expires in/)).toBeVisible();
    await expect(page.getByText('vB7nK2cYp0hRUe4M').filter({ visible: true }).first()).toBeVisible();
    await capture(page, 'overview');
});

test('the apps', async ({ page }) => {
    await signIn(page);
    await page.goto('/apps');
    await expect(page.getByRole('heading', { level: 1, name: 'Apps' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Ward Board' })).toBeVisible();
    await expect(page.getByRole('row').filter({ hasText: 'Acme EHR' })).toContainText('EHR launcher');
    await capture(page, 'apps');
});

test('an app', async ({ page }) => {
    await signIn(page);
    await page.goto('/apps/ward-board');
    await expect(page.getByRole('heading', { level: 1, name: 'Ward Board' })).toBeVisible();
    await expect(page.getByText(/212 remembered consents/)).toBeVisible();
    await expect(page.getByText('Signed JWT (private_key_jwt)')).toBeVisible();
    await capture(page, 'app');
});

test('a new client secret is shown once', async ({ page }) => {
    await signIn(page);
    await page.goto('/apps/quality-batch');
    await page.getByRole('button', { name: 'More actions' }).click();
    await page.getByRole('menuitem', { name: 'New client secret…' }).click();
    await page.getByRole('button', { name: 'Issue new secret' }).click();
    await expect(page.getByRole('dialog', { name: 'The new client secret' })).toBeVisible();
    await expect(page.getByText('synthetic-new-secret')).toBeVisible();
    await page.getByRole('button', { name: 'Done' }).click();
    await expect(page.getByText('synthetic-new-secret')).toHaveCount(0);
});

test('delete an app behind its alert dialog', async ({ page }) => {
    await signIn(page);
    await page.goto('/apps/ward-board');
    await page.getByRole('button', { name: 'More actions' }).click();
    await page.getByRole('menuitem', { name: 'Delete app…' }).click();
    const dialog = page.getByRole('alertdialog', { name: 'Delete Ward Board?' });
    await expect(dialog).toBeVisible();
    await expect(dialog.getByText(/96 live grants end at once/)).toBeVisible();
    await expect(dialog.getByRole('button', { name: 'Delete app' })).toBeDisabled();
    await capture(page, 'app-delete');
    await dialog.getByRole('textbox').fill('ward-board');
    await dialog.getByRole('button', { name: 'Delete app' }).click();
    await expect(page).toHaveURL('http://127.0.0.1:8000/apps');
    await expect(page.getByText('Ward Board is deleted.')).toBeVisible();
});

test('register an app', async ({ page }) => {
    await signIn(page);
    await page.goto('/apps');
    await page.getByRole('link', { name: 'Register app' }).first().click();
    await expect(page.getByRole('heading', { level: 1, name: 'Register app' })).toBeVisible();
    await capture(page, 'app-register');
    await page.getByLabel('Name', { exact: true }).fill('Synthetic Board');
    await page.getByLabel('Redirect addresses').fill('http://board.example.org/callback');
    await page.getByRole('button', { name: 'Register app' }).click();
    await expect(page.getByText('a redirect URI uses http, which only a loopback address may')).toBeVisible();
    await page.getByLabel('Redirect addresses').fill('https://board.example.org/callback');
    await page.getByText('Client secret (client_secret_basic)').click();
    await page.getByRole('button', { name: 'Register app' }).click();
    await expect(page.getByRole('dialog', { name: "The app's client secret" })).toBeVisible();
    await expect(page.getByText('synthetic-registered-secret')).toBeVisible();
    await page.getByRole('button', { name: 'Done' }).click();
    await expect(page.getByText('synthetic-registered-secret')).toHaveCount(0);
});

test('a launch address another app registers is refused on its field', async ({ page }) => {
    await signIn(page);
    await page.goto('/apps/register');
    await page.getByLabel('Name', { exact: true }).fill('Ward Board, second site');
    await page.getByLabel('Redirect addresses').fill('https://board.example.org/callback');
    await page.getByLabel('Launch address').fill('https://ward-board.example.org/launch');
    await page.getByRole('button', { name: 'Register app' }).click();
    await expect(page.getByText('1 field needs a change before the app can be saved.')).toBeVisible();
    await expect(page.getByLabel('Launch address')).toHaveAttribute('aria-invalid', 'true');
    await expect(page.getByLabel('Launch address')).toBeFocused();
    await expect(page.getByLabel('Launch address')).toBeInViewport();
    await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Ward Board, second site');
    await capture(page, 'app-register-refused');
});

test('a form that names no app is refused on its field', async ({ page }) => {
    await signIn(page);
    await page.goto('/apps/register');
    await page.getByLabel('Launch address').fill('not an address');
    await page.getByRole('button', { name: 'Register app' }).click();
    await expect(page.getByText('2 fields need a change before the app can be saved.')).toBeVisible();
    await expect(page.getByText('Enter a name.')).toBeVisible();
    await expect(page.getByLabel('Name', { exact: true })).toBeFocused();
});

test('edit an app', async ({ page }) => {
    await signIn(page);
    await page.goto('/apps/ward-board');
    await page.getByRole('button', { name: 'Edit registration' }).click();
    await expect(page.getByRole('dialog', { name: 'Edit Ward Board' })).toBeVisible();
    await expect(page.getByLabel('Name', { exact: true })).toHaveValue('Ward Board');
    await capture(page, 'app-edit');
    await page.getByRole('button', { name: 'Save changes' }).click();
    await expect(page.getByText('The registration is saved.')).toBeVisible();
});

test('an app that registered itself, with a redirect of its own scheme, is saved untouched', async ({ page }) => {
    await signIn(page);
    await page.goto('/apps/growth-curves');
    await page.getByRole('button', { name: 'Edit registration' }).click();
    await expect(page.getByText('This app registered itself.')).toBeVisible();
    await expect(page.getByLabel('Launch address')).toBeDisabled();
    await expect(page.getByLabel('Resource servers')).toBeDisabled();
    await expect(page.getByLabel('Redirect addresses')).toHaveValue(/com\.example\.app:\/callback/);
    await capture(page, 'app-edit-self-registered');
    await page.getByRole('button', { name: 'Save changes' }).click();
    await expect(page.getByText('The registration is saved.')).toBeVisible();
});

test('an emptied key set address is refused on its field', async ({ page }) => {
    await signIn(page);
    await page.goto('/apps/ward-board');
    await page.getByRole('button', { name: 'Edit registration' }).click();
    await page.getByLabel('Key set address').fill('');
    await page.getByRole('button', { name: 'Save changes' }).click();
    await expect(page.getByText('1 field needs a change before the app can be saved.')).toBeVisible();
    await expect(page.getByLabel('Key set address')).toHaveAttribute('aria-invalid', 'true');
    await expect(page.getByLabel('Key set address')).toBeFocused();
});

test("an app's redirects and scopes", async ({ page }) => {
    await signIn(page);
    await page.goto('/apps/ward-board');
    await page.getByRole('link', { name: 'Redirects and launch' }).click();
    await expect(page.getByRole('cell', { name: 'https://ward-board.example.org/callback' })).toBeVisible();
    await capture(page, 'app-redirects');
    await page.getByRole('main').getByRole('link', { name: 'Scopes' }).click();
    await expect(page.getByRole('row').filter({ hasText: 'user/Observation.rs' })).toContainText(
        'Measurements and test results',
    );
    await capture(page, 'app-scopes');
    await page.getByRole('button', { name: 'Edit: Scope ceiling' }).click();
    await expect(page.getByRole('dialog', { name: 'Edit Ward Board' })).toBeVisible();
});

test("an app's keys, grants and activity", async ({ page }) => {
    await signIn(page);
    await page.goto('/apps/ward-board');
    await page.getByRole('link', { name: 'Keys', exact: true }).click();
    await expect(page.getByRole('cell', { name: 'wb-2026-10' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Open key set' })).toBeVisible();
    await capture(page, 'app-keys');
    await page.getByRole('link', { name: /^Grants/ }).click();
    await expect(page.getByText('96 live grants').filter({ visible: true }).first()).toBeVisible();
    await expect(page.getByRole('cell', { name: 'G-81F2' })).toBeVisible();
    await capture(page, 'app-grants');
    await page.getByRole('link', { name: 'Activity', exact: true }).click();
    await expect(page.getByRole('link', { name: 'Open in audit trail' })).toBeVisible();
    await expect(page.getByText('Consent remembered').filter({ visible: true }).first()).toBeVisible();
    await capture(page, 'app-activity');
});

test('the audit trail', async ({ page }) => {
    await signIn(page);
    await page.goto('/audit');
    await expect(page.getByRole('heading', { level: 1, name: 'Audit trail' })).toBeVisible();
    await expect(page.getByText('Consent remembered').filter({ visible: true }).first()).toBeVisible();
    await expect(page.getByText('Ward Board').filter({ visible: true }).first()).toBeVisible();
    await capture(page, 'audit');
});

test('the EHR launches', async ({ page }) => {
    await signIn(page);
    await page.goto('/launches');
    await expect(page.getByRole('heading', { level: 1, name: 'EHR launches' })).toBeVisible();
    await expect(page.getByText('Growth Curves').filter({ visible: true }).first()).toBeVisible();
    await expect(page.getByText('Refused', { exact: true }).filter({ visible: true }).first()).toBeVisible();
    await capture(page, 'launches');
});

test('the people and a person sheet', async ({ page }) => {
    await signIn(page);
    await page.goto('/people');
    await expect(page.getByRole('heading', { level: 1, name: 'People' })).toBeVisible();
    await expect(page.getByText('1,284 people').filter({ visible: true }).first()).toBeVisible();
    await expect(page.getByText('EUDI Wallet').filter({ visible: true }).first()).toBeVisible();
    await capture(page, 'people');
    await page.getByRole('button', { name: /^u7Q2kXmN4c/ }).click();
    const sheet = page.getByRole('dialog', { name: 'Person' });
    await expect(sheet.getByText('Remembered consents')).toBeVisible();
    await expect(sheet.getByText('Ward Board')).toBeVisible();
    await capture(page, 'person-sheet');
    await sheet.getByRole('button', { name: 'Actions for Ward Board' }).click();
    await page.getByRole('menuitem', { name: 'Revoke grant' }).click();
    await expect(page.getByText('Ward Board can no longer use this grant.', { exact: false })).toBeVisible();
});

test('the sessions and tokens', async ({ page }) => {
    await signIn(page);
    await page.goto('/sessions');
    await expect(page.getByRole('heading', { level: 1, name: 'Sessions and tokens' })).toBeVisible();
    await expect(page.getByRole('cell', { name: 'G-81F2' })).toBeVisible();
    await capture(page, 'sessions');
    await page.getByRole('link', { name: /^Access tokens/ }).click();
    await expect(page.getByRole('cell', { name: 'AT-9F21' })).toBeVisible();
    await capture(page, 'sessions-access');
    await page.getByRole('link', { name: /^Refresh tokens/ }).click();
    await expect(page.getByText('Each use returns a new refresh token')).toBeVisible();
    await capture(page, 'sessions-refresh');
    await page.getByRole('link', { name: /^Provider sessions/ }).click();
    await expect(page.getByText('Not known yet').filter({ visible: true }).first()).toBeVisible();
    await capture(page, 'sessions-provider');
});

test('the scopes, a scope and the consent wording', async ({ page }) => {
    await signIn(page);
    await page.goto('/scopes');
    await expect(page.getByRole('heading', { level: 1, name: 'Scopes' })).toBeVisible();
    await expect(page.getByText('Measurements and test results').filter({ visible: true }).first()).toBeVisible();
    await capture(page, 'scopes');
    await page.getByRole('button', { name: 'user/Observation.rs' }).click();
    await expect(page.getByRole('dialog').getByText('Apps that may ask for it')).toBeVisible();
    await capture(page, 'scope');
    await page.keyboard.press('Escape');
    await page.getByRole('link', { name: 'Preview consent wording' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Consent wording' })).toBeVisible();
    await expect(page.getByText('Allow Ward Board to use your data?')).toBeVisible();
    await capture(page, 'scope-preview');
});

test('the roles', async ({ page }) => {
    await signIn(page);
    await page.goto('/roles');
    await expect(page.getByRole('heading', { level: 1, name: 'Roles' })).toBeVisible();
    await expect(
        page.getByRole('main').getByText('realm_access.roles').filter({ visible: true }).first(),
    ).toBeVisible();
    await capture(page, 'roles');
});

test('the settings', async ({ page }) => {
    await signIn(page);
    await page.goto('/settings');
    const main = page.getByRole('main');
    await expect(main.getByRole('heading', { level: 1, name: 'Settings' })).toBeVisible();
    await expect(main.getByText('Acme Hospital')).toBeVisible();
    await expect(main.getByText('5 min')).toBeVisible();
    await capture(page, 'settings');
});

test('the identity providers and one provider', async ({ page }) => {
    await signIn(page);
    await page.goto('/upstreams');
    const main = page.getByRole('main');
    await expect(main.getByRole('heading', { level: 1, name: 'Identity providers' })).toBeVisible();
    await expect(main.getByText(/Partner region login's signing certificate expires on/)).toBeVisible();
    await capture(page, 'upstreams');
    await main.getByRole('link', { name: 'Details' }).first().click();
    await expect(main.getByRole('heading', { level: 1, name: 'Hospital account' })).toBeVisible();
    await expect(main.getByRole('link', { name: 'ward-board' })).toBeVisible();
    await capture(page, 'upstream');
});

test('the signing keys, a key and the public key set', async ({ page }) => {
    await signIn(page);
    await page.goto('/keys');
    const main = page.getByRole('main');
    await expect(main.getByRole('heading', { level: 1, name: 'Signing keys' })).toBeVisible();
    await expect(main.getByText(/The next RS256 key takes over on/)).toBeVisible();
    await capture(page, 'keys');
    await page.goto('/keys/9pLdx4Qe2mTsZa2W');
    await expect(main.getByRole('heading', { level: 1, name: '9pLd…Za2W' })).toBeVisible();
    await expect(main.getByText('RS256, 3072-bit')).toBeVisible();
    await capture(page, 'key');
    await page.goto('/keys/set');
    await expect(main.getByRole('heading', { level: 1, name: 'Public key set' })).toBeVisible();
    await expect(main.getByText('5 (2 RS256, 2 ML-DSA-65, 1 ES256)')).toBeVisible();
    await capture(page, 'key-set');
});

test('an audit event', async ({ page }) => {
    await signIn(page);
    await page.goto('/audit/5518');
    await expect(page.getByRole('heading', { level: 1, name: 'Grant revoked' })).toBeVisible();
    await expect(page.getByText('192.0.2.17')).toBeVisible();
    await expect(page.getByText('G-8172')).toBeVisible();
    await capture(page, 'audit-event');
});

test('the operator menu', async ({ page }, info) => {
    test.skip(info.project.name === 'phone', 'the phone draws the menu in the sidebar sheet');
    await signIn(page);
    await page.getByRole('button', { name: /Sam Example/ }).click();
    await expect(page.getByRole('menuitem', { name: 'Preferences' })).toBeVisible();
    await capture(page, 'operator-menu', { fullPage: false });
});

test('the command menu', async ({ page }, info) => {
    test.skip(info.project.name === 'phone', 'a phone has no keyboard');
    await signIn(page);
    await page.keyboard.press('ControlOrMeta+k');
    await expect(page.getByRole('dialog')).toBeVisible();
    await capture(page, 'command-menu', { fullPage: false });
});

test('the profile', async ({ page }) => {
    await signIn(page);
    await page.goto('/profile');
    await expect(page.getByRole('heading', { level: 1, name: 'Your account' })).toBeVisible();
    await expect(page.getByText('user/admin', { exact: true })).toBeVisible();
    await capture(page, 'profile');
});

test('the preferences', async ({ page }) => {
    await signIn(page);
    await page.goto('/preferences');
    await expect(page.getByRole('heading', { level: 1, name: 'Preferences' })).toBeVisible();
    await capture(page, 'preferences');
});

test('help', async ({ page }) => {
    await signIn(page);
    await page.goto('/help');
    await expect(page.getByRole('heading', { level: 1, name: 'Help' })).toBeVisible();
    await capture(page, 'help');
});

test('a page that does not exist, in the console frame', async ({ page }) => {
    await signIn(page);
    await page.goto('/no-such-operator-page');
    await expect(page.getByRole('heading', { level: 1, name: 'This page does not exist' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Back to the overview' })).toBeVisible();
    await capture(page, 'operator-not-found');
});

test('an operator page without a session goes to the sign-in', async ({ page }) => {
    const answer = await page.request.get('/', { maxRedirects: 0 });
    expect(answer.status()).toBe(303);
    expect(answer.headers().location).toBe('/sign-in');
});

test('the session-expired page', async ({ page }) => {
    await page.goto('/session-expired');
    await expect(page.getByRole('link', { name: 'Sign in again' })).toBeVisible();
    await capture(page, 'session-expired');
});
