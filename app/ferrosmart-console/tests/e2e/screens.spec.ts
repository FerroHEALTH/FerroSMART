// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { expect, test } from '@playwright/test';

import { capture, captureState } from './capture';

/** An invented challenge of each kind the stub FerroSMART answers. */
const challenge = (kind: string) => `/interaction?challenge=${kind}-challenge-for-the-screens`;

/** A reason as long as a busy clinician types one, which the field shows over several lines. */
const longReason =
    'Brought in unconscious by ambulance after a fall from a ladder at home. ' +
    'The neighbour knows of blood thinners and an allergy, but no names. ' +
    'The surgeon needs the medication list and the allergies before the operation starts.';

test('the sign-in chooser', async ({ page }) => {
    await page.goto(challenge('login'));
    await expect(page.getByRole('heading', { level: 1, name: 'Sign in to Ward Board' })).toBeVisible();
    await expect(page.getByRole('radio', { name: /Hospital account/ })).toBeChecked();
    await expect(page.locator('input[type="password"]')).toHaveCount(0);
    await capture(page, 'sign-in');
});

test('the sign-in chooser says that an app registered itself and was not checked', async ({ page }) => {
    await page.goto(challenge('selflogin'));
    await expect(page.getByText(/registered itself\. No administrator has checked it\./)).toBeVisible();
    await capture(page, 'sign-in-self-registered');
});

test('a chosen account goes back to FerroSMART', async ({ page }) => {
    await page.goto(challenge('login'));
    await page.getByRole('radio', { name: /EUDI Wallet/ }).check();
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page).toHaveURL('http://127.0.0.1:18080/returned');
});

test('the sign-in chooser works from the keyboard', async ({ page }, info) => {
    test.skip(info.project.name === 'phone', 'a phone has no keyboard');
    await page.goto(challenge('login'));
    await page.getByRole('radio', { name: /Hospital account/ }).focus();
    await page.keyboard.press('ArrowDown');
    await expect(page.getByRole('radio', { name: /EUDI Wallet/ })).toBeChecked();
    await page.keyboard.press('Tab');
    await expect(page.getByRole('button', { name: 'Continue' })).toBeFocused();
});

test('the logout confirmation', async ({ page }) => {
    await page.goto(challenge('logout'));
    await expect(page.getByRole('heading', { level: 1, name: 'Log out of Example Hospital?' })).toBeVisible();
    const apps = page.getByRole('list', { name: 'Your apps' });
    await expect(apps.getByRole('listitem')).toHaveCount(3);
    await expect(apps.getByRole('listitem').filter({ hasText: 'Ward Board' })).toContainText('Stops now');
    await expect(apps.getByRole('listitem').filter({ hasText: 'Medication Review' })).toContainText(
        'Keeps working while you are away',
    );
    await expect(page.getByText('Ward Board asked to log you out.')).toBeVisible();
    await capture(page, 'logout-confirm');
});

test('the no-access page', async ({ page }) => {
    await page.goto(challenge('noscope'));
    await expect(page.getByRole('link', { name: 'Return to Ward Board' })).toBeVisible();
    await expect(
        page.getByRole('heading', { level: 1, name: 'Ward Board needs a role you do not have' }),
    ).toBeVisible();
    await expect(page.getByText('A role that would: ward-nurse, clinician.')).toBeVisible();
    await capture(page, 'no-access');
});

test('the no-access page of an app this server does not allow what it asks', async ({ page }) => {
    await page.goto(challenge('notallowed'));
    await expect(
        page.getByRole('heading', { level: 1, name: 'Ward Board asks for access this server does not give it' }),
    ).toBeVisible();
    await expect(page.getByText('a role you do not have')).toHaveCount(0);
    await expect(page.getByRole('link', { name: 'Return to Ward Board' })).toBeVisible();
    await capture(page, 'no-access-app');
});

test('the error page of an unregistered redirect', async ({ page }) => {
    await page.goto(challenge('redirect'));
    await expect(page.getByRole('heading', { level: 1, name: 'This app is not registered here' })).toBeVisible();
    await capture(page, 'error');
});

test('the ended page', async ({ page }) => {
    await page.goto(challenge('gone'));
    await expect(page.getByRole('heading', { level: 1, name: 'This sign-in has ended' })).toBeVisible();
    await capture(page, 'expired');
});

test('the signed-out page', async ({ page }) => {
    await page.goto('/signed-out');
    await capture(page, 'signed-out');
});

test('the stayed page', async ({ page }) => {
    await page.goto('/stayed');
    await expect(page.getByRole('heading', { level: 1, name: 'You are still logged in' })).toBeVisible();
    await capture(page, 'stayed');
});

test('the not-found page', async ({ page }) => {
    await page.goto('/no-such-page');
    await capture(page, 'not-found');
});

test('the page speaks Dutch when the person picks it', async ({ page }) => {
    await page.goto(challenge('login'));
    await page.getByRole('combobox').click();
    await page.getByRole('option', { name: 'Nederlands' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Inloggen bij Ward Board' })).toBeVisible();
});

test('every answer is no-store, refuses framing and runs scripts by their nonce', async ({ page }) => {
    const answer = await page.goto(challenge('login'));
    const headers = answer?.headers() ?? {};
    expect(headers['cache-control']).toBe('no-store');
    expect(headers['x-frame-options']).toBe('DENY');
    const policy = headers['content-security-policy'] ?? '';
    expect(policy).toContain("script-src 'nonce-");
    expect(policy).toContain("frame-ancestors 'none'");
    expect(policy).toContain("form-action 'self' http://127.0.0.1:18080");
    expect(policy).not.toContain("'unsafe-eval'");
});

test('the consent page', async ({ page }) => {
    await page.goto(challenge('consent'));
    await expect(page.getByRole('heading', { level: 1, name: 'Allow Ward Board to use your data?' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Allow', exact: true })).toBeVisible();
    await expect(page.locator('[data-slot="notice-band"]')).toHaveCount(0);
    await capture(page, 'consent');
});

test('the consent page says above the scopes that an app registered itself', async ({ page }) => {
    await page.goto(challenge('selfconsent'));
    const notice = page.locator('[data-slot="notice-band"]');
    await expect(notice).toContainText('registered itself with this server');
    await expect(notice).toContainText('No administrator has checked them.');
    const [note, scopes] = [await notice.boundingBox(), await page.getByRole('checkbox').first().boundingBox()];
    expect((note?.y ?? 0) + (note?.height ?? 0)).toBeLessThanOrEqual(scopes?.y ?? 0);
    await capture(page, 'consent-self-registered');
});

test('the consent page says above the scopes that the record was merged into another', async ({ page }) => {
    await page.goto(challenge('mergedrecord'));
    const notice = page.locator('[data-slot="notice-band"]');
    await expect(notice).toContainText('Ward Board gets an old record of yours, and it may not be complete.');
    await expect(notice).toContainText('merged into another one');
    const [note, scopes] = [await notice.boundingBox(), await page.getByRole('checkbox').first().boundingBox()];
    expect((note?.y ?? 0) + (note?.height ?? 0)).toBeLessThanOrEqual(scopes?.y ?? 0);
    await captureState(page, 'consent-merged-record');
});

test('a representative types a number, and opens the record it finds', async ({ page }) => {
    await page.goto(challenge('represent'));
    await expect(page.getByRole('heading', { level: 1, name: 'Whose record do you want to open?' })).toBeVisible();
    await expect(page.getByLabel('Name', { exact: true })).toHaveCount(0);
    await captureState(page, 'represent');
    await page.getByLabel('Number', { exact: true }).fill('SYNTHETIC-700-341');
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await page.getByRole('radio', { name: /Number ending in 341/ }).check();
    await captureState(page, 'represent-found');
    await page.getByRole('button', { name: 'Continue', exact: true }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Allow Ward Board to use this record?' })).toBeVisible();
    await expect(page.getByText(/your data/)).toHaveCount(0);
    await expect(page.getByText('Number ending in 341')).toBeVisible();
    await expect(page.getByText('The access log will show your name.')).toBeVisible();
    await expect(page.getByRole('switch')).toHaveCount(0);
    await captureState(page, 'represent-consent');
});

test('a number that opens nothing gets one answer, and too many of them another', async ({ page }) => {
    await page.goto(challenge('represent'));
    await page.getByLabel('Number', { exact: true }).fill('nobody');
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await expect(page.getByText(/You cannot open this record\. If you act for this person, ask/)).toBeVisible();
    await captureState(page, 'represent-none');
    await page.getByLabel('Number', { exact: true }).fill('limited');
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await expect(page.getByText('You tried too many numbers that opened no record.')).toBeVisible();
    await expect(page.getByText(/You cannot open this record/)).toHaveCount(0);
    await captureState(page, 'represent-limited');
});

test('a representative finds the records they opened lately by the end of the number', async ({ page }) => {
    await page.goto(challenge('represent'));
    await page.getByRole('tab', { name: 'Chosen lately' }).click();
    await expect(page.getByRole('radio', { name: /Number ending in 872/ })).toBeVisible();
    await captureState(page, 'represent-recent');
});

test('the representative page in Dutch', async ({ page }) => {
    await page.goto(challenge('representnl'));
    await expect(page.getByRole('heading', { level: 1, name: 'Wiens dossier wilt u openen?' })).toBeVisible();
    await page.getByLabel('Nummer', { exact: true }).fill('nobody');
    await page.getByRole('button', { name: 'Zoeken', exact: true }).click();
    await expect(page.getByText(/U kunt dit dossier niet openen/)).toBeVisible();
    await captureState(page, 'represent-nl');
});

test('a launch from the EHR tells a representative that it is for one record', async ({ page }) => {
    await page.goto(challenge('representlaunch'));
    await expect(page.getByRole('heading', { level: 1, name: 'Allow Ward Board to use this record?' })).toBeVisible();
    await expect(page.getByText('This launch is for one record, whose server lets you open it.')).toBeVisible();
    await captureState(page, 'represent-launch');
});

test('the page of a record that a representative may not open', async ({ page }) => {
    await page.goto(challenge('recordrefused'));
    await expect(page.getByRole('heading', { level: 1, name: 'You cannot open this record' })).toBeVisible();
    await captureState(page, 'record-refused');
});

test('the decision after a chosen patient says that an app registered itself', async ({ page }) => {
    await page.goto(challenge('selfpicker'));
    await page.getByRole('combobox', { name: 'Purpose of use' }).click();
    await page.getByRole('option', { name: 'Treatment', exact: true }).click();
    await page.getByRole('tab', { name: 'Chosen lately' }).click();
    await page.getByRole('radio', { name: /^Jordan Sample(?!-)/ }).check();
    await page.getByRole('button', { name: 'Continue with Jordan Sample' }).click();
    await page.getByRole('button', { name: 'Continue without an encounter' }).click();
    await expect(page.locator('[data-slot="notice-band"]')).toContainText('No administrator has checked them.');
    await capture(page, 'picker-consent-self-registered');
});

test('an unticked scope is counted on Allow, and Allow goes back to FerroSMART', async ({ page }) => {
    await page.goto(challenge('consent'));
    await page.getByRole('checkbox', { name: 'Patient · Care plans' }).click();
    await page.getByRole('button', { name: 'Allow 3 of 4' }).click();
    await expect(page).toHaveURL('http://127.0.0.1:18080/returned');
});

test('the step-up page', async ({ page }) => {
    await page.goto(challenge('stepup'));
    await expect(page.getByRole('heading', { level: 1, name: 'Your login is not strong enough here' })).toBeVisible();
    await expect(page.getByRole('radio', { name: /Hospital account with second step/ })).toBeChecked();
    await capture(page, 'step-up');
});

test('cancel on the step-up goes back to FerroSMART', async ({ page }) => {
    await page.goto(challenge('stepup'));
    await page.getByRole('button', { name: 'Cancel' }).click();
    await expect(page).toHaveURL('http://127.0.0.1:18080/returned');
});

test('the connected apps page', async ({ page }) => {
    await page.goto(challenge('manage'));
    await expect(page.getByRole('heading', { level: 1, name: 'Connected apps' })).toBeVisible();
    await expect(page.getByText('Medication Review')).toBeVisible();
    await expect(page.getByText('Medication orders: create, read, update, delete, search')).toBeVisible();
    await expect(page.getByText('On http://127.0.0.1:18080/openehr')).toBeVisible();
    await expect(page.getByText('what it already holds ends within 5 minutes.')).toBeVisible();
    const visit = page.getByRole('listitem').filter({ hasText: 'Regional Discharge Summary Viewer' });
    await expect(visit.getByText('Connected now', { exact: true })).toBeVisible();
    await expect(
        visit.getByText('Its access ends by itself within 5 minutes, and it asks again next time.'),
    ).toBeVisible();
    const row = page.getByRole('listitem').filter({ hasText: 'Your organisation registered this app' });
    await expect(row.getByText(/it works again the next time you sign in to it\.$/)).toHaveCSS(
        '-webkit-line-clamp',
        'none',
    );
    const rowBox = await row.boundingBox();
    const buttonBox = await row.getByRole('button', { name: 'Disconnect' }).boundingBox();
    expect(rowBox && buttonBox && buttonBox.y - rowBox.y < 24, 'Disconnect sits on the first line of its row').toBe(
        true,
    );
    const first = page.getByRole('listitem').filter({ hasText: 'Ward Board' });
    const nameBox = await first.getByText('Ward Board', { exact: true }).boundingBox();
    const badgeBox = await first.getByText('Connected now', { exact: true }).boundingBox();
    expect(
        nameBox &&
            badgeBox &&
            (badgeBox.x - (nameBox.x + nameBox.width) >= 4 || badgeBox.y >= nameBox.y + nameBox.height),
        'the app name keeps a gap before its status badge',
    ).toBe(true);
    await capture(page, 'connected-apps');
});

test('disconnect asks first, then goes back with a notice', async ({ page }) => {
    await page.goto(challenge('manage'));
    await page.getByRole('button', { name: 'Disconnect' }).nth(1).click();
    await expect(page.getByRole('alertdialog', { name: 'Disconnect Medication Review?' })).toBeVisible();
    await expect(page.getByText('Access it already holds ends within 5 minutes.')).toBeVisible();
    await capture(page, 'connected-apps-disconnect');
    await page.getByRole('alertdialog').getByRole('button', { name: 'Disconnect' }).click();
    await expect(page.getByText('The app is disconnected.')).toBeVisible();
});

test('done ends the visit', async ({ page }) => {
    await page.goto(challenge('manage'));
    await page.getByRole('button', { name: 'Done' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Your choices are saved' })).toBeVisible();
    await capture(page, 'manage-done');
});

test('the launch picker asks the purpose before a search', async ({ page }) => {
    await page.goto(challenge('picker'));
    await expect(page.getByRole('heading', { level: 1, name: 'Choose a patient' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Search', exact: true })).toBeDisabled();
    await page.getByRole('combobox', { name: 'Purpose of use' }).click();
    await page.getByRole('option', { name: 'Treatment', exact: true }).click();
    await page.getByLabel('Name').fill('Sample');
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await expect(page.getByText('4 patients found')).toBeVisible();
    await page.getByRole('radio', { name: /^Jordan Sample(?!-)/ }).check();
    await expect(page.getByText('MRN-400-118')).toHaveCount(0);
    await capture(page, 'picker');
});

test('a merged record is no choice, and offers the one in use', async ({ page }) => {
    await page.goto(challenge('picker'));
    await page.getByRole('combobox', { name: 'Purpose of use' }).click();
    await page.getByRole('option', { name: 'Treatment', exact: true }).click();
    await page.getByLabel('Name').fill('Sample');
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await expect(page.getByRole('radio', { name: /Alex Sampleton.*Inactive/ })).toBeEnabled();
    await expect(page.getByRole('radio', { name: /Jordan Sample-Test/ })).toHaveCount(0);
    await expect(page.getByText('Merged', { exact: true })).toBeVisible();
    await expect(page.getByText(/This record is now part of Jordan Sample, born/)).toBeVisible();
    await page.getByRole('button', { name: 'Use the record of Jordan Sample' }).click();
    await expect(page.getByRole('button', { name: 'Continue with Jordan Sample' })).toBeEnabled();
});

test('a search with more patients than it shows says so, and a failed one shows none', async ({ page }) => {
    await page.goto(challenge('picker'));
    await page.getByRole('combobox', { name: 'Purpose of use' }).click();
    await page.getByRole('option', { name: 'Treatment', exact: true }).click();
    await page.getByLabel('Name').fill('Many');
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await expect(page.getByText('More patients match than the 20 shown here.')).toBeVisible();
    await expect(page.getByText('20 patients found')).toHaveCount(0);
    await capture(page, 'picker-more');
    await page.getByLabel('Name').fill('Broken');
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await expect(page.getByText('The search could not run.')).toBeVisible();
    await expect(page.getByRole('radio')).toHaveCount(0);
    await expect(page.getByText('More patients match')).toHaveCount(0);
    await page.getByLabel('Name').fill('Closed');
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await expect(page.getByText('You do not have access to this patient.')).toBeVisible();
    await expect(page.getByText('The search could not run.')).toHaveCount(0);
    await captureState(page, 'picker-denied');
});

test('the launch picker asks why when the record server wants a reason, and looks the number up again', async ({
    page,
}) => {
    await page.goto(challenge('openehr'));
    await page.getByRole('combobox', { name: 'Purpose of use' }).click();
    await page.getByRole('option', { name: 'Emergency treatment' }).click();
    const number = page.getByLabel('Identifier', { exact: true });
    const search = page.getByRole('button', { name: 'Search', exact: true });
    const why = page.getByLabel('Why do you open this record?');
    await number.fill('calm-341');
    await search.click();
    await expect(page.getByRole('radio', { name: /Number ending in 341/ })).toBeVisible();
    await expect(why).toHaveCount(0);

    await number.fill('ask-341');
    await search.click();
    await expect(page.getByText('The record server asks why you open this record.')).toBeVisible();
    await expect(page.getByText('You do not have access to this patient.')).toHaveCount(0);
    await expect(page.getByRole('radio')).toHaveCount(0);
    await expect(why).toBeFocused();
    await expect(search).toBeDisabled();
    await captureState(page, 'picker-reason');
    await why.fill('   ');
    await expect(search).toBeDisabled();
    await why.fill('a'.repeat(1001));
    await expect(page.getByText('Use at most 1000 characters.')).toBeVisible();
    await expect(search).toBeDisabled();
    await why.fill(longReason);
    await expect(page.getByText(`${longReason.length} of 1000 characters.`)).toBeVisible();
    await captureState(page, 'picker-reason-long');

    await page.getByRole('button', { name: 'Use another number' }).click();
    await expect(number).toBeFocused();
    await expect(number).toHaveValue('');
    await expect(why).toHaveCount(0);
    await number.fill('ask-341');
    await search.click();
    await expect(why).toHaveValue('');
    await why.fill('Unconscious at the border');
    await search.click();
    await page.getByRole('radio', { name: /Number ending in 341/ }).check();
    await expect(why).toHaveCount(0);
    await captureState(page, 'picker-reason-found');
    await page.getByRole('button', { name: 'Continue', exact: true }).click();
    await page.getByRole('button', { name: 'Allow', exact: true }).click();
    await expect(page).toHaveURL('http://127.0.0.1:18080/returned');
    const decided = await (await page.request.get('http://127.0.0.1:18080/decided')).json();
    expect(decided.body).toMatchObject({ reason: 'Unconscious at the border' });
});

test('a record that stays closed with a reason is a refusal, and the next number starts without one', async ({
    page,
}) => {
    await page.goto(challenge('openehr'));
    await page.getByRole('combobox', { name: 'Purpose of use' }).click();
    await page.getByRole('option', { name: 'Treatment', exact: true }).click();
    await page.getByLabel('Identifier', { exact: true }).fill('ask-closed');
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await page.getByLabel('Why do you open this record?').fill('Second opinion');
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await expect(page.getByText('You do not have access to this patient.')).toBeVisible();
    await expect(page.getByLabel('Why do you open this record?')).toHaveCount(0);
});

test('the question why in Dutch', async ({ page }) => {
    await page.goto(challenge('openehrnl'));
    await page.getByRole('combobox', { name: 'Doel van gebruik' }).click();
    await page.getByRole('option', { name: 'Emergency treatment' }).click();
    await page.getByLabel('Identificatie', { exact: true }).fill('ask-341');
    await page.getByRole('button', { name: 'Zoeken', exact: true }).click();
    await expect(page.getByLabel('Waarom opent u dit dossier?')).toBeVisible();
    await page.getByLabel('Waarom opent u dit dossier?').fill('Bewusteloos binnengebracht, één arts aanwezig');
    await captureState(page, 'picker-reason-nl');
});

test('where the patient is found elsewhere, Allow asks why and then goes back with the reason', async ({ page }) => {
    await page.goto(challenge('paired'));
    await page.getByRole('combobox', { name: 'Purpose of use' }).click();
    await page.getByRole('option', { name: 'Treatment', exact: true }).click();
    await page.getByLabel('Name').fill('Sample');
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await page.getByRole('radio', { name: /^Jordan Sample(?!-)/ }).check();
    await page.getByRole('button', { name: 'Continue with Jordan Sample' }).click();
    const allow = page.getByRole('button', { name: 'Allow', exact: true });
    await allow.click();
    const why = page.getByLabel('Why do you open this record?');
    await expect(why).toBeVisible();
    await expect(allow).toBeDisabled();
    await captureState(page, 'picker-reason-allow');
    await page.getByRole('button', { name: 'Change' }).click();
    await page.getByLabel('Name').fill('Sample');
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await page.getByRole('radio', { name: /^Robin Sample/ }).check();
    await page.getByRole('button', { name: 'Continue with Robin Sample' }).click();
    await expect(why).toHaveCount(0);
    await allow.click();
    await why.fill('Second opinion');
    await allow.click();
    await expect(page).toHaveURL('http://127.0.0.1:18080/returned');
});

test('the launch picker lists the patients chosen lately', async ({ page }) => {
    await page.goto(challenge('picker'));
    await page.getByRole('tab', { name: 'Chosen lately' }).click();
    await page.getByRole('radio', { name: /^Jordan Sample(?!-)/ }).check();
    await capture(page, 'picker-recent');
});

test('the launch picker lists the patients assigned to the person', async ({ page }) => {
    await page.goto(challenge('picker'));
    await page.getByRole('tab', { name: 'Assigned to you' }).click();
    await page.getByRole('radio', { name: /Robin Sample/ }).check();
    await expect(page.getByText('More patients are assigned to you than the 3 shown here.')).toBeVisible();
    await capture(page, 'picker-assigned');
});

test('a reveal shows the identifier the console opens', async ({ page }) => {
    await page.goto(challenge('picker'));
    await page.getByRole('tab', { name: 'Chosen lately' }).click();
    await page.getByRole('button', { name: /Identifier of Jordan Sample/ }).click();
    await expect(page.getByText('MRN-400-118')).toBeVisible();
});

test('the picker walks the patient, the encounter and the decision, and Allow goes back', async ({ page }) => {
    await page.goto(challenge('picker'));
    await page.getByRole('combobox', { name: 'Purpose of use' }).click();
    await page.getByRole('option', { name: 'Treatment', exact: true }).click();
    await page.getByRole('tab', { name: 'Chosen lately' }).click();
    await page.getByRole('radio', { name: /^Jordan Sample(?!-)/ }).check();
    await page.getByRole('button', { name: 'Continue with Jordan Sample' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Choose an encounter' })).toBeVisible();
    await page.getByRole('radio', { name: /Inpatient stay/ }).check();
    await expect(page.getByText('Only the 2 latest encounters are shown.')).toBeVisible();
    await capture(page, 'picker-encounter');
    await page.getByRole('button', { name: 'Continue', exact: true }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Allow Ward Board to use your data?' })).toBeVisible();
    await expect(page.getByText('Treatment')).toBeVisible();
    await expect(page.getByText('Your organisation registered Ward Board for its staff')).toBeVisible();
    await expect(page.getByText('Patient · Measurements and test results: Read, Search')).toBeVisible();
    await expect(page.getByRole('checkbox')).toHaveCount(0);
    await capture(page, 'picker-consent');
    await page.getByRole('button', { name: 'Allow', exact: true }).click();
    await expect(page).toHaveURL('http://127.0.0.1:18080/returned');
});

test('a launch from the EHR says which patient it is for on every step', async ({ page }) => {
    await page.goto(challenge('ehrlaunch'));
    await expect(page.getByRole('heading', { level: 1, name: 'Choose an encounter' })).toBeVisible();
    await expect(page.getByText('Name not known')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Change' })).toHaveCount(0);
    await page.getByRole('radio', { name: /Inpatient stay/ }).check();
    await page.getByRole('button', { name: 'Continue', exact: true }).click();
    await expect(page.getByText('Name not known')).toBeVisible();
    await expect(page.getByText(/only where category is vital-signs/)).toBeVisible();
    await captureState(page, 'consent-ehr-launch');
});

test('the pages where a person decides about an app speak Dutch', async ({ page }) => {
    await page.goto(challenge('login'));
    await page.getByRole('combobox').click();
    await page.getByRole('option', { name: 'Nederlands' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Inloggen bij Ward Board' })).toBeVisible();
    await page.goto(challenge('manage'));
    await expect(page.getByRole('heading', { level: 1, name: 'Verbonden apps' })).toBeVisible();
    await expect(page.getByText('wat die al heeft stopt binnen 5 minuten.')).toBeVisible();
    await captureState(page, 'connected-apps-dutch');
    await page.getByRole('button', { name: 'Verbreken' }).nth(1).click();
    await expect(page.getByText('Toegang die de app al heeft stopt binnen 5 minuten.')).toBeVisible();
    await captureState(page, 'connected-apps-disconnect-dutch');
    await page.goto(challenge('ehrlaunch'));
    await page.getByRole('radio', { name: /Inpatient stay/ }).check();
    await page.getByRole('button', { name: 'Doorgaan', exact: true }).click();
    await expect(page.getByRole('heading', { level: 1, name: /toegang geven tot uw gegevens\?$/ })).toBeVisible();
    await captureState(page, 'consent-ehr-launch-dutch');
});

test('the wallet sign-in waits for the wallet on this device', async ({ page }) => {
    await page.goto(challenge('wallet'));
    await expect(page.getByRole('heading', { level: 1, name: 'Sign in with your EUDI Wallet' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Open wallet on this device' })).toHaveAttribute(
        'href',
        'http://127.0.0.1:18080/wallet',
    );
    await expect(page.locator('canvas, svg[aria-label*="QR"]')).toHaveCount(0);
    await capture(page, 'wallet');
});

test('the wallet sign-in says when the wallet presented', async ({ page }) => {
    await page.goto(challenge('presented'));
    await expect(page.getByRole('heading', { level: 1, name: 'Your wallet shared your data' })).toBeVisible();
    await capture(page, 'wallet-presented');
});
