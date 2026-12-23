// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

/**
 * Saves the page as `screens/<project>/<name>.png` and holds it to WCAG 2.2 AA. An open menu is
 * captured in the viewport: a full-page capture resizes the page, which closes it.
 */
export async function capture(page: Page, name: string, { fullPage = true }: { fullPage?: boolean } = {}) {
    await page.waitForLoadState('networkidle');
    // A full-page capture photographs past the screen at scroll 0, where the phone action bar sits on
    // the first screen's edge, so a page that shows the bar is laid out in a screen as tall as itself.
    const screen = page.viewportSize();
    const tall = await page.evaluate(() => document.documentElement.scrollHeight);
    const stretch =
        fullPage &&
        screen !== null &&
        tall > screen.height &&
        (await page.locator('[data-slot="page-actions"]').isVisible());
    if (stretch && screen) await page.setViewportSize({ width: screen.width, height: tall });
    // A sheet or a dialog that still slides in is drawn where it comes to rest.
    await page.screenshot({
        path: `screens/${test.info().project.name}/${name}.png`,
        fullPage,
        animations: 'disabled',
    });
    if (stretch && screen) await page.setViewportSize(screen);
    const axe = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
    expect(axe.violations, `axe on ${name}`).toEqual([]);
}

/**
 * Saves a state of a page beside its usual one, such as an empty list, as
 * `screens/<project>/state-<name>.png`, held to WCAG as `capture` holds a screen. It is for the
 * review alone: the book shows the screens (`scripts/checks/book-screens.sh`).
 */
export async function captureState(page: Page, name: string) {
    await capture(page, `state-${name}`);
}
