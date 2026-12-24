// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { readFile } from 'node:fs/promises';

const changelog = new URL('../../app/ferrosmart/CHANGELOG.md', import.meta.url);

/** The newest release of FerroSMART and its day, which the release pull request writes into the changelog. */
export async function release() {
  const [, version, published] =
    (await readFile(changelog, 'utf8')).match(/^## \[(\d+\.\d+\.\d+)\] - (\d{4}-\d{2}-\d{2})$/m) ?? [];
  if (!version) throw new Error(`${changelog.pathname} names no release`);
  return { version, published };
}
