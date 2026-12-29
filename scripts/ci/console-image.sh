#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# Fails when the console image holds npm, node-gyp or busybox, or when the
# package list a scanner reads from it (Wolfi's apk database) differs from the
# files in it (#1523): a listed package has every file it lists and its SBOM,
# a program in /usr/bin belongs to a listed package, and no link there points
# at nothing. It reads the image with the image's own Node.js, through docker.
# No specification governs this: our own design.
#
# Usage: scripts/ci/console-image.sh IMAGE
set -euo pipefail

[[ $# -eq 1 ]] || { sed -n '/^# Usage:/p' "$0" >&2; exit 2; }

docker run --rm --interactive --network none --entrypoint /usr/bin/node "$1" --input-type=commonjs - << 'JS'
const fs = require('node:fs');
const path = require('node:path');

const faults = [];
const packages = [];
const owned = new Set();
for (const record of fs.readFileSync('/usr/lib/apk/db/installed', 'utf8').split('\n\n')) {
    let name = '';
    let version = '';
    let folder = '';
    for (const line of record.split('\n')) {
        const value = line.slice(2);
        if (line.startsWith('P:')) name = value;
        if (line.startsWith('V:')) version = value;
        if (line.startsWith('F:')) folder = value;
        if (line.startsWith('R:')) {
            const file = path.join('/', folder, value);
            owned.add(file);
            if (!fs.lstatSync(file, { throwIfNoEntry: false })) faults.push(`${name} lists ${file}, which is not there`);
        }
    }
    if (name) packages.push({ name, sbom: `${name}-${version}.spdx.json` });
}
for (const { name } of packages) {
    if (/^(npm(-\d+)?|node-gyp|busybox)$/.test(name)) faults.push(`${name} is in the package list`);
}
if (!packages.some(({ name }) => /^nodejs(-\d+)?$/.test(name))) faults.push('the package list names no Node.js');
const sboms = new Set(packages.map(({ sbom }) => sbom));
for (const file of fs.readdirSync('/var/lib/db/sbom')) {
    if (!sboms.delete(file)) faults.push(`${file} is the SBOM of no listed package`);
}
for (const file of sboms) faults.push(`${file} is missing`);
for (const file of fs.readdirSync('/usr/bin')) {
    const program = path.join('/usr/bin', file);
    if (!owned.has(program)) faults.push(`${program} belongs to no listed package`);
    if (!fs.existsSync(program)) faults.push(`${program} points at nothing`);
}
for (const fault of faults) console.error(`console-image: ${fault}`);
if (faults.length > 0) process.exit(1);
console.log(`console-image: ${packages.length} packages, each with its files and its SBOM, and no npm, node-gyp or busybox`);
JS
