#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# Builds the console's pages into app/ferrosmart-console/public/ once per
# job, as the release lane builds them, for a lane that runs the console
# beside FerroSMART (scripts/idp/console.sh). A job whose pages are built
# already skips the build. It needs the Node of
# app/ferrosmart-console/.node-version and npm. No specification governs
# this: our own design.
#
# Usage: scripts/ci/console-pages.sh
set -euo pipefail

console="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../app/ferrosmart-console" && pwd)"
[[ -f "$console/public/build/manifest.json" ]] && exit 0
cd "$console"
npm ci --ignore-scripts --no-audit --no-fund
npm run build
