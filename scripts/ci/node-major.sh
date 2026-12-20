#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# Fails when the Node.js major of the console image base differs from the
# major docs/VERSIONS.md records in its "FerroSMART console image base" row.
# The base is `cgr.dev/chainguard/node:latest` by digest, and `latest` moves
# to a new major when Chainguard moves it, so a digest bump that changes the
# SSR runtime's major fails here until the row and `.node-version` move with
# it (#1366). Runs `node --version` in the base through docker. No
# specification governs this: our own design.
#
# Usage: scripts/ci/node-major.sh
#        scripts/ci/node-major.sh --self-test
set -euo pipefail

dockerfile="docker/ferrosmart-console/Dockerfile"

# Prints the major the row text on stdin records ("the Node.js 26 runtime").
recorded_major() {
  grep -oE 'the Node\.js [0-9]+ runtime' | head -n1 | grep -oE '[0-9]+'
}

# Prints the major of a `node --version` line on stdin ("v26.15.1").
running_major() {
  sed -nE 's/^v([0-9]+)\.[0-9]+\.[0-9]+$/\1/p' | head -n1
}

self_test() {
  local got
  got="$(printf '| FerroSMART console image base | x, the Node.js 26 runtime (Wolfi) |\n' | recorded_major)"
  [[ "$got" == 26 ]] || { echo "node-major: self-test FAILED: the row reads $got" >&2; exit 1; }
  got="$(printf '| FerroSMART console image base | x, Node.js on Wolfi |\n' | recorded_major || true)"
  [[ -z "$got" ]] || { echo "node-major: self-test FAILED: a row with no major reads $got" >&2; exit 1; }
  got="$(printf 'v27.0.0\n' | running_major)"
  [[ "$got" == 27 ]] || { echo "node-major: self-test FAILED: v27.0.0 reads $got" >&2; exit 1; }
  got="$(printf 'node: not found\n' | running_major)"
  [[ -z "$got" ]] || { echo "node-major: self-test FAILED: an error line reads $got" >&2; exit 1; }
  echo "node-major: self-test passed"
}

if [[ "${1:-}" == --self-test ]]; then
  self_test
  exit 0
fi
[[ $# -eq 0 ]] || { sed -n '/^# Usage:/,/^$/p' "$0" >&2; exit 2; }

want="$(grep -F '| FerroSMART console image base |' docs/VERSIONS.md | recorded_major || true)"
[[ -n "$want" ]] || { echo "node-major: docs/VERSIONS.md records no Node.js major for the console image base" >&2; exit 1; }
image="$(sed -nE 's/^FROM (cgr\.dev\/chainguard\/node[^ ]*@sha256:[0-9a-f]{64}).*/\1/p' "$dockerfile" | head -n1)"
[[ -n "$image" ]] || { echo "node-major: $dockerfile is not built on cgr.dev/chainguard/node by digest" >&2; exit 1; }
version="$(docker run --rm --pull missing --entrypoint /usr/bin/node "$image" --version)"
got="$(running_major <<< "$version" || true)"
[[ -n "$got" ]] || { echo "node-major: the base answered '$version', not a Node.js version" >&2; exit 1; }
if [[ "$got" != "$want" ]]; then
  echo "node-major: the console image base runs Node.js $version, major $got; docs/VERSIONS.md records major $want." >&2
  echo "node-major: move the row, app/ferrosmart-console/.node-version and the digest together, or pin a digest of major $want." >&2
  exit 1
fi
echo "node-major: the console image base runs Node.js $version, the major $want docs/VERSIONS.md records"
