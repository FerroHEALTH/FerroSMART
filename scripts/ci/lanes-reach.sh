#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# Prints, as a JSON array, the end-to-end lanes of ci.yml a change reaches:
# `upstream` (the Keycloak, ZITADEL and third-party FHIR launches), `oidf`
# (the OpenID Foundation suite), `verifier` (the suite's OpenID4VP verifier
# plans) and `inferno` (the Inferno SMART App Launch kit). Every lane runs on
# an event other than a pull request, and on a pull request whose Cargo.lock
# change reaches what the lanes measure (scripts/checks/lock-reaches.sh). No
# specification governs this: our own design.
#
# Usage: scripts/ci/lanes-reach.sh <event> <base> <head>
#        scripts/ci/lanes-reach.sh --self-test
set -euo pipefail

all='["upstream","oidf","verifier","inferno"]'

# Prints the lanes one path reaches, one per line.
reaches() {
  case "$1" in
    app/ferrosmart/* | app/ferrosmart-console/* | crates/ferrohealth-smart/src/* | .github/workflows/ci.yml | \
      docs/VERSIONS.md | scripts/ci/lanes-reach.sh | scripts/idp/console.sh | scripts/idp/authorize.sh)
      printf '%s\n' upstream oidf verifier inferno
      ;;
    scripts/idp/* | tools/zitadel-fhir-user/*) echo upstream ;;
    scripts/oidf/* | docs/specs/oidf-conformance-suite/*) printf '%s\n' oidf verifier ;;
    scripts/inferno/*) echo inferno ;;
    *) ;;
  esac
}

# Prints the JSON array of the lanes the paths on stdin reach, in the order
# of `all`.
lanes() {
  local hit
  hit="$(while IFS= read -r path; do reaches "$path"; done | sort -u)"
  jq -cn --arg hit "$hit" --argjson all "$all" '$all | map(select(. as $l | $hit | split("\n") | index($l)))'
}

self_test() {
  local got
  got="$(printf 'README.md\n' | lanes)"
  [[ "$got" == '[]' ]] || { echo "lanes-reach: self-test FAILED: README reaches $got" >&2; exit 1; }
  got="$(printf 'scripts/inferno/lane.sh\nscripts/idp/keycloak-launch.sh\n' | lanes)"
  [[ "$got" == '["upstream","inferno"]' ]] || { echo "lanes-reach: self-test FAILED: two scripts reach $got" >&2; exit 1; }
  got="$(printf 'scripts/idp/console.sh\n' | lanes)"
  [[ "$got" == "$all" ]] || { echo "lanes-reach: self-test FAILED: the console's lane script reaches $got" >&2; exit 1; }
  got="$(printf 'app/ferrosmart/src/main.rs\n' | lanes)"
  [[ "$got" == "$all" ]] || { echo "lanes-reach: self-test FAILED: the server reaches $got" >&2; exit 1; }
  got="$(printf 'docs/specs/oidf-conformance-suite/PROVENANCE.md\n' | lanes)"
  [[ "$got" == '["oidf","verifier"]' ]] || { echo "lanes-reach: self-test FAILED: the suite corpus reaches $got" >&2; exit 1; }
  echo "lanes-reach: self-test passed"
}

if [[ "${1:-}" == --self-test ]]; then
  self_test
  exit 0
fi
[[ $# -eq 3 ]] || { sed -n '/^# Usage:/,/^$/p' "$0" >&2; exit 2; }
event="$1" base="$2" head="$3"

if [[ "$event" != pull_request ]]; then
  echo "$all"
  exit 0
fi
found="$(git diff --name-only "$base...$head" | lanes)"
if [[ "$found" != "$all" ]] && bash "$(dirname "${BASH_SOURCE[0]}")/../checks/lock-reaches.sh" "$base" "$head" >&2; then
  found="$all"
fi
echo "$found"
