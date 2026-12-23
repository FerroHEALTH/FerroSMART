#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# An operator's sign-in to the console at FerroSMART, as a browser without
# script would take it (docs/architecture.md §13.27, The operator console):
# from the console's `/sign-in` through FerroSMART's authorization endpoint,
# the provider's login form and, for a person with no `fhirUser`, the
# console's consent page (scripts/idp/authorize.sh), back to the console's
# `/auth/callback`, then the overview. It prints one JSON object, the
# overview's HTTP status and its Inertia page object:
# `{"status": 200, "page": {"component": "Overview", ...}}`. No
# specification governs the driver: our own design.
#
#   scripts/idp/operator-sign-in.sh LOGIN <console_url>
#
# CURL_CA_BUNDLE names a private root.
# LOGIN names how the provider's login is answered (scripts/idp/authorize.sh).
# The person is read from LAUNCH_USER and LAUNCH_PASSWORD. It needs bash,
# curl, sed and jq.
set -euo pipefail

[[ "$#" -eq 2 ]] || {
  echo "usage: scripts/idp/operator-sign-in.sh LOGIN <console_url>" >&2
  exit 2
}
login=$1 console=$2

jar="$(mktemp)"
trap 'rm -f "$jar"' EXIT

fail() {
  echo "operator-sign-in: $*" >&2
  exit 1
}

# The location a request answers with, refusing anything but a redirect.
redirect() {
  local location
  location=$(curl -sS -c "$jar" -b "$jar" -o /dev/null -w '%{redirect_url}' "$1")
  [[ -n "$location" ]] || fail "expected a redirect from $1"
  printf '%s\n' "$location"
}

# 1. The sign-in page sends the browser to the console's login, which keeps
#    the pending sign-in in its cookie and sends it on to FerroSMART.
location=$(redirect "$console/sign-in")
[[ "$location" = "$console/login" ]] || fail "the sign-in page sent the browser to $location"
location=$(redirect "$location")
case "$location" in */authorize\?*) ;; *) fail "the login did not go on to FerroSMART: $location" ;; esac

# 2. The person's part, which ends in the redirect back to the console.
location=$("$(dirname "$0")/authorize.sh" "$login" "$location")
case "$location" in "$console/auth/callback?"*) ;; *) fail "FerroSMART did not return to the console: $location" ;; esac

# 3. The callback redeems the code and starts the session.
location=$(redirect "$location")
[[ "$location" = "$console/" ]] || fail "the callback sent the browser to $location"

# 4. The overview, rendered on the server.
page=$(curl -sS -c "$jar" -b "$jar" -w '\n%{http_code}' "$console/")
status=${page##*$'\n'}
page=${page%$'\n'*}
# NOTE: Inertia protocol, The initial page visit: the page object is the
# JSON of the root view's `<script data-page="app">` element.
props=$(sed -n 's#.*<script data-page="app" type="application/json">\(.*\)</script><div[^>]* id="app">.*#\1#p' <<< "$page")
[[ -n "$props" ]] || fail "the console answered $status with no page object"
jq -c --argjson status "$status" '{status: $status, page: .}' <<< "$props"
