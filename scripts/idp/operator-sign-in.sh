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
# `{"status": 200, "page": {"component": "Overview", ...}}`. With
# `--sign-out` the operator then logs out: from the console through
# FerroSMART, the console's confirmation and Keycloak's, back to the console's
# signed-out page. No specification governs the driver: our own design.
#
#   scripts/idp/operator-sign-in.sh LOGIN <console_url> [--sign-out]
#
# CURL_CA_BUNDLE names a private root.
# LOGIN names how the provider's login is answered (scripts/idp/authorize.sh).
# The person is read from LAUNCH_USER and LAUNCH_PASSWORD. It needs bash,
# curl, sed and jq.
set -euo pipefail

[[ "$#" -eq 2 || ("$#" -eq 3 && "$3" = --sign-out) ]] || {
  echo "usage: scripts/idp/operator-sign-in.sh LOGIN <console_url> [--sign-out]" >&2
  exit 2
}
login=$1 console=$2 sign_out=${3:-}

jar="$(mktemp)"
trap 'rm -f "$jar"' EXIT

fail() {
  echo "operator-sign-in: $*" >&2
  exit 1
}

# The location a request answers with, refusing anything but a redirect.
redirect() {
  local location
  location=$(curl -sS -c "$jar" -b "$jar" -o /dev/null -w '%{redirect_url}' "$@")
  [[ -n "$location" ]] || fail "expected a redirect from ${*: -1}"
  printf '%s\n' "$location"
}

# The value of the attribute `$3` in the first tag of `$1` that `$2` matches,
# or nothing.
attribute() {
  local page="$1" tag="$2" name="$3"
  grep -oE "$tag" <<< "$page" | head -1 | grep -oE "$name=\"[^\"]*\"" | head -1 |
    sed -E "s/^$name=\"//; s/\"$//; s/&amp;/\\&/g" || true
}

# 1. The sign-in page sends the browser to the console's login, which keeps
#    the pending sign-in in its cookie and sends it on to FerroSMART.
location=$(redirect "$console/sign-in")
[[ "$location" = "$console/login" ]] || fail "the sign-in page sent the browser to $location"
location=$(redirect "$location")
case "$location" in */authorize\?*) ;; *) fail "the login did not go on to FerroSMART: $location" ;; esac

# 2. The person's part, which ends in the redirect back to the console. It is
#    the same browser, so the provider knows the person again at the logout.
location=$(LAUNCH_COOKIES="$jar" "$(dirname "$0")/authorize.sh" "$login" "$location")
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
[[ -n "$sign_out" ]] || exit 0

# 5. Log out goes to FerroSMART, which asks the person to confirm on the
#    console's page (OpenID Connect RP-Initiated Logout 1.0 §2).
# NOTE: laravel-rust 0.5 csrf.md: a same-origin post carries Sec-Fetch-Site.
location=$(redirect -X POST -H 'Sec-Fetch-Site: same-origin' "$console/logout")
location=$(redirect "$location")
case "$location" in "$console/interaction?challenge="*) ;; *) fail "FerroSMART asked for no confirmation: ${location%%\?*}" ;; esac
page=$(curl -sS -c "$jar" -b "$jar" "$location")
token=$(attribute "$page" '<input[^>]*name="_token"[^>]*>' value)
challenge=$(attribute "$page" '<input[^>]*name="challenge"[^>]*>' value)
[[ -n "$token" && -n "$challenge" ]] || fail "the console drew no confirmation of the logout"
location=$(redirect --data-urlencode "_token=$token" --data-urlencode "challenge=$challenge" \
  --data-urlencode decision=accept "$console/interaction/logout")
location=$(redirect "$location")

# 6. Keycloak asks once more and sends the browser back to FerroSMART, at the
#    address the realm registers.
case "$location" in */protocol/openid-connect/logout*) ;; *) fail "the logout did not go on to Keycloak: ${location%%\?*}" ;; esac
page=$(curl -sS -c "$jar" -b "$jar" "$location")
action=$(attribute "$page" '<form[^>]*logout-confirm[^>]*>' action)
code=$(attribute "$page" '<input[^>]*name="session_code"[^>]*>' value)
[[ -n "$action" && -n "$code" ]] || fail "Keycloak asked for no confirmation"
# Keycloak writes this form's address without its origin.
[[ "$action" != /* ]] || action="${location%%/realms/*}$action"
location=$(redirect --data-urlencode "session_code=$code" --data-urlencode confirmLogout=Logout "$action")
case "$location" in */logout/return\?*) ;; *) fail "Keycloak did not return to FerroSMART: ${location%%\?*}" ;; esac

# 7. FerroSMART hands back to the console's own signed-out page.
location=$(redirect "$location")
case "$location" in "$console/signed-out"*) ;; *) fail "the logout ended at ${location%%\?*}" ;; esac
