#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# A person's part of FerroSMART's authorization code flow, as a browser
# without script would take it: from the authorization request an app sent
# the browser to, through the upstream provider's login form and the
# console's consent page, with its patient picker when the app asks for
# `launch/patient`, approving every scope offered, to the redirect back to
# the app (SMART App Launch 2.2.0, Obtain authorization code). It
# prints that redirect and, with --follow, also requests it, which is how
# the Inferno lane hands the code to the kit. No specification governs the
# driver: our own design.
#
#   scripts/idp/authorize.sh LOGIN <authorization_url> [--follow]
#
# LOGIN names how the provider's login is answered: `keycloak` posts the
# username and password to the form `kc-form-login` names; `zitadel` takes
# ZITADEL's custom login flow, a session with a password check and the
# callback of the auth request it finishes, with the login client's token
# in ZITADEL_LOGIN_PAT_FILE at ZITADEL_API. The person is
# read from LAUNCH_USER and LAUNCH_PASSWORD. FerroSMART's issuer is the
# authorization URL up to `/authorize`. It needs bash, curl, grep, sed and jq;
# CURL_CA_BUNDLE names a private root. LAUNCH_COOKIES names the cookie file of
# the browser the caller drives, and without it the driver uses one of its own.
# LAUNCH_REMEMBER, when set, has the person remember their consent.
# LAUNCH_PATIENT_NUMBER, when set, is the number they search a patient by, in
# place of the name in LAUNCH_PATIENT_NAME.
set -euo pipefail

[[ "$#" -ge 2 ]] || {
  echo "usage: scripts/idp/authorize.sh LOGIN <authorization_url> [--follow]" >&2
  exit 2
}
login=$1 url=$2 follow=${3:-}
: "${LAUNCH_USER:?the person to log in as}" "${LAUNCH_PASSWORD:?their password}"
issuer=${url%%/authorize*}

jar=${LAUNCH_COOKIES:-}
if [[ -z "$jar" ]]; then
  jar="$(mktemp)"
  trap 'rm -f "$jar"' EXIT
fi

fail() {
  echo "authorize: $*" >&2
  exit 1
}

# The location a request answers with, refusing anything but a redirect.
redirect() {
  local location
  location=$(curl -sS -c "$jar" -b "$jar" -o /dev/null -w '%{redirect_url}' "$@")
  [[ -n "$location" ]] || fail "expected a redirect from $*"
  printf '%s\n' "$location"
}

# The value of the attribute `$3` in the first tag of `$1` that `$2` matches,
# with the HTML entities of a URL decoded.
attribute() {
  local page="$1" tag="$2" name="$3"
  grep -oE "$tag" <<< "$page" | head -1 | grep -oE "$name=\"[^\"]*\"" | head -1 |
    sed -E "s/^$name=\"//; s/\"$//; s/&amp;/\\&/g; s/&#x2F;/\\//g; s/&#47;/\\//g; s/&#61;/=/g"
}

# 1. FerroSMART sends the browser to the provider, whose login form the
#    person fills.
location=$(redirect "$url")
case "$login" in
  keycloak)
    page=$(curl -sS -c "$jar" -b "$jar" "$location")
    action=$(attribute "$page" '<form[^>]*id="kc-form-login"[^>]*>' action)
    [[ -n "$action" ]] || fail "the provider's page has no login form"
    location=$(redirect --data-urlencode "username=$LAUNCH_USER" --data-urlencode "password=$LAUNCH_PASSWORD" "$action")
    ;;
  zitadel)
    # NOTE: ZITADEL's login-ui/oidc-standard.mdx, the custom login flow: a session
    # with a password check, then the callback of the auth request it finishes.
    : "${ZITADEL_API:?the API base of ZITADEL}" "${ZITADEL_LOGIN_PAT_FILE:?the token of the login client}"
    location=$(redirect "$location")
    request=$(sed -nE 's/.*[?&]authRequest=([^&]+).*/\1/p' <<< "$location")
    [[ -n "$request" ]] || fail "ZITADEL named no auth request: $location"
    zitadel() {
      local method="$1" request="$2"
      curl -fsS -X POST -H "Authorization: Bearer $(cat "$ZITADEL_LOGIN_PAT_FILE")" \
        -H 'Content-Type: application/json' "$ZITADEL_API/$method" -d "$request"
    }
    session=$(zitadel zitadel.session.v2.SessionService/CreateSession \
      "{\"checks\":{\"user\":{\"loginName\":\"$LAUNCH_USER\"},\"password\":{\"password\":\"$LAUNCH_PASSWORD\"}}}")
    session_id=$(sed -nE 's/.*"sessionId" *: *"([^"]+)".*/\1/p' <<< "$session")
    session_token=$(sed -nE 's/.*"sessionToken" *: *"([^"]+)".*/\1/p' <<< "$session")
    callback=$(zitadel zitadel.oidc.v2.OIDCService/CreateCallback \
      "{\"authRequestId\":\"$request\",\"session\":{\"sessionId\":\"$session_id\",\"sessionToken\":\"$session_token\"}}")
    location=$(sed -nE 's/.*"callbackUrl" *: *"([^"]+)".*/\1/p' <<< "$callback" | sed 's/\\u0026/\&/g')
    ;;
  *) fail "unknown login '$login'" ;;
esac

# 2. The provider sends it back to FerroSMART's callback, which goes on to
#    the console at the UI's URL with `?challenge=` (docs/architecture.md
#    §13.34), through `/consent` or `/picker`, unless the client's
#    registration answers for the person (a professional at an
#    administrator-registered app) and the code goes to the app at once.
case "$location" in "$issuer"/callback*) ;; *) fail "the login did not return to FerroSMART: $location" ;; esac
location=$(redirect "$location")
case "$location" in
  "$issuer"/consent* | "$issuer"/picker*) location=$(redirect "$location") ;;
  *) ;;
esac

# 3. On the console's consent page the person allows every resource scope it
#    offers. For `launch/patient` the page asks for a patient first: the
#    person searches by that number or name and picks the first patient
#    found. The console sends the browser back to FerroSMART's
#    `/interaction/return`, which redirects to the app.
case "$location" in
  */interaction\?challenge=*)
    page=$(curl -sS -c "$jar" -b "$jar" -w '\n%{http_code} %{content_type}' "$location")
    answered=${page##*$'\n'}
    page=${page%$'\n'*}
    [[ "$answered" = "200 text/html"* ]] || fail "the console answered '$answered' for the challenge's page"
    console=${location%%/interaction\?*}
    # The console renders the page on the server (docs/architecture.md §13.34), so
    # the consent form and its `_token` are in the HTML a browser without script
    # reads, and the allow below posts that form as such a browser does.
    grep -qF '<div data-server-rendered="true" id="app">' <<< "$page" ||
      fail "the console's page is not rendered on the server"
    grep -qF '<form action="/interaction/consent" method="post">' <<< "$page" ||
      fail "the console's page carries no consent form"
    token=$(attribute "$page" '<input[^>]*name="_token"[^>]*>' value || true)
    # NOTE: Inertia protocol, The initial page visit: the page object is the
    # JSON of the root view's `<script data-page="app">` element.
    props=$(sed -n 's#.*<script data-page="app" type="application/json">\(.*\)</script><div[^>]* id="app">.*#\1#p' <<< "$page")
    [[ -n "$token" ]] || fail "the console's consent form carries no CSRF token"
    [[ -n "$props" ]] || fail "the console's page carries no page object"
    component=$(jq -r .component <<< "$props")
    [[ "$component" = Auth/Consent ]] || fail "the console drew $component, not the consent page"
    challenge=$(jq -r .props.consent.challenge <<< "$props")
    allow=(--data-urlencode "_token=$token" --data-urlencode "decision=accept"
      --data-urlencode "challenge=$challenge")
    if jq -e '.props.consent.picker != null' <<< "$props" > /dev/null; then
      jq -e '.props.consent.picker.needsEncounter != true and (.props.consent.picker.purposes // [] | length) == 0' \
        <<< "$props" > /dev/null || fail "the consent asks for an encounter or a purpose, which this driver does not choose"
      [[ -n "${LAUNCH_PATIENT_NUMBER:-}" ]] || : "${LAUNCH_PATIENT_NAME:?the name the person searches a patient by}"
      found=$(curl -sS -c "$jar" -b "$jar" -H 'Content-Type: application/json' -H 'Accept: application/json' \
        -H "X-CSRF-TOKEN: $token" "$console/interaction/patients" \
        -d "$(jq -n --arg challenge "$challenge" --arg name "${LAUNCH_PATIENT_NAME:-}" \
          --arg number "${LAUNCH_PATIENT_NUMBER:-}" \
          '{challenge: $challenge} + if $number == "" then {name: $name} else {identifier: $number} end')")
      patient=$(jq -r '.patients[0].id // empty' <<< "$found" 2> /dev/null || true)
      [[ -n "$patient" ]] || fail "the console found no patient${LAUNCH_PATIENT_NAME:+ named $LAUNCH_PATIENT_NAME}: $found"
      allow+=(--data-urlencode "patient=$patient")
    fi
    if jq -e .props.consent.asksConsent <<< "$props" > /dev/null; then
      allow+=(--data-urlencode "decides=1")
      [[ -z "${LAUNCH_REMEMBER:-}" ]] || allow+=(--data-urlencode "remember=1")
      while IFS= read -r offered; do
        allow+=(--data-urlencode "scope[]=$offered")
      done < <(jq -r '.props.consent.scopes[].scope' <<< "$props")
    fi
    location=$(redirect "${allow[@]}" "$console/interaction/consent")
    case "$location" in "$issuer"/interaction/return*) ;; *) fail "the console did not hand back to FerroSMART: $location" ;; esac
    location=$(redirect "$location")
    ;;
  "$issuer"*) fail "FerroSMART answered neither the console nor the app: $location" ;;
  *) ;;
esac
printf '%s\n' "$location"

# 4. The browser follows the redirect to the app.
if [[ "$follow" = --follow ]]; then
  curl -fsS -o /dev/null "$location" || fail "the app did not take its redirect: $location"
fi
