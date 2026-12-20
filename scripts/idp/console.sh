#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# The console beside a FerroSMART that a lane runs from its binary, so the
# console answers every screen of an authorization (docs/architecture.md
# §13.34), as compose.yaml runs it beside the image. A lane sources this
# file, then:
#
#   console_client DIR          writes DIR/console_key.pem, a P-256 key made
#                               for the run, and DIR/console.json, the
#                               console's client for `ferrosmart client apply`:
#                               the interaction API's client and the
#                               operator's sign-in
#   console_operator DIR ISSUER exports the `[oidc]` and `[session]` of the
#                               operator's sign-in at the FerroSMART at ISSUER
#                               (docs/architecture.md §13.27), which
#                               console_start passes on to the console
#   console_start DIR ISSUER    starts the console's SSR server, logging to
#                               DIR/console-ssr.log, and the console for the
#                               FerroSMART at ISSUER, logging to
#                               DIR/console.log, sets console_pid and
#                               console_ssr_pid and waits for each to answer
#
# and adds `${console_sets[@]}` to FerroSMART's arguments, the
# `[ferrosmart.interaction]` that names the console. The console listens on
# 127.0.0.1:CONSOLE_PORT (8081 unless set) and renders every page through
# its SSR server on 127.0.0.1:13714, so a browser that runs no script gets
# each form (docs/architecture.md §13.34). It expects a built
# `target/debug/ferrosmart-console`, the console's pages and SSR bundle
# built into app/ferrosmart-console/ (npm run build:ssr there), node,
# openssl and curl;
# SSL_CERT_FILE names a private root the console trusts the issuer under.
# No specification governs the lane: our own design.

console_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
console_port=${CONSOLE_PORT:-8081}
console_url="http://localhost:$console_port"
# shellcheck disable=SC2034 # the sourcing lane reads it
console_sets=(--set "ferrosmart.interaction.url=$console_url/interaction"
  --set ferrosmart.interaction.client_id=ferrosmart-console)

console_client() {
  local dir="$1"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/console_key.pem" 2> /dev/null
  b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
  # NOTE: RFC 7518 §6.2.1, the P-256 point is the last 64 bytes of the
  # key's DER form, x then y.
  point() { openssl pkey -in "$dir/console_key.pem" -pubout -outform DER | tail -c 64; }
  cat > "$dir/console.json" << JSON
{
  "client_id": "ferrosmart-console",
  "client_name": "FerroSMART console",
  "token_endpoint_auth_method": "private_key_jwt",
  "jwks": { "keys": [{ "kty": "EC", "crv": "P-256", "kid": "console",
    "x": "$(point | head -c 32 | b64url)", "y": "$(point | tail -c 32 | b64url)" }] },
  "scope": "openid user/admin system/interaction",
  "grant_types": ["client_credentials", "authorization_code"],
  "redirect_uris": ["$console_url/auth/callback"],
  "post_logout_redirect_uris": ["$console_url/signed-out"]
}
JSON
}

console_operator() {
  local dir="$1" issuer="$2"
  export FERROSMART_CONSOLE__OIDC__ISSUER="$issuer" FERROSMART_CONSOLE__OIDC__CLIENT_ID=ferrosmart-console \
    FERROSMART_CONSOLE__OIDC__PRIVATE_KEY_FILE="$dir/console_key.pem" FERROSMART_CONSOLE__OIDC__KID=console FERROSMART_CONSOLE__OIDC__REDIRECT_URI="$console_url/auth/callback" \
    FERROSMART_CONSOLE__OIDC__POST_LOGOUT_REDIRECT_URI="$console_url/signed-out" \
    FERROSMART_CONSOLE__OIDC__SCOPES__0=openid FERROSMART_CONSOLE__OIDC__SCOPES__1=user/admin \
    FERROSMART_CONSOLE__OIDC__LAUNCH__AUDIENCE="$issuer" FERROSMART_CONSOLE__SESSION__SECURE_COOKIE=false
}

console_start() {
  local dir="$1" issuer="$2" console="$console_root/app/ferrosmart-console"
  [[ -f "$console/public/build/manifest.json" && -f "$console/bootstrap/ssr/app.js" ]] || {
    echo "console: the console's pages are not built (npm run build:ssr in app/ferrosmart-console)" >&2
    return 1
  }
  node "$console/bootstrap/ssr/app.js" > "$dir/console-ssr.log" 2>&1 &
  console_ssr_pid=$!
  local ssr_up=false
  for _ in $(seq 1 30); do
    curl -fsS -o /dev/null http://127.0.0.1:13714/health && { ssr_up=true; break; }
    kill -0 "$console_ssr_pid" 2> /dev/null || break
    sleep 1
  done
  [[ "$ssr_up" = true ]] || {
    echo "console: the SSR server did not answer GET /health ($dir/console-ssr.log)" >&2
    return 1
  }
  (
    cd "$console" || exit
    APP_ENV=production APP_DEBUG=false INERTIA_SSR=true APP_URL="$console_url" \
      APP_KEY="base64:$(openssl rand -base64 32)" \
      SERVER_HOST=127.0.0.1 SERVER_PORT="$console_port" OTEL_SDK_DISABLED=true \
      FERROSMART_CONSOLE__FERROSMART__ISSUER="$issuer" \
      FERROSMART_CONSOLE__FERROSMART__OAUTH__TOKEN_ENDPOINT="$issuer/token" \
      FERROSMART_CONSOLE__FERROSMART__OAUTH__CLIENT_ID=ferrosmart-console \
      FERROSMART_CONSOLE__FERROSMART__OAUTH__CLIENT_AUTH=private_key_jwt \
      FERROSMART_CONSOLE__FERROSMART__OAUTH__PRIVATE_KEY_FILE="$dir/console_key.pem" \
      FERROSMART_CONSOLE__FERROSMART__OAUTH__KID=console \
      FERROSMART_CONSOLE__FERROSMART__OAUTH__SCOPE=system/interaction \
      FERROSMART_CONSOLE__FERROSMART__OAUTH__RESOURCE="$issuer" \
      exec "$console_root/target/debug/ferrosmart-console"
  ) > "$dir/console.log" 2>&1 &
  console_pid=$!
  for _ in $(seq 1 60); do
    curl -fsS -o /dev/null "$console_url/up" && return 0
    kill -0 "$console_pid" 2> /dev/null || break
    sleep 1
  done
  echo "console: the console did not answer GET /up ($dir/console.log)" >&2
  return 1
}
