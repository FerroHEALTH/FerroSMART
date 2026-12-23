#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# The quickstart end to end (#519): the FerroSMART image and its console's
# built from local static binaries with docker/ferrosmart/Dockerfile and
# docker/ferrosmart-console/Dockerfile, `compose.yaml` with
# `compose.keycloak.yaml` brought up on it exactly as their comments tell an
# operator to, with the secrets made the way those comments make them, and a
# SMART standalone launch through them (scripts/idp/standalone-launch.sh),
# consented on the console's page,
# to a token response whose ID Token and access token carry the person's
# mapped `fhirUser`, an operator's sign-in to the console
# (scripts/idp/operator-sign-in.sh), and a database URL with a CA that did
# not sign the database's certificate refused (#1131). Every secret is
# made for the run and removed after it.
# No specification governs the check itself: our own design.
#
#   scripts/idp/compose-launch.sh
#
# It expects FERROSMART_BINARY and FERROSMART_CONSOLE_BINARY, static Linux
# builds of `ferrosmart` and `ferrosmart-console` for the host's
# architecture, the console's pages and SSR bundle built into
# app/ferrosmart-console/public/ and app/ferrosmart-console/bootstrap/ssr/,
# docker with compose, openssl, jq and curl, no `secrets/`, `dist/` or
# `config/` directory in the checkout, and ports 8080, 8081 and 8180 free on
# the loopback interface. It writes its logs to LANE_DIR.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${FERROSMART_BINARY:?the static ferrosmart binary}" "${LANE_DIR:?the run directory}"
: "${FERROSMART_CONSOLE_BINARY:?the static ferrosmart-console binary}"
mkdir -p "$LANE_DIR"

fail() {
  echo "compose-launch: $*" >&2
  exit 1
}

for made in secrets dist config; do
  [[ -e "$root/$made" ]] && fail "a $made/ directory exists in the checkout; this run makes its own"
done
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) fail "no image architecture for $(uname -m)" ;;
esac

tag="compose-launch"
compose=(docker compose -f "$root/compose.yaml" -f "$root/compose.keycloak.yaml")
export FERROSMART_VERSION=$tag

old_volumes=()
cleanup() {
  "${compose[@]}" logs --no-color > "$LANE_DIR/compose.log" 2>&1 || true
  "${compose[@]}" down --volumes --remove-orphans > /dev/null 2>&1 || true
  [[ "${#old_volumes[@]}" -eq 0 ]] || docker volume rm "${old_volumes[@]}" > /dev/null 2>&1 || true
  rm -rf "$root/secrets" "$root/dist" "$root/config"
}
trap cleanup EXIT

# The images as the release lane stages them: each binary under
# dist/<os>_<arch>/, and beside the console's its pages, root view and SSR
# bundle, the paths docker/ferrosmart/Dockerfile and
# docker/ferrosmart-console/Dockerfile copy.
staged="$root/dist/linux_$arch"
mkdir -p "$staged/resources" "$staged/bootstrap"
install -m 0755 "$FERROSMART_BINARY" "$staged/ferrosmart"
install -m 0755 "$FERROSMART_CONSOLE_BINARY" "$staged/ferrosmart-console"
[[ -f "$root/app/ferrosmart-console/public/build/manifest.json" && -f "$root/app/ferrosmart-console/bootstrap/ssr/app.js" ]] ||
  fail "the console's pages are not built (npm run build:ssr in app/ferrosmart-console)"
cp -R "$root/app/ferrosmart-console/public" "$staged/public"
cp -R "$root/app/ferrosmart-console/resources/views" "$staged/resources/views"
cp -R "$root/app/ferrosmart-console/bootstrap/ssr" "$staged/bootstrap/ssr"
docker build --quiet -f "$root/docker/ferrosmart/Dockerfile" \
  -t "ghcr.io/ferrohealth/ferrosmart:$tag" "$root" > /dev/null
docker build --quiet -f "$root/docker/ferrosmart-console/Dockerfile" \
  -t "ghcr.io/ferrohealth/ferrosmart-console:$tag" "$root" > /dev/null

# The secrets, made as the comments of compose.yaml and
# compose.keycloak.yaml make them.
mkdir -p "$root/secrets"
openssl rand -hex 24 > "$root/secrets/postgres_password"
printf 'postgresql://ferrosmart:%s@postgres:5432/ferrosmart?sslmode=verify-full&sslrootcert=/etc/postgres-ca/ca.pem' \
  "$(cat "$root/secrets/postgres_password")" > "$root/secrets/database_url"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
  -out "$root/secrets/signing_key.pem" 2> /dev/null
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -out "$root/secrets/console_key.pem" 2> /dev/null
printf 'APP_KEY=base64:%s\n' "$(openssl rand -base64 32)" > "$root/secrets/console.env"
openssl rand -hex 16 | tr -d '\n' > "$root/secrets/keycloak_user_password"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
  -out "$root/secrets/upstream_assertion_key.pem" 2> /dev/null
rm -f "$root/secrets/backend_assertion_key.pem"
"$FERROSMART_BINARY" key generate --out "$root/secrets/backend_assertion_key.pem"
chmod 0644 "$root/secrets/database_url" "$root/secrets/signing_key.pem" \
  "$root/secrets/console_key.pem" "$root/secrets/console.env" \
  "$root/secrets/keycloak_user_password" "$root/secrets/upstream_assertion_key.pem" \
  "$root/secrets/backend_assertion_key.pem"

# NOTE: compose.yaml, CLIENTS, the console's client with the public half of
# its key by value, the document written as the comment writes it, before
# compose makes config/ as another user.
mkdir -p "$root/config"
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
point() { openssl pkey -in "$root/secrets/console_key.pem" -pubout -outform DER | tail -c 64; }
# console_client CONSOLE_URL: writes the client of a console at that address.
console_client() {
  cat > "$root/config/console.json" << JSON
{
  "client_id": "ferrosmart-console",
  "client_name": "FerroSMART console",
  "token_endpoint_auth_method": "private_key_jwt",
  "jwks": { "keys": [{ "kty": "EC", "crv": "P-256", "kid": "console",
    "x": "$(point | head -c 32 | b64url)", "y": "$(point | tail -c 32 | b64url)" }] },
  "scope": "openid user/admin system/interaction",
  "grant_types": ["client_credentials", "authorization_code"],
  "redirect_uris": ["$1/auth/callback"],
  "post_logout_redirect_uris": ["$1/signed-out"]
}
JSON
}
console_client http://localhost:8081

"${compose[@]}" up --detach --pull missing --quiet-pull > "$LANE_DIR/up.log" 2>&1 ||
  fail "the quickstart did not come up ($LANE_DIR/up.log)"
# NOTE: compose.yaml, HEALTH, FerroSMART serves its SMART configuration once
# it has discovered the provider and migrated its store.
ready=false
for _ in $(seq 1 90); do
  if curl -fsS -o /dev/null http://localhost:8080/.well-known/smart-configuration; then
    ready=true
    break
  fi
  sleep 2
done
[[ "$ready" = true ]] || fail "FerroSMART did not serve its SMART configuration ($LANE_DIR/compose.log)"
# NOTE: compose.yaml, DATABASE TLS; PostgreSQL 19 documentation, the pg_stat_ssl view: each
# session's TLS version, read here inside the database over its socket.
sessions=$("${compose[@]}" exec -T postgres psql -U ferrosmart -d ferrosmart -Atc \
  "SELECT s.ssl, s.version FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid)
   WHERE a.usename = 'ferrosmart' AND a.client_addr IS NOT NULL")
echo "compose-launch: FerroSMART's database sessions (ssl|version): $(tr '\n' ' ' <<< "$sessions")"
[[ -n "$sessions" ]] || fail "FerroSMART holds no database session over the network"
! grep -vxF 't|TLSv1.3' <<< "$sessions" > /dev/null ||
  fail "a database session of FerroSMART is not TLS 1.3: $sessions"
# NOTE: compose.keycloak.yaml, CLIENTS, the example app is applied once the database is up.
"${compose[@]}" run --rm ferrosmart client apply /etc/ferrosmart-example/example-app.json \
  > "$LANE_DIR/apply.log" 2>&1 || fail "the example app was not applied ($LANE_DIR/apply.log)"
"${compose[@]}" run --rm ferrosmart client apply /etc/ferrosmart/console.json \
  > "$LANE_DIR/apply-console.log" 2>&1 || fail "the console's client was not applied ($LANE_DIR/apply-console.log)"
# NOTE: compose.yaml, HEALTH, the console answers GET /up once it serves.
ready=false
for _ in $(seq 1 60); do
  if curl -fsS -o /dev/null http://localhost:8081/up; then
    ready=true
    break
  fi
  sleep 2
done
[[ "$ready" = true ]] || fail "the console did not answer GET /up ($LANE_DIR/compose.log)"
# The same job with a CA that did not sign the database's certificate in its
# URL's sslrootcert (#1131): FerroSMART must refuse the store and name the
# unknown issuer.
foreign="$LANE_DIR/foreign-ca"
mkdir -p "$foreign"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj "/CN=ferrosmart-foreign-ca" -keyout "$foreign/ca-key.pem" -out "$foreign/ca.pem" 2> /dev/null
rm -f "$foreign/ca-key.pem"
printf 'postgresql://ferrosmart:%s@postgres:5432/ferrosmart?sslmode=verify-full&sslrootcert=/etc/foreign-ca/ca.pem' \
  "$(cat "$root/secrets/postgres_password")" > "$foreign/database_url"
chmod 0644 "$foreign/ca.pem" "$foreign/database_url"
if "${compose[@]}" run --rm -v "$foreign:/etc/foreign-ca:ro" \
  -e FERROSMART__FERROSMART__DATABASE__URL_FILE=/etc/foreign-ca/database_url \
  ferrosmart client apply /etc/ferrosmart-example/example-app.json \
  > "$LANE_DIR/foreign-ca.log" 2>&1; then
  fail "FerroSMART reached its database with a foreign CA ($LANE_DIR/foreign-ca.log)"
fi
# NOTE: rustls 0.23 CertificateError::UnknownIssuer, a chain to no root of sslrootcert.
grep -qF 'invalid peer certificate: UnknownIssuer' "$LANE_DIR/foreign-ca.log" ||
  fail "FerroSMART named no unknown issuer with a foreign CA ($LANE_DIR/foreign-ca.log)"
echo "compose-launch: FerroSMART refuses its database under a foreign CA"

fhir_user="http://localhost:8090/fhir/Practitioner/example"
answer=$(LAUNCH_USER=clinician LAUNCH_PASSWORD=$(cat "$root/secrets/keycloak_user_password") \
  "$root/scripts/idp/standalone-launch.sh" keycloak http://localhost:8080 example-app \
  http://localhost:9000/callback http://localhost:8090/fhir "openid fhirUser user/Patient.rs")

# The payload of a compact JWS (RFC 7515 §7.1), base64url decoded.
payload() {
  local part
  part=$(cut -d. -f2 <<< "$1" | tr '_-' '/+')
  while [[ $((${#part} % 4)) -ne 0 ]]; do part="$part="; done
  base64 -d <<< "$part"
}

scope=$(jq -r .scope <<< "$answer")
for wanted in openid fhirUser user/Patient.rs; do
  grep -qw -- "$wanted" <<< "$scope" || fail "the token response does not grant $wanted: $scope"
done
id_token=$(jq -r '.id_token // empty' <<< "$answer")
[[ -n "$id_token" ]] || fail "the token response carries no id_token"
got=$(payload "$id_token" | jq -r '.fhirUser // empty')
[[ "$got" = "$fhir_user" ]] || fail "the ID Token's fhirUser is '$got', the realm maps '$fhir_user'"
access=$(jq -r .access_token <<< "$answer")
[[ "$(payload "$access" | jq -r '.fhirUser // empty')" = "$fhir_user" ]] ||
  fail "the access token carries another fhirUser"
[[ "$(payload "$access" | jq -r .aud)" = "http://localhost:8090/fhir" ]] ||
  fail "the access token names another audience"
echo "compose-launch: the quickstart image granted '$scope' with fhirUser $fhir_user"

# NOTE: compose.keycloak.yaml, the operator signs in to the console at
# http://localhost:8081 and reads its overview (docs/architecture.md §13.27).
signed_in=$(LAUNCH_USER=operator LAUNCH_PASSWORD=$(cat "$root/secrets/keycloak_user_password") \
  "$root/scripts/idp/operator-sign-in.sh" keycloak http://localhost:8081 --sign-out)
jq -e '.status == 200 and .page.component == "Overview"' <<< "$signed_in" > /dev/null ||
  fail "the operator did not read the overview: $(jq -c '{status, component: .page.component}' <<< "$signed_in")"
echo "compose-launch: the operator signs in to the quickstart's console, reads the overview and signs out"

# The console's own log runs in place of the framework's, whose request line
# names the path and is written under `laravel::request` (#1441). The callback
# the operator just took carries a code in its query, which no line names.
"${compose[@]}" logs --no-color --no-log-prefix ferrosmart-console > "$LANE_DIR/console.log" 2>&1
logged=$(jq -rR 'fromjson? | select(.target == "ferrosmart_console::request" and .route == "/auth/callback") | .status' \
  "$LANE_DIR/console.log")
[[ -n "$logged" ]] || fail "the console logged no line for the callback ($LANE_DIR/console.log)"
! grep -qE 'laravel::request|[?&](code|state)=' "$LANE_DIR/console.log" ||
  fail "the console's log names a request's query or path ($LANE_DIR/console.log)"
echo "compose-launch: the console logs route templates, and no path or query"

# The same quickstart behind Caddy (compose.caddy.yaml), on localhost with
# Caddy's own CA: the operator signs in over HTTPS, and no port but Caddy's
# and the test provider's is open. The provider shares Caddy's namespace for
# this run and reads FerroSMART's keys there, since it does not know the CA.
"${compose[@]}" down --volumes --remove-orphans > "$LANE_DIR/down.log" 2>&1
cat > "$LANE_DIR/keycloak-behind-caddy.yaml" << 'YAML'
services:
  caddy:
    ports:
      - "127.0.0.1:8180:8180"
  keycloak:
    network_mode: service:caddy
    ports: !reset []
    environment:
      FERROSMART_KEYCLOAK_JWKS_URL: http://localhost:8080/smart/upstream-jwks
YAML
export FERROSMART_ISSUER=https://localhost/smart FERROSMART_CONSOLE_URL=https://localhost
compose+=(-f "$root/compose.caddy.yaml" -f "$LANE_DIR/keycloak-behind-caddy.yaml")
console_client "$FERROSMART_CONSOLE_URL"
# The volumes an overlay up to 0.23.0 leaves behind, which belong to root.
caddy_image=$("${compose[@]}" config --format json | jq -r '.services.caddy.image')
for old in ferrosmart_caddy-data ferrosmart_caddy-roots; do
  docker volume create "$old" > /dev/null
  old_volumes+=("$old")
  docker run --rm --user 0:0 --network none -v "$old:/data" --entrypoint sh "$caddy_image" \
    -c 'mkdir -p /data/caddy && chown -R 0:0 /data && chmod -R 0700 /data/caddy' ||
    fail "the volume $old of an older overlay could not be made"
  docker run --rm --user 65532:65532 --network none -v "$old:/data" --entrypoint sh "$caddy_image" \
    -c 'test ! -w /data/caddy' || fail "an ordinary user can write the volume $old of an older overlay"
done
"${compose[@]}" up --detach --pull missing --quiet-pull > "$LANE_DIR/up-caddy.log" 2>&1 ||
  fail "the quickstart did not come up behind Caddy ($LANE_DIR/up-caddy.log)"
"${compose[@]}" cp caddy:/data/caddy/pki/authorities/local/root.crt "$LANE_DIR/caddy-root.crt" \
  > /dev/null 2>&1 || fail "Caddy made no CA for localhost"
export CURL_CA_BUNDLE="$LANE_DIR/caddy-root.crt"
[[ "$("${compose[@]}" exec -T caddy id -u)" = 65532 ]] || fail "Caddy does not run as an ordinary user"
echo "compose-launch: Caddy starts as an ordinary user beside the root-owned volumes of an older overlay"
for url in "$FERROSMART_ISSUER/.well-known/smart-configuration" "$FERROSMART_CONSOLE_URL/up" \
  https://localhost/.well-known/oauth-authorization-server/smart; do
  ready=false
  for _ in $(seq 1 90); do
    if curl -fsS -o /dev/null "$url" 2> /dev/null; then
      ready=true
      break
    fi
    sleep 2
  done
  [[ "$ready" = true ]] || fail "$url did not answer behind Caddy ($LANE_DIR/compose.log)"
done
for closed in 8080 8081 13714 5432; do
  status=0
  curl -s -o /dev/null --max-time 5 "http://localhost:$closed/" || status=$?
  # NOTE: curl's manual, EXIT CODES: 7, "Failed to connect to host".
  [[ "$status" -eq 7 ]] || fail "port $closed is open beside Caddy (curl exit $status)"
done
[[ "$(curl -sS -o /dev/null -w '%{redirect_url}' http://localhost/sign-in)" = https://localhost/sign-in ]] ||
  fail "Caddy does not send http to https"
"${compose[@]}" run --rm ferrosmart client apply /etc/ferrosmart/console.json \
  > "$LANE_DIR/apply-console-caddy.log" 2>&1 ||
  fail "the console's client was not applied behind Caddy ($LANE_DIR/apply-console-caddy.log)"
signed_in=$(LAUNCH_USER=operator LAUNCH_PASSWORD=$(cat "$root/secrets/keycloak_user_password") \
  "$root/scripts/idp/operator-sign-in.sh" keycloak "$FERROSMART_CONSOLE_URL" --sign-out)
jq -e '.status == 200 and .page.component == "Overview"' <<< "$signed_in" > /dev/null ||
  fail "the operator did not read the overview behind Caddy: $(jq -c '{status, component: .page.component}' <<< "$signed_in")"
"${compose[@]}" logs --no-color --no-log-prefix caddy > "$LANE_DIR/caddy.log" 2>&1
! grep -qE '[?&](code|state)=|"uri"' "$LANE_DIR/caddy.log" ||
  fail "Caddy's log names a request's address ($LANE_DIR/caddy.log)"
echo "compose-launch: behind Caddy the operator signs in and out over HTTPS, and no plain port is open"
