#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# The upgrade of a quickstart from a published release to this tree (#1519):
# the published images of RELEASED write the database through their own
# doors (`client apply`, `client secret`, sign-ins, consents, refreshes, an
# EHR launch, a disconnect), then the images of the tree start on the same
# volume as website/book/src/operate/upgrades.md says: check, stop, back up,
# start, with the quickstart's `setup` once more. It holds what the page says stays and what it says ends, that the
# released image does not start on the upgraded database, and that the
# backup brings the released one back. Every secret is made for the run.
# No specification governs the check itself: our own design.
#
#   scripts/idp/compose-upgrade.sh
#
# It expects FERROSMART_BINARY and FERROSMART_CONSOLE_BINARY and the
# console's pages as scripts/idp/compose-launch.sh does, the tag of
# RELEASED in the checkout, docker with compose, openssl, xxd, jq and curl,
# and ports 8080, 8081 and 8180 free on the loopback interface. It writes
# its logs to LANE_DIR.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${LANE_DIR:?the run directory}"
# shellcheck source=scripts/idp/quickstart-images.sh
source "$root/scripts/idp/quickstart-images.sh"
released=${RELEASED:-0.25.0}
issuer=http://localhost:8080
fhir=http://localhost:8090/fhir
mkdir -p "$LANE_DIR"

fail() {
  echo "compose-upgrade: $*" >&2
  exit 1
}
say() { echo "compose-upgrade: $*"; }

# ---- The site: one folder, the released files and the tree's ---------------
site="$LANE_DIR/site"
mkdir -p "$site/released" "$site/next" "$site/secrets" "$site/config" "$site/export"
git -C "$root" archive "ferrosmart-v$released" app/ferrosmart/examples/keycloak | tar -x -C "$site"
git -C "$root" archive "ferrosmart-v$released" compose.yaml compose.keycloak.yaml | tar -x -C "$site/released"
cp "$root/compose.yaml" "$root/compose.keycloak.yaml" "$site/next/"

old=(docker compose --project-directory "$site" -f "$site/released/compose.yaml"
  -f "$site/released/compose.keycloak.yaml" -f "$site/roles.yaml")
new=(env FERROSMART_VERSION=next docker compose --project-directory "$site" -f "$site/next/compose.yaml"
  -f "$site/next/compose.keycloak.yaml" -f "$site/roles.yaml" -f "$site/realm.yaml")
now_running=("${old[@]}")

cleanup() {
  "${now_running[@]}" logs --no-color > "$LANE_DIR/last.log" 2>&1 || true
  "${new[@]}" down --volumes --remove-orphans > /dev/null 2>&1 || true
  rm -rf "$site/secrets"
}
trap cleanup EXIT

# The realm with two more people: a relative with a role, and a patient with
# none. Fixed ids keep each person's subject when Keycloak is made again.
realm="$site/app/ferrosmart/examples/keycloak/ferrosmart-realm.json"
jq --arg fhir "$fhir" '
  def person($id; $name; $resource; $roles): {id: $id, username: $name, enabled: true,
    email: ($name + "@example.org"), emailVerified: true, firstName: "Example", lastName: $name,
    attributes: {fhir_user: [$fhir + "/" + $resource + "/example"]},
    credentials: [{type: "password", value: "${FERROSMART_KEYCLOAK_USER_PASSWORD}", temporary: false}],
    realmRoles: $roles};
  .roles.realm += [{id: "3f0b2c1e-6d1a-4b8e-9b7a-1c2d3e4f5a03", name: "relative"}]
  | .users += [person("3f0b2c1e-6d1a-4b8e-9b7a-1c2d3e4f5a12"; "relative"; "RelatedPerson"; ["relative"]),
      person("3f0b2c1e-6d1a-4b8e-9b7a-1c2d3e4f5a13"; "patient"; "Patient"; [])]' \
  "$realm" > "$site/realm.json"
cp "$site/realm.json" "$realm"
cat > "$site/roles.yaml" << 'YAML'
services:
  ferrosmart:
    environment:
      # Long enough that a token inactive after the upgrade was ended by it.
      FERROSMART__FERROSMART__ACCESS_TOKEN_LIFETIME: 1h
      FERROSMART__FERROSMART__ROLE__2__NAME: relative
      FERROSMART__FERROSMART__ROLE__2__SCOPES__0: user/Observation.rs
YAML
cat > "$site/realm.yaml" << 'YAML'
services:
  keycloak:
    configs: !override
      - source: site-realm
        target: /opt/keycloak/data/import/ferrosmart-realm.json
configs:
  site-realm:
    file: ./realm.json
YAML

# The secrets as the released files' comments make them.
secrets="$site/secrets"
openssl rand -hex 24 > "$secrets/postgres_password"
printf 'postgresql://ferrosmart:%s@postgres:5432/ferrosmart?sslmode=verify-full&sslrootcert=/etc/postgres-ca/ca.pem' \
  "$(cat "$secrets/postgres_password")" > "$secrets/database_url"
for key in signing_key upstream_assertion_key; do
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$secrets/$key.pem" 2> /dev/null
done
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$secrets/console_key.pem" 2> /dev/null
printf 'APP_KEY=base64:%s\n' "$(openssl rand -base64 32)" > "$secrets/console.env"
openssl rand -hex 16 | tr -d '\n' > "$secrets/keycloak_user_password"
docker run --rm --user "$(id -u)" -v "$secrets:/made" "ghcr.io/ferrohealth/ferrosmart:$released" \
  key generate --out /made/backend_assertion_key.pem > "$LANE_DIR/key.log" 2>&1 || fail "no backend key ($LANE_DIR/key.log)"
chmod 0644 "$secrets"/*
chmod 0777 "$site/export"
LAUNCH_PASSWORD=$(cat "$secrets/keycloak_user_password")
export LAUNCH_PASSWORD

quickstart_images next

# ---- The clients' own work --------------------------------------------------
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
point() { openssl pkey -in "$secrets/console_key.pem" -pubout -outform DER | tail -c 64; }
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$LANE_DIR/client.pem" 2> /dev/null
jwks=$(openssl rsa -in "$LANE_DIR/client.pem" -noout -modulus | cut -d= -f2 | xxd -r -p | b64url |
  jq -R '{keys: [{kty: "RSA", kid: "lane", alg: "RS384", n: ., e: "AQAB"}]}')
# client ID METHOD GRANTS SCOPE writes the client's document; a client with
# the code grant returns to https://ID.example.org/callback.
client() {
  jq -n --arg id "$1" --arg method "$2" --arg grants "$3" --arg scope "$4" --arg fhir "$fhir" --argjson jwks "$jwks" '
    {client_id: $id, client_name: ("The app " + $id), token_endpoint_auth_method: $method,
      grant_types: ($grants | split(" ")), scope: $scope}
    + (if $method == "private_key_jwt" then {jwks: $jwks} else {} end)
    + (if ($grants | contains("authorization_code")) then {redirect_uris: ["https://\($id).example.org/callback"]} else {} end)
    + (if ($scope | startswith("system/introspect") or startswith("system/launch")) then {} else {resources: [$fhir]} end)' \
    > "$site/config/$1.json"
}
lasting="authorization_code refresh_token"
client portal client_secret_basic "$lasting" "openid fhirUser offline_access user/Observation.rs"
client phone none "$lasting" "openid fhirUser offline_access launch launch/patient patient/Observation.rs"
client chart private_key_jwt "$lasting" "openid fhirUser offline_access user/Patient.rs user/Observation.rs"
client leaving none "$lasting" "openid fhirUser offline_access user/Observation.rs"
client reports private_key_jwt client_credentials "system/Observation.rs"
client ehr private_key_jwt client_credentials "system/launch.c"
client gateway client_secret_basic authorization_code "system/introspect"
jq -n --arg x "$(point | head -c 32 | b64url)" --arg y "$(point | tail -c 32 | b64url)" '
  {client_id: "ferrosmart-console", client_name: "FerroSMART console", token_endpoint_auth_method: "private_key_jwt",
    jwks: {keys: [{kty: "EC", crv: "P-256", kid: "console", x: $x, y: $y}]},
    scope: "openid user/admin system/interaction", grant_types: ["client_credentials", "authorization_code"],
    redirect_uris: ["http://localhost:8081/auth/callback"],
    post_logout_redirect_uris: ["http://localhost:8081/signed-out"]}' > "$site/config/console.json"

assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
portal_secret="" gateway_secret=""
# credentials CLIENT sets `credentials`, how the client authenticates.
credentials() {
  case "$1" in
    portal) credentials=(-u "portal:$portal_secret") ;;
    gateway) credentials=(-u "gateway:$gateway_secret") ;;
    phone | leaving) credentials=(--data-urlencode "client_id=$1") ;;
    *)
      local signed
      signed=$("$root/scripts/inferno/assertion.sh" "$LANE_DIR/client.pem" "$issuer/token" "$1")
      credentials=(-d "client_assertion_type=$assertion_type" --data-urlencode "client_assertion=$signed")
      ;;
  esac
}
# post CLIENT PATH ARGS: the client's request, answered as one JSON object
# with the HTTP status as `status`.
post() {
  local client="$1" path="$2" answer
  shift 2
  credentials "$client"
  answer=$(curl -sS -w '\n%{http_code}' "${credentials[@]}" "$@" "$issuer$path")
  jq -c --argjson status "${answer##*$'\n'}" '. + {status: $status}' <<< "${answer%$'\n'*}"
}
enc() { jq -rn --arg value "$1" '$value | @uri'; }

# sign_in CLIENT PERSON SCOPE [LAUNCH]: the person's sign-in through
# Keycloak and the console, to the token response.
sign_in() {
  local client="$1" person="$2" scope="$3" launch="${4:-}" verifier challenge state at location code
  verifier=$(openssl rand -hex 32)
  challenge=$(printf '%s' "$verifier" | openssl dgst -sha256 -binary | b64url)
  state=$(openssl rand -hex 16)
  at="$issuer/authorize?response_type=code&client_id=$client&redirect_uri=$(enc "https://$client.example.org/callback")"
  at="$at&scope=$(enc "$scope")&state=$state&aud=$(enc "$fhir")&code_challenge=$challenge&code_challenge_method=S256"
  [[ -z "$launch" ]] || at="$at&launch=$launch"
  location=$(LAUNCH_USER="$person" LAUNCH_REMEMBER=1 "$root/scripts/idp/authorize.sh" keycloak "$at")
  code=$(tr "?&" "\n" <<< "$location" | sed -n 's/^code=//p')
  [[ -n "$code" ]] || fail "$person got no code at $client: ${location%%\?*} $(tr "?&" "\n" <<< "$location" | grep '^error' || true)"
  post "$client" /token -d grant_type=authorization_code -d "code=$code" -d "code_verifier=$verifier" \
    --data-urlencode "redirect_uri=https://$client.example.org/callback"
}
refresh() { post "$1" /token -d grant_type=refresh_token --data-urlencode "refresh_token=$2"; }
launch() {
  post ehr /launch -d app_client_id=phone --data-urlencode "resource=$fhir" -d patient=example | jq -r '.launch // empty'
}
reports() { post reports /token -d grant_type=client_credentials -d scope=system/Observation.rs --data-urlencode "resource=$fhir"; }
active() { post gateway /introspect --data-urlencode "token=$1" | jq -r 'if .status == 200 then .active else . end'; }

# disconnect PERSON CLIENT: the person ends an app's access on the console's
# Connected apps page, as a browser without script does.
disconnect() {
  local person="$1" client="$2" jar page location action token challenge
  jar=$(mktemp)
  go() { curl -sS -c "$jar" -b "$jar" -o /dev/null -w '%{redirect_url}' "$@"; }
  input() { grep -oE "<input[^>]*name=\"$1\"[^>]*>" <<< "$page" | head -1 | sed -E 's/.* value="([^"]*)".*/\1/'; }
  location=$(go "$issuer/manage")
  page=$(curl -sS -c "$jar" -b "$jar" "$location")
  action=$(grep -oE '<form[^>]*id="kc-form-login"[^>]*>' <<< "$page" | sed -E 's/.* action="([^"]*)".*/\1/; s/&amp;/\&/g')
  [[ -n "$action" ]] || fail "the connected apps page asked for no login"
  location=$(go --data-urlencode "username=$person" --data-urlencode "password=$LAUNCH_PASSWORD" "$action")
  for _ in 1 2 3; do
    case "$location" in *"/interaction?challenge="*) break ;; "$issuer"/*) location=$(go "$location") ;; *) break ;; esac
  done
  case "$location" in *"/interaction?challenge="*) ;; *) fail "no connected apps page: ${location%%\?*}" ;; esac
  page=$(curl -sS -c "$jar" -b "$jar" "$location")
  grep -qE "name=\"client_id\"[^>]* value=\"$client\"" <<< "$page" || fail "the connected apps page does not list $client"
  token=$(input _token) challenge=$(input challenge)
  location=$(go --data-urlencode "_token=$token" --data-urlencode "challenge=$challenge" \
    --data-urlencode "client_id=$client" http://localhost:8081/interaction/disconnect)
  page=$(curl -sS -c "$jar" -b "$jar" "$location")
  ! grep -qE "name=\"client_id\"[^>]* value=\"$client\"" <<< "$page" || fail "the connected apps page still lists $client"
  rm -f "$jar"
}

# ---- What the database holds ------------------------------------------------
sql() { "${now_running[@]}" exec -T postgres psql -U ferrosmart -d ferrosmart -v ON_ERROR_STOP=1 -Atc "$1"; }
records() { sql "SELECT to_jsonb(r) FROM audit_record r ORDER BY seq"; }
# rows TABLE: its rows, without the two clients the quickstart registers at each `up`.
rows() {
  sql "SELECT to_jsonb(t) FROM $1 t ORDER BY to_jsonb(t)::text" |
    jq -c 'select(.client_id | IN("ferrosmart-console", "example-app") | not)'
}
# basis CLIENT: what the newest code of the client was issued on.
basis() {
  records | jq -rs --arg client "$1" '[.[] | select(.kind == "authorization-code") | .document | select(tostring | contains("\"" + $client + "\""))]
    | last | [.. | objects | select(.type? == "basis") | .valueString] | first'
}
ready() {
  local url="$1"
  for _ in $(seq 1 90); do
    [[ "$(curl -s -o /dev/null -w '%{http_code}' "$url")" = 200 ]] && return 0
    sleep 2
  done
  fail "$url did not answer 200"
}
up() {
  "${now_running[@]}" up --detach --pull missing --quiet-pull > "$LANE_DIR/up.log" 2>&1 || {
    cat "$LANE_DIR/up.log" >&2
    fail "the site did not come up"
  }
}
servers=(ferrosmart ferrosmart-console ferrosmart-console-ssr)
# up_released: the released site, with Keycloak answering before the rest starts.
# NOTE: FerroSMART #1534: up to 0.27.0 the files start FerroSMART beside Keycloak, it ends
# and starts again until Keycloak answers, and the renderer cannot join its network meanwhile.
up_released() {
  "${old[@]}" up --detach --pull missing --quiet-pull keycloak > "$LANE_DIR/up-keycloak.log" 2>&1 ||
    fail "Keycloak did not start: $(tail -3 "$LANE_DIR/up-keycloak.log")"
  ready http://localhost:8180/realms/ferrosmart/.well-known/openid-configuration
  up
}

# ---- 1. The released images make what a site has ----------------------------
up_released
ready "$issuer/health/readiness"
say "running: $(docker inspect --format '{{.Config.Image}} {{.Image}}' ferrosmart)"
for name in portal phone chart leaving reports ehr gateway console; do
  "${old[@]}" run --rm --no-deps ferrosmart client apply "/etc/ferrosmart/$name.json" > "$LANE_DIR/apply-$name.log" 2>&1 ||
    fail "$name was not applied: $(tail -2 "$LANE_DIR/apply-$name.log")"
done
gateway_secret=$(sed -n 's/.* client_secret //p' "$LANE_DIR/apply-gateway.log" | tr -d '\r')
portal_secret=$("${old[@]}" run --rm --no-deps ferrosmart client secret portal 2> /dev/null | tail -1 | tr -d '\r')
[[ -n "$gateway_secret" && -n "$portal_secret" ]] || fail "a client got no secret"
rm -f "$LANE_DIR/apply-gateway.log" "$LANE_DIR/apply-portal.log"
ready http://localhost:8081/up

declare -A held access
portal_scope="openid fhirUser offline_access user/Observation.rs"
phone_scope="openid fhirUser offline_access launch patient/Observation.rs"
chart_scope="openid fhirUser offline_access user/Patient.rs"
# connect CLIENT PERSON SCOPE [LAUNCH]: a sign-in and one refresh, whose
# tokens are kept.
connect() {
  local answer
  answer=$(sign_in "$@")
  jq -e '.status == 200 and .refresh_token != null' <<< "$answer" > /dev/null ||
    fail "$2 got no lasting access at $1: $(jq -c '{status, error, error_description, scope}' <<< "$answer")"
  answer=$(refresh "$1" "$(jq -r .refresh_token <<< "$answer")")
  jq -e '.status == 200 and .refresh_token != null' <<< "$answer" > /dev/null ||
    fail "the refresh of $1 failed: $(jq -c '{status, error, error_description}' <<< "$answer")"
  held[$1]=$(jq -r .refresh_token <<< "$answer")
  access[$1]=$(jq -r .access_token <<< "$answer")
  say "  $2 at $1: basis $(basis "$1"), scope '$(jq -r .scope <<< "$answer")', refreshed"
}
say "$released writes:"
connect portal relative "$portal_scope"
connect leaving relative "$portal_scope"
connect chart clinician "$chart_scope"
connect phone patient "$phone_scope" "$(launch)"
[[ "$(basis portal)" = page && "$(basis phone)" = page ]] || fail "a person was not asked at $released"
again=$(sign_in portal relative "$portal_scope")
[[ "$(jq -r .status <<< "$again")" = 200 && "$(basis portal)" = remembered ]] || fail "$released did not remember the consent"
disconnect relative leaving
[[ "$(refresh leaving "${held[leaving]}" | jq -r .error)" = invalid_grant ]] || fail "the disconnected app still refreshes"
say "  the relative disconnected leaving, whose refresh answers invalid_grant"
waiting=$(launch)
[[ -n "$waiting" ]] || fail "no launch was registered"
access[reports]=$(reports | jq -r .access_token)
for name in portal phone chart reports; do
  [[ "$(active "${access[$name]}")" = true ]] || fail "the access token of $name is not active at $released"
done
curl -sS -o /dev/null -u portal:wrong -d grant_type=refresh_token -d refresh_token=none "$issuer/token"

# ---- 2. The page's steps: check, stop, back up, start ------------------------
made=$(sha256sum "$secrets"/*)
"${new[@]}" run --rm setup > "$LANE_DIR/setup.log" 2>&1 || fail "the setup service failed ($LANE_DIR/setup.log)"
[[ "$(sha256sum "$secrets"/*)" = "$made" ]] || fail "setup replaced a secret of the site"
"${new[@]}" run --rm --no-deps ferrosmart config check > "$LANE_DIR/config-check.log" 2>&1 ||
  fail "the tree's config check refuses the site: $(tail -5 "$LANE_DIR/config-check.log")"
"${old[@]}" logs --no-color > "$LANE_DIR/released.log" 2>&1
"${old[@]}" stop "${servers[@]}" > /dev/null 2>&1
sql "SELECT version || ' ' || encode(checksum, 'hex') FROM _sqlx_migrations ORDER BY version" > "$LANE_DIR/migrations-before.txt"
records > "$LANE_DIR/records-before.jsonl"
for table in client consent signing_key; do rows "$table" > "$LANE_DIR/$table-before.jsonl"; done
live=$(sql "SELECT (SELECT count(*) FROM authorization_grant WHERE revoked_at IS NULL) || ' grants, '
  || (SELECT count(*) FROM access_token WHERE revoked_at IS NULL AND expires_at > now()) || ' access tokens'")
count=$(wc -l < "$LANE_DIR/records-before.jsonl")
say "stopped: $count audit records ($(jq -r .kind "$LANE_DIR/records-before.jsonl" | sort | uniq -c | awk '{printf "%s%s %s", sep, $1, $2; sep=", "}')), live: $live, $(wc -l < "$LANE_DIR/consent-before.jsonl") consents, $(wc -l < "$LANE_DIR/client-before.jsonl") clients"
"${old[@]}" exec -T postgres pg_dump -U ferrosmart -Fc ferrosmart > "$LANE_DIR/backup.dump"

now_running=("${new[@]}")
up
ready "$issuer/health/readiness"
say "running: $(docker inspect --format '{{.Config.Image}} {{.Image}}' ferrosmart)"
ready http://localhost:8081/up

# ---- 3. What stays and what ends --------------------------------------------
sql "SELECT version || ' ' || encode(checksum, 'hex') FROM _sqlx_migrations WHERE success ORDER BY version" > "$LANE_DIR/migrations-after.txt"
added=$(diff "$LANE_DIR/migrations-before.txt" "$LANE_DIR/migrations-after.txt" | sed -n 's/^[<>] //p' || true)
[[ "$(cut -d' ' -f1 <<< "$added")" = $'9\n10\n11' ]] || fail "the migrations added are: $added"
say "0009 to 0011 are applied, and nothing before it changed"
records > "$LANE_DIR/records-after.jsonl"
cmp <(head -n "$count" "$LANE_DIR/records-after.jsonl") "$LANE_DIR/records-before.jsonl" || fail "the old audit records changed"
ended=$(sed -n "$((count + 1))p" "$LANE_DIR/records-after.jsonl")
jq -e '.kind == "grant-revoked" and (.document | tostring | contains("upgrade to 0.26.0"))' <<< "$ended" > /dev/null ||
  fail "the record after the old ones is: $(jq -c .kind <<< "$ended")"
say "the $count old audit records are the same in the same order, and the next says: $(jq -c '[.document.entity[0].detail[] | {(.type): .valueString}] | add' <<< "$ended")"
for table in client consent signing_key; do
  if ! cmp -s <(rows "$table") "$LANE_DIR/$table-before.jsonl"; then
    rows "$table" | diff "$LANE_DIR/$table-before.jsonl" - | jq -Rrc 'capture("^(?<side>[<>]) (?<row>.*)$") | .side + " " + (.row | fromjson | keys | join(","))' >&2 || true
    fail "the rows of $table changed"
  fi
done
say "every client of the site, consent and signing key is as it was"

for name in portal phone chart; do
  answer=$(refresh "$name" "${held[$name]}")
  [[ "$(jq -r '"\(.status) \(.error)"' <<< "$answer")" = "400 invalid_grant" ]] ||
    fail "the old refresh token of $name: $(jq -c '{status, error, error_description, scope}' <<< "$answer")"
done
say "the old refresh tokens of the secret, the public and the key client answer 400 invalid_grant"
[[ "$(curl -sS -u portal:wrong -d grant_type=refresh_token -d refresh_token=none "$issuer/token" | jq -r .error)" = invalid_client ]] ||
  fail "a wrong secret is not invalid_client"
for name in portal phone chart reports; do
  [[ "$(active "${access[$name]}")" = false ]] || fail "the old access token of $name is active, or the gateway is refused"
done
say "introspection answers the four old access tokens inactive, to the gateway with its old secret"
[[ "$(reports | jq -r .status)" = 200 ]] || fail "the key client gets no token"
location=$(LAUNCH_USER=patient "$root/scripts/idp/authorize.sh" keycloak \
  "$issuer/authorize?response_type=code&client_id=phone&redirect_uri=$(enc https://phone.example.org/callback)&scope=$(enc "$phone_scope")&state=old&aud=$(enc "$fhir")&code_challenge=$(printf x | openssl dgst -sha256 -binary | b64url)&code_challenge_method=S256&launch=$waiting" 2>&1 || true)
! grep -q 'code=' <<< "$location" || fail "a launch from before the upgrade opened access"
say "the launch registered before the upgrade opens nothing"

say "the tree:"
connect portal relative "$portal_scope"
[[ "$(basis portal)" = remembered ]] || fail "the relative was asked again at portal"
connect phone patient "$phone_scope" "$(launch)"
[[ "$(basis phone)" = remembered ]] || fail "the patient was asked again at phone"
connect chart clinician "$chart_scope"
connect leaving relative "$portal_scope"
[[ "$(basis leaving)" = page ]] || fail "the disconnected app was not asked about again"
signed_in=$(LAUNCH_USER=operator "$root/scripts/idp/operator-sign-in.sh" keycloak http://localhost:8081)
jq -e '.status == 200 and .page.component == "Overview"' <<< "$signed_in" > /dev/null || fail "the operator did not read the overview"
say "  the operator reads the console's overview"

"${new[@]}" run --rm --no-deps -v "$site/export:/export" ferrosmart audit export --out /export/log.ndjson \
  > "$LANE_DIR/export.log" 2>&1 || fail "the audit export failed: $(tail -3 "$LANE_DIR/export.log")"
docker run --rm --user 65532 -v "$site/export:/export:ro" --entrypoint cat "$(docker inspect --format "{{.Config.Image}}" ferrosmart-postgres)" \
  /export/log.ndjson > "$LANE_DIR/export.ndjson"
cmp <(head -n "$count" "$LANE_DIR/export.ndjson" | jq -cS .) <(jq -cS .document "$LANE_DIR/records-before.jsonl") ||
  fail "the export does not begin with the old records"
say "audit export: $(tail -1 "$LANE_DIR/export.log" | tr -d '\r'); its first $count are the old records"

# ---- 4. The released image on the upgraded database -------------------------
"${new[@]}" logs --no-color > "$LANE_DIR/tree.log" 2>&1
"${new[@]}" stop "${servers[@]}" > /dev/null 2>&1
total=$(records | wc -l)
status=0
timeout 90 "${old[@]}" run --rm --no-deps ferrosmart serve > "$LANE_DIR/released-again.log" 2>&1 || status=$?
[[ "$status" -ne 0 && "$status" -ne 124 ]] || fail "$released started on the upgraded database (exit $status)"
grep -qF 'cannot migrate the database' "$LANE_DIR/released-again.log" || fail "$released: $(tail -3 "$LANE_DIR/released-again.log")"
[[ "$(records | wc -l)" -eq "$total" ]] || fail "$released wrote to the upgraded database"
say "$released refuses the upgraded database (exit $status): $(grep -F 'cannot migrate' "$LANE_DIR/released-again.log" | tail -1 | tr -d '\r')"

# ---- 5. The way back: the backup, and the released image on it ---------------
sql "SELECT 1" > /dev/null
"${new[@]}" exec -T postgres dropdb -U ferrosmart --force ferrosmart
"${new[@]}" exec -T postgres createdb -U ferrosmart ferrosmart
"${new[@]}" exec -T postgres pg_restore -U ferrosmart -d ferrosmart --exit-on-error < "$LANE_DIR/backup.dump"
now_running=("${old[@]}")
up_released
ready "$issuer/health/readiness"
cmp <(records | head -n "$count") "$LANE_DIR/records-before.jsonl" || fail "the backup does not hold the old records"
[[ "$(post portal /token -d grant_type=refresh_token -d refresh_token=none | jq -r .error)" = invalid_grant ]] || fail "the restored portal does not authenticate"
say "the backup brings $released back, with its records and clients"
