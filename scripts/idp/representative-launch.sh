#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# A representative opens the record of the person they act for at a real
# FerroEHR (#1513, docs/architecture.md §13.6 item 16): FerroEHR from the
# image docs/VERSIONS.md pins, holding a parent, two children and one
# representation, FerroSMART on app/ferrosmart/representative/ferrosmart.toml,
# Keycloak as the login and the console as the page. The parent, who holds no
# role, opens the record of the child they act for and their own; the other
# child's number and a number of nobody get one answer; and once the
# representation is ended in FerroEHR, the app's running token is refused
# there and its next refresh ends the access. Every secret is made for the run
# and never kept. No specification governs the check itself: our own design.
#
#   scripts/idp/representative-launch.sh
#
# It expects what scripts/idp/keycloak-launch.sh expects, with ports 8080,
# 8081, 8180 and 9080 free on the loopback interface, and argon2. It writes its
# files and logs to LANE_DIR.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/idp/console.sh
source "$root/scripts/idp/console.sh"
case_dir="$root/app/ferrosmart/representative"
: "${LANE_PG:?the PostgreSQL URL}" "${LANE_DIR:?the run directory}"
mkdir -p "$LANE_DIR"
smart_url=http://localhost:8080
ehr_url=http://localhost:9080/ferroehr/rest/openehr/v1
extensions=http://localhost:9080/ferroehr/rest/extensions/v1
provider_issuer=urn:oid:2.999.7.9 provider_id=representative-lane
# The realm's person this case signs in as, with no role in the realm.
login=3f0b2c1e-6d1a-4b8e-9b7a-1c2d3e4f5a10

fail() {
  echo "representative-launch: $*" >&2
  exit 1
}

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

# The payload of a compact JWS (RFC 7515 §7.1), base64url decoded.
payload() {
  local part
  part=$(cut -d. -f2 <<< "$1" | tr '_-' '/+')
  while [[ $((${#part} % 4)) -ne 0 ]]; do part="$part="; done
  base64 -d <<< "$part"
}

finish() {
  local status=$?
  docker logs representative-ferroehr > "$LANE_DIR/ferroehr.log" 2>&1 || true
  kill "${smart:-}" "${console_pid:-}" "${console_ssr_pid:-}" 2> /dev/null || true
  docker rm -f representative-ferroehr representative-keycloak > /dev/null 2>&1 || true
  return "$status"
}
trap finish EXIT

# Runs FerroEHR on the configuration `file`: `mode` is docker's -d or --rm, and
# what follows is FerroEHR's command.
ehr_run() {
  local mode=$1 file=$2
  shift 2
  docker run "$mode" --name representative-ferroehr --network host \
    -v "$case_dir/$file:/etc/ferroehr/ferroehr.toml:ro" -v "$LANE_DIR:/lane:ro" \
    -e FERROEHR_CONFIG=/etc/ferroehr/ferroehr.toml -e "FERROEHR__DATABASE__URL=$LANE_PG/representative_ehr" \
    -e FERROEHR__USAGE_REPORT__ENABLED=false "$ehr_image" "$@"
}

# Starts FerroEHR on the configuration `file`, and waits until it is ready.
ehr_start() {
  local file=$1
  ehr_run -d "$file" > /dev/null
  for _ in $(seq 1 90); do
    curl -fsS -o /dev/null http://localhost:9080/health/readiness 2> /dev/null && return 0
    sleep 2
  done
  fail "FerroEHR is not ready on $file: $(docker logs --tail 20 representative-ferroehr 2>&1)"
}

# An access token (RFC 9068 §2) of the system that keeps the persons and the
# representations, signed with the key FerroEHR trusts as `lane_setup`.
setup_token() {
  local now header claims
  now=$(date +%s)
  header=$(printf '{"alg":"RS384","typ":"at+jwt","kid":"setup"}' | b64url)
  claims=$(jq -cjn --argjson now "$now" --arg jti "$(openssl rand -hex 16)" '{
    iss: "https://lane-setup.invalid", aud: "ferroehr-lane-setup", sub: "lane-setup", client_id: "lane-setup",
    scope: "system/composition-*.cr", iat: $now, exp: ($now + 240), jti: $jti}' | b64url)
  printf '%s.%s.%s' "$header" "$claims" \
    "$(printf '%s.%s' "$header" "$claims" | openssl dgst -sha384 -sign "$LANE_DIR/setup.pem" -binary | b64url)"
}

# Grants the setup client an operation in FerroEHR, as its operator.
ehr_grant() {
  docker exec representative-ferroehr /usr/local/bin/ferroehr party-binding grant \
    --issuer https://lane-setup.invalid --client-id lane-setup --operation "$@" < /dev/null > /dev/null
}

# Sends the body on stdin to `url` by `method` with the curl arguments that
# follow, and prints the id in the answer's ETag; a refusal prints what
# FerroEHR said.
ehr_send() {
  local method=$1 url=$2
  shift 2
  curl -sS --fail-with-body -D "$LANE_DIR/ehr-headers" -o "$LANE_DIR/ehr-answer" -X "$method" "$@" \
    -H 'Content-Type: application/json' -H 'Prefer: return=minimal' --data-binary @- "$url" ||
    fail "FerroEHR refused $method ${url#http://localhost:9080}: $(head -c 2000 "$LANE_DIR/ehr-answer")"
  grep -i '^etag:' "$LANE_DIR/ehr-headers" | sed -E 's/^[^"]*"([^"]*)".*/\1/'
}

# Stores a PERSON of the patient template named NAME, known by NUMBER, with
# the login SUB when one is given, and prints its id.
person() {
  local name=$1 number=$2 sub=${3:-} uid
  uid=$(jq -n --arg name "$name" --arg number "$number" --arg sub "$sub" '
    def text($v): {_type: "DV_TEXT", value: $v};
    def element($id; $name; $value): {_type: "ELEMENT", archetype_node_id: $id, name: $name, value: $value};
    {_type: "PERSON", archetype_node_id: "openEHR-DEMOGRAPHIC-PERSON.patient.v3",
     archetype_details: {_type: "ARCHETYPED", rm_version: "1.1.0",
       archetype_id: {_type: "ARCHETYPE_ID", value: "openEHR-DEMOGRAPHIC-PERSON.patient.v3"},
       template_id: {_type: "TEMPLATE_ID", value: "openEHR-DEMOGRAPHIC-PERSON.patient.v3.0.0"}},
     name: text($name),
     details: {_type: "ITEM_TREE", archetype_node_id: "id2", name: text("Details"), items: (
       (if $sub == "" then [] else [element("id3"; text("Patient identifier");
         {_type: "DV_IDENTIFIER", issuer: "urn:example:ferrosmart-login", id: $sub, type: "login"})] end)
       + [element("id36"; {_type: "DV_CODED_TEXT", value: "record_subject", defining_code: {_type: "CODE_PHRASE",
           terminology_id: {_type: "TERMINOLOGY_ID", value: "openehr_access"}, code_string: "record_subject"}};
         {_type: "DV_IDENTIFIER", issuer: "examples", id: $number})])},
     identities: [{_type: "PARTY_IDENTITY", archetype_node_id: "id6", name: text("Name"),
       details: {_type: "ITEM_TREE", archetype_node_id: "id7", name: text("Name structure"),
         items: [element("id8"; text("Full name"); text($name))]}}]}' |
    ehr_send POST "$ehr_url/demographic/person" -u "lane-admin:$admin_password")
  printf '%s\n' "${uid%%::*}"
}

# Creates the EHR of the person known by NUMBER, and prints its id.
record_of() {
  local number=$1
  jq -n --arg number "$number" '{_type: "EHR_STATUS", archetype_node_id: "openEHR-EHR-EHR_STATUS.generic.v1",
    archetype_details: {_type: "ARCHETYPED", rm_version: "1.1.0",
      archetype_id: {_type: "ARCHETYPE_ID", value: "openEHR-EHR-EHR_STATUS.generic.v1"}},
    name: {_type: "DV_TEXT", value: "EHR Status"}, is_queryable: true, is_modifiable: true,
    subject: {_type: "PARTY_SELF", external_ref: {_type: "PARTY_REF", namespace: "examples", type: "PERSON",
      id: {_type: "GENERIC_ID", scheme: "examples", value: $number}}}}' |
    ehr_send POST "$ehr_url/ehr" -H "Authorization: Bearer $(setup_token)"
}

# Records that the person `source` acts for the person `target` as their
# guardian, for the provider FerroEHR acts for, and prints the version's uid.
represent() {
  local source=$1 target=$2
  jq -n --arg source "$source" --arg target "$target" --arg issuer "$provider_issuer" --arg id "$provider_id" '
    def coded($terminology; $code): {_type: "DV_CODED_TEXT", value: $code, defining_code: {_type: "CODE_PHRASE",
      terminology_id: {_type: "TERMINOLOGY_ID", value: $terminology}, code_string: $code}};
    def person($id): {_type: "PARTY_REF", namespace: "demographic", type: "PERSON",
      id: {_type: "HIER_OBJECT_ID", value: $id}};
    "org.example::openEHR-DEMOGRAPHIC-PARTY_RELATIONSHIP.guardian.v1" as $archetype |
    {_type: "PARTY_RELATIONSHIP", archetype_node_id: $archetype,
     archetype_details: {_type: "ARCHETYPED", rm_version: "1.1.0",
       archetype_id: {_type: "ARCHETYPE_ID", value: $archetype}},
     name: coded("openehr_access"; "represents"),
     details: {_type: "ITEM_TREE", archetype_node_id: "at0002", name: {_type: "DV_TEXT", value: "details"}, items: [
       {_type: "ELEMENT", archetype_node_id: "at0003", name: coded("openehr_access"; "basis"),
        value: coded("HL7_RoleCode"; "GUARD")},
       {_type: "ELEMENT", archetype_node_id: "at0004", name: coded("openehr_access"; "provider"),
        value: {_type: "DV_IDENTIFIER", issuer: $issuer, id: $id, type: "ORGANISATION"}}]},
     source: person($source), target: person($target)}' |
    ehr_send POST "$extensions/demographic/party_relationship" -H "Authorization: Bearer $(setup_token)"
}

# Opens the record of NUMBER as the parent and prints the token response, or
# prints why it did not open and fails.
opens() {
  local number=$1
  LAUNCH_USER=clinician LAUNCH_PASSWORD=$password LAUNCH_PATIENT_NUMBER=$number \
    "$root/scripts/idp/standalone-launch.sh" keycloak "$smart_url" portal http://localhost:9000/callback \
    "$ehr_url" "openid fhirUser launch/patient offline_access patient/composition-*.r patient/composition-*.cu user/composition-*.r"
}

# The status FerroEHR answers the app's token TOKEN for the EHR `ehr_id`.
read_status() {
  local token=$1 ehr_id=$2
  curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" -H 'Accept: application/json' "$ehr_url/ehr/$ehr_id"
}

# 1. The keys, the passwords and the databases.
# shellcheck disable=SC2016 # the backticks are Markdown code spans of docs/VERSIONS.md, matched literally
ehr_image=$(grep -E '^\| FerroEHR resource server image \|' "$root/docs/VERSIONS.md" |
  grep -oE '`[^`]+@sha256:[0-9a-f]{64}`' | head -1 | tr -d '`')
[[ -n "$ehr_image" ]] || fail "no FerroEHR image pin in docs/VERSIONS.md"
password=$(openssl rand -hex 16) admin_password=$(openssl rand -hex 16)
printf '%s' "$admin_password" | argon2 "$(openssl rand -hex 8)" -id -t 2 -m 15 -p 1 -e |
  tr -d '\n' > "$LANE_DIR/admin-password-hash"
rm -f "$LANE_DIR/backend.pem"
"$root/target/debug/ferrosmart" key generate --out "$LANE_DIR/backend.pem"
for name in signing assertion setup; do
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$LANE_DIR/$name.pem" 2> /dev/null
done
jq -n --arg n "$(openssl rsa -in "$LANE_DIR/setup.pem" -noout -modulus | cut -d= -f2 | xxd -r -p | b64url)" \
  '{keys: [{kty: "RSA", kid: "setup", alg: "RS384", n: $n, e: "AQAB"}]}' > "$LANE_DIR/setup.jwks.json"
chmod 0644 "$LANE_DIR/setup.jwks.json" "$LANE_DIR/admin-password-hash"
psql "$LANE_PG/postgres" -q -c 'CREATE DATABASE representative_smart' -c 'CREATE DATABASE representative_ehr'
ferrosmart=("$root/target/debug/ferrosmart" --config "$case_dir/ferrosmart.toml"
  --set "ferrosmart.keys.private_key_files=$LANE_DIR/signing.pem"
  --set "ferrosmart.backend.keys.private_key_file=$LANE_DIR/backend.pem"
  --set "ferrosmart.upstream.0.oidc.private_key_jwt.keys.private_key_file=$LANE_DIR/assertion.pem"
  --set "ferrosmart.database.url=$LANE_PG/representative_smart" "${console_sets[@]}")

# 2. FerroEHR holds the persons, their records and the one representation.
ehr_start ferroehr-setup.toml
ehr_grant access_demographic
ehr_grant commit_composition --element origin=relay
ehr_grant write_representation --provider-issuer "$provider_issuer" --provider-id "$provider_id"
sub=$("${ferrosmart[@]}" subject --upstream keycloak --sub "$login")
parent=$(person "Example Parent" number-parent "$sub")
child=$(person "Example Child" number-child)
other=$(person "Other Child" number-other)
[[ -n "$parent" && -n "$child" && -n "$other" ]] || fail "FerroEHR named no PERSON"
own_ehr=$(record_of number-parent)
child_ehr=$(record_of number-child)
other_ehr=$(record_of number-other)
[[ -n "$own_ehr" && -n "$child_ehr" && -n "$other_ehr" ]] || fail "FerroEHR named no EHR"
representation=$(represent "$parent" "$child")
docker stop representative-ferroehr > /dev/null
docker rm representative-ferroehr > /dev/null
# A mapping that names its first party table derives other rows, so FerroEHR
# takes it by a refill with every replica stopped, which refuses until the
# lease of the one stopped above has run out.
refilled=
for _ in $(seq 1 45); do
  if ehr_run --rm ferroehr.toml party-binding refill > "$LANE_DIR/refill.log" 2>&1; then
    refilled=yes
    break
  fi
  sleep 2
done
[[ -n "$refilled" ]] || fail "FerroEHR did not take the mapping of FerroSMART's logins: $(tail -n 5 "$LANE_DIR/refill.log")"

# 3. The login, whose person holds no role, FerroSMART and the console, and
#    FerroEHR once more, which now binds the logins of FerroSMART.
jq 'del(.users[] | select(.username == "clinician") | .realmRoles)' \
  "$root/app/ferrosmart/examples/keycloak/ferrosmart-realm.json" > "$LANE_DIR/realm.json"
chmod 0644 "$LANE_DIR/realm.json"
KEYCLOAK_REALM="$LANE_DIR/realm.json" \
  "$root/scripts/idp/keycloak-up.sh" representative-keycloak "$password" "https://fhir.example.org/Person/parent"
console_client "$LANE_DIR"
"${ferrosmart[@]}" client apply "$case_dir/portal.json" "$LANE_DIR/console.json"
"${ferrosmart[@]}" serve > "$LANE_DIR/ferrosmart.log" 2>&1 &
smart=$!
for _ in $(seq 1 30); do
  curl -fsS -o /dev/null "$smart_url/.well-known/smart-configuration" 2> /dev/null && break
  sleep 1
done
console_start "$LANE_DIR" "$smart_url"
ehr_start ferroehr.toml
# FerroEHR binds the logins of an issuer once every replica that lived without
# it is gone, which the lease of the one stopped above decides.
key_space="SELECT state FROM party.binding_key_space WHERE issuer = 'urn:example:ferrosmart-login'"
state=
for _ in $(seq 1 90); do
  state=$(psql "$LANE_PG/representative_ehr" -Atqc "$key_space")
  [[ "$state" != active ]] || break
  sleep 2
done
[[ "$state" = active ]] || fail "FerroEHR does not bind FerroSMART's logins: ${state:-no key space}"

# 4. The parent opens the record of the child they act for, and their own.
answer=$(opens number-child)
token=$(jq -r .access_token <<< "$answer")
claims=$(payload "$token")
jq -e --arg ehr "$child_ehr" --arg sub "$sub" '.ehrId == $ehr and .sub == $sub and has("act") == false
  and (.fhirUser | endswith("/Person/parent"))' <<< "$claims" > /dev/null ||
  fail "the token does not name the parent and the child's record: $(jq -c '{ehrId, sub, fhirUser, act}' <<< "$claims")"
jq -e '.scope | split(" ") | any(. == "patient/composition-*.r") and (any(. == "patient/composition-*.cu" or startswith("user/")) | not)' \
  <<< "$answer" > /dev/null || fail "the scopes are not the reading ones: $(jq -r .scope <<< "$answer")"
got="$(read_status "$token" "$child_ehr") $(read_status "$token" "$other_ehr")"
[[ "$got" = "200 403" ]] || fail "FerroEHR answered '$got' for the child's record and the other child's, not '200 403'"
echo "representative-launch: the parent opened the child's record with no role; FerroEHR answered 200 for it and 403 for another"
own=$(opens number-parent)
[[ "$(payload "$(jq -r .access_token <<< "$own")" | jq -r .ehrId)" = "$own_ehr" ]] ||
  fail "the parent's own number did not open their own record"
echo "representative-launch: the parent opened their own record"

# 5. A record that is not for them and a number of nobody get one answer.
for number in number-other number-nobody; do
  if opens "$number" > /dev/null 2> "$LANE_DIR/$number.txt"; then fail "$number opened"; fi
  grep -qF 'the console found no patient' "$LANE_DIR/$number.txt" || fail "$number: $(cat "$LANE_DIR/$number.txt")"
done
cmp -s "$LANE_DIR/number-other.txt" "$LANE_DIR/number-nobody.txt" ||
  fail "a refused record and none are told apart: $(cat "$LANE_DIR/number-other.txt" "$LANE_DIR/number-nobody.txt")"
echo "representative-launch: a record that is not for them and no record got one answer: $(cat "$LANE_DIR/number-other.txt")"

# 6. The representation ends in FerroEHR: the running token is refused there,
#    and the next refresh ends the app's access.
refresh() {
  curl -sS "$smart_url/token" --data-urlencode grant_type=refresh_token --data-urlencode client_id=portal \
    --data-urlencode "refresh_token=$1"
}
renewed=$(refresh "$(jq -r .refresh_token <<< "$answer")")
token=$(jq -r '.access_token // empty' <<< "$renewed")
[[ -n "$token" ]] || fail "a refresh while the representation holds gave no token: $renewed"
ehr_send DELETE "$extensions/demographic/party_relationship/$representation" \
  -H "Authorization: Bearer $(setup_token)" < /dev/null > /dev/null
got=$(read_status "$token" "$child_ehr")
[[ "$got" = 403 ]] || fail "FerroEHR answered $got to the running token once the representation ended, not 403"
ended=$(refresh "$(jq -r .refresh_token <<< "$renewed")")
[[ "$(jq -r .error <<< "$ended")" = invalid_grant ]] || fail "the refresh after the end was not refused: $(jq -c 'del(.access_token, .refresh_token, .id_token)' <<< "$ended")"
echo "representative-launch: once the representation ended, FerroEHR refused the running token and the refresh ended the access"

# 7. No log line of FerroSMART or the console holds a number that was typed.
if grep -nE 'number-(child|other|nobody|parent)' "$LANE_DIR/ferrosmart.log" "$LANE_DIR/console.log"; then
  fail "a log line holds a number"
fi
psql "$LANE_PG/representative_smart" -Atqc "SELECT 'representative-launch: FerroSMART recorded the lookup of ' \
  || CASE WHEN document::text LIKE '%number-nobody%' THEN 'nobody' ELSE 'the other child' END || ' with outcome ' || outcome \
  || ' ' || coalesce(document->>'outcomeDesc', '') FROM audit_record \
  WHERE document::text LIKE '%number-nobody%' OR document::text LIKE '%number-other%' ORDER BY seq"
