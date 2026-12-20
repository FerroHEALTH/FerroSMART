#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
#
# FerroSMART's performance gate (#1012): ferrohealth-perf in its A/B mode,
# the head of a change judged against its base measured beside it on the
# same runner, each arm the release build of the server on two instances,
# each instance over its own database in one PostgreSQL reached over
# verified TLS 1.3, with the stub OpenID Provider as the upstream login the
# authorization code grant needs, each image at its docs/VERSIONS.md pin.
#
# The judgement (#1207), the tool's own rule (ferrohealth-perf README, "The
# A/B run"): four pairs of load phases, the arms run at once and each pair
# led by the other arm, the follower half the plan's cycle in, which needs
# an odd count of requests. The pairs take each arm's two instances in
# turn, so an instance that runs slower for a whole run widens the noise
# floor instead of reading as a change. Each load metric is the median over
# the pairs of the head's value over the base's. A latency quantile breaches
# in a pair only when the head's 95 % rank interval lies wholly above the
# base's, scaled by the tolerance and the noise floor, and a metric fails
# only when it breaches in most pairs. A quantile whose interval is open
# above, as a p99 is below about 1,000 samples a window (the plan gives
# each token group about 165), is reported and warned about, never judged,
# so the p50 and p95 carry the latency judgement.
#
#   scripts/perf/gate.sh build [BASE]
#       Builds the release server of the checkout, the head, and of its
#       base: the merge base of HEAD with BASE, a commit or ref, or with no
#       BASE the newest ferrosmart-v* tag before HEAD, else HEAD's first
#       parent. The base is built from `git archive` of that commit under
#       target/, with its own toolchain pin, into the same target directory.
#   scripts/perf/gate.sh run
#       Starts PostgreSQL, the provider and four servers, the head's
#       instances on localhost:8080 and 8082 and the base's on 8081 and
#       8083, each configured by the environment alone so the base reads it
#       too, applies perf/clients to each (the Backend Services client with
#       the JWK Set of a key drawn for the run), seeds the same
#       authorization codes into every database, takes an access token of
#       each server, and runs `ferrohealth-perf ab` with perf/plan.toml. Exit 0 when the gate holds, 1 when it fails, 2 when
#       the run cannot be judged or set up.
#   scripts/perf/gate.sh --self-test
#       Proves the pin reader, the base resolution, the code file and the
#       secret reader offline.
#
# Needs Docker, curl, git, jq, openssl and ferrohealth-perf on PATH, on
# Linux, where the tool reads the servers' CPU and memory from /proc. No
# specification governs this: our own design.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
readonly PLAN=perf/plan.toml
readonly CLIENTS=perf/clients
readonly WORK=target/perf-run
readonly BASE_TREE=target/perf-base
# Each instance of an arm: its name, its port and its database.
readonly HEAD_INSTANCES=("head1 8080 ferrosmart_head1" "head2 8082 ferrosmart_head2")
readonly BASE_INSTANCES=("base1 8081 ferrosmart_base1" "base2 8083 ferrosmart_base2")
readonly RESOURCE=http://localhost:8090/fhir
readonly REDIRECT=http://localhost:9000/callback
readonly PG_NAME=ferrosmart-perf-postgres
readonly PROVIDER_NAME=ferrosmart-perf-provider
readonly PROVIDER=http://localhost:8180/perf
readonly PG_PASSWORD=perf
# The codes each arm is seeded with: more than the load and confirmation
# phases of perf/plan.toml send, so no code is sent twice.
readonly CODES=12000

# The CA a run makes for its PostgreSQL, which every URL verifies against.
pg_ca() { printf '%s/%s/pg-tls/ca.pem' "$root" "$WORK"; }
server_url() { printf 'postgresql://ferrosmart:%s@localhost:5432/%s?sslmode=verify-full&sslrootcert=%s' "$PG_PASSWORD" "$1" "$(pg_ca)"; }
admin_url() { printf 'postgresql://postgres:%s@localhost:5432/%s?sslmode=verify-full&sslrootcert=%s' "$PG_PASSWORD" "$1" "$(pg_ca)"; }

# pg_tls DIR: a CA made for the run and a certificate it signs for
# localhost and 127.0.0.1, with its key, and a pg_hba.conf that admits TCP
# over TLS alone; the CA's key is discarded.
pg_tls() {
  local dir="$1"
  mkdir -p "$dir"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
    -subj "/CN=ferrosmart-perf-ca" -keyout "$dir/ca-key.pem" -out "$dir/ca.pem" 2> /dev/null
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -subj "/CN=localhost" -keyout "$dir/server-key.pem" -out "$dir/server.csr" 2> /dev/null
  printf '%s\n' "subjectAltName = DNS:localhost, IP:127.0.0.1" 'basicConstraints = critical, CA:FALSE' \
    'keyUsage = critical, digitalSignature' 'extendedKeyUsage = serverAuth' > "$dir/server.ext"
  openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca-key.pem" \
    -set_serial 1 -days 2 -extfile "$dir/server.ext" -out "$dir/server.pem" 2> /dev/null
  rm -f "$dir/ca-key.pem" "$dir/server.csr" "$dir/server.ext"
  printf 'local all all trust\nhostssl all all all scram-sha-256\n' > "$dir/pg_hba.conf"
  chmod 0644 "$dir/server.pem" "$dir/server-key.pem" "$dir/ca.pem" "$dir/pg_hba.conf"
}

die() {
  echo "perf-gate: $*" >&2
  exit 2
}

# pin ITEM [MATRIX]: the image of the docs/VERSIONS.md row whose first cell
# is ITEM, as name:tag@digest, written either way the matrix writes it.
pin() {
  local item="$1" matrix="${2:-$root/docs/VERSIONS.md}"
  awk -F'|' -v item="$item" '{ gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2) }
    $2 == item {
      if (match($3, /`[^`]+`/)) image = substr($3, RSTART + 1, RLENGTH - 2)
      if (image ~ /@sha256:/) { print image; exit }
      if (match($3, /sha256:[0-9a-f]+/)) digest = substr($3, RSTART, RLENGTH)
      if (image != "" && digest != "") print image "@" digest
      exit
    }' "$matrix"
}

# base_rev [BASE] [AT]: the commit the base is built from, resolved from AT
# (HEAD by default).
base_rev() {
  local base="${1:-}" at="${2:-HEAD}" tag
  [[ "$base" =~ ^0+$ ]] && base=""
  if [[ -n "$base" ]]; then
    git -C "$root" merge-base "$at" "$base"
  elif tag="$(git -C "$root" describe --tags --abbrev=0 --match 'ferrosmart-v*' "$at^" 2> /dev/null)"; then
    git -C "$root" rev-parse "$tag^{commit}"
  else
    git -C "$root" rev-parse "$at^1"
  fi
}

# codes N: N lines of JSON, each an authorization code and its PKCE
# verifier (RFC 7636 §4.1: 43 to 128 unreserved characters).
codes() {
  local count="$1" n
  for ((n = 1; n <= count; n++)); do
    printf '{"code":"perf-code-%07d","verifier":"perf-verifier-%07d-0123456789abcdefghijklmnopqrstuv"}\n' "$n" "$n"
  done
}

# seed_sql N CLIENT: the SQL that stores the N codes of `codes N` for
# CLIENT, each held by its SHA-256 and with the S256 challenge of its
# verifier, both base64url as the server keeps them.
seed_sql() {
  local count="$1" client="$2"
  cat << SQL
INSERT INTO authorization_code
  (code_hash, client_id, redirect_uri, code_challenge, audience, subject, scope, auth_time, expires_at)
SELECT rtrim(translate(encode(sha256(convert_to(format('perf-code-%s', lpad(n::text, 7, '0')), 'UTF8')), 'base64'), '+/', '-_'), '='),
  '$client', '$REDIRECT',
  rtrim(translate(encode(sha256(convert_to(format('perf-verifier-%s-0123456789abcdefghijklmnopqrstuv', lpad(n::text, 7, '0')), 'UTF8')), 'base64'), '+/', '-_'), '='),
  '$RESOURCE', 'perf-person', 'user/Observation.rs',
  extract(epoch FROM now())::bigint, now() + interval '3 hours'
FROM generate_series(1, $count) AS n;
SQL
}

# b64url: stdin as unpadded base64url (RFC 4648 §5).
b64url() {
  base64 | tr -d '\n=' | tr '+/' '-_'
}

# jwk PEM KID: the public JWK of the P-384 key in PEM, named KID, for ES384
# (RFC 7518 §6.2.1): the last 96 bytes of its SubjectPublicKeyInfo are the
# uncompressed point's x and y.
jwk() {
  local pem="$1" kid="$2" point x y
  point="$(openssl pkey -in "$pem" -pubout -outform DER 2> /dev/null | tail -c 96 | od -An -v -tx1 | tr -d ' \n')"
  [[ "${#point}" -eq 192 ]] || return 1
  x="$(printf '%s' "${point:0:96}" | xxd -r -p | b64url)"
  y="$(printf '%s' "${point:96:96}" | xxd -r -p | b64url)"
  jq -cn --arg x "$x" --arg y "$y" --arg kid "$kid" \
    '{kty: "EC", crv: "P-384", x: $x, y: $y, kid: $kid, use: "sig", alg: "ES384"}'
}

# clients DIR KEY: perf/clients written to DIR, the Backend Services client
# with the JWK Set of the P-384 key in KEY.
clients() {
  local dir="$1" pem="$2" file key
  key="$(jwk "$pem" perf-backend-1)" || return 1
  mkdir -p "$dir"
  for file in "$root/$CLIENTS"/*.json; do
    if [[ "${file##*/}" == perf-backend.json ]]; then
      jq --argjson key "$key" '.jwks = {keys: [$key]}' "$file" > "$dir/${file##*/}"
    else
      cp "$file" "$dir/"
    fi
  done
}

# secret LOG CLIENT: the secret `ferrosmart client apply` printed for CLIENT
# in LOG.
secret() {
  local log="$1" client="$2"
  awk -v client="\"$client\"" '$3 == client && $4 == "client_secret" { print $5; exit }' "$log"
}

# build [BASE]: the base's release server into target/perf-base/ferrosmart,
# then the head's into target/release/ferrosmart.
build() {
  local rev
  cd "$root"
  rev="$(base_rev "${1:-}")" || die "the base of ${1:-the previous release} cannot be resolved"
  echo "perf-gate: the base is $rev"
  rm -rf "$BASE_TREE"
  mkdir -p "$BASE_TREE/src"
  git archive "$rev" | tar -x -C "$BASE_TREE/src"
  printf '%s\n' "$rev" > "$BASE_TREE/rev"
  (cd "$BASE_TREE/src" && cargo build --release --locked -p ferrosmart --target-dir "$root/target")
  cp target/release/ferrosmart "$BASE_TREE/ferrosmart"
  cargo build --release --locked -p ferrosmart
}

pids=()
cleanup() {
  local pid
  for pid in "${pids[@]}"; do
    [[ -n "$pid" ]] && kill "$pid" 2> /dev/null || true
    [[ -n "$pid" ]] && wait "$pid" 2> /dev/null || true
  done
  docker rm --force --volumes "$PG_NAME" "$PROVIDER_NAME" > /dev/null 2>&1 || true
}

wait_for() {
  local what="$1" tries="$2"
  shift 2
  for _ in $(seq 1 "$tries"); do
    "$@" > /dev/null 2>&1 && return 0
    sleep 1
  done
  die "$what did not come up"
}

# arm_env NAME PORT: the environment of the arm NAME and its port, one
# NAME=VALUE a line; the arm reads its database URL from its db-url file.
# The interaction URL is an https one on a .invalid host (RFC 6761 §6.4):
# no phase of the plan reaches it, and https is the form every release
# since the section takes, so the base reads it too.
arm_env() {
  local dir="$WORK/$1" port="$2"
  printf '%s\n' \
    "FERROSMART__SERVER__LISTEN=127.0.0.1:$port" \
    "FERROSMART__FERROSMART__ISSUER=http://localhost:$port" \
    "FERROSMART__FERROSMART__KEYS__PRIVATE_KEY_FILES=$root/$WORK/signing.pem" \
    "FERROSMART__FERROSMART__DATABASE__URL_FILE=$root/$dir/db-url" \
    "FERROSMART__FERROSMART__RESOURCE__0__BASE=$RESOURCE" \
    "FERROSMART__FERROSMART__RESOURCE__0__KIND=fhir" \
    "FERROSMART__FERROSMART__ASSURANCE_MINIMUM=none" \
    "FERROSMART__FERROSMART__UPSTREAM__0__NAME=stub" \
    "FERROSMART__FERROSMART__UPSTREAM__0__OIDC__ISSUER=$PROVIDER" \
    "FERROSMART__FERROSMART__UPSTREAM__0__OIDC__CLIENT_ID=ferrosmart" \
    "FERROSMART__FERROSMART__UPSTREAM__0__OIDC__CLIENT_SECRET_BASIC__SECRET=perf" \
    "FERROSMART__FERROSMART__BACKEND__ALGORITHM=ES384" \
    "FERROSMART__FERROSMART__BACKEND__KEYS__PRIVATE_KEY_FILE=$root/$WORK/backend.pem" \
    "FERROSMART__FERROSMART__ACCESS_TOKEN_LIFETIME=1h" \
    "FERROSMART__FERROSMART__INTERACTION__URL=https://console.invalid/interaction" \
    "FERROSMART__FERROSMART__INTERACTION__CLIENT_ID=ferrosmart-console" \
    "FERROSMART__TELEMETRY__FILTER=warn"
}

# serve NAME BINARY DB PORT: applies the clients and starts the arm in the
# background; prints the server's own pid, which the tool reads its CPU and
# memory from (`env` hands its pid to the binary it runs).
serve() {
  local name="$1" binary="$2" db="$3" port="$4" dir="$WORK/$1"
  local -a environment
  mkdir -p "$dir"
  chmod 0700 "$dir"
  server_url "$db" > "$dir/db-url"
  mapfile -t environment < <(arm_env "$name" "$port")
  env "${environment[@]}" "$binary" client apply "$root/$WORK/clients"/*.json > "$dir/apply.log" 2>&1 \
    || die "the $name server refused the clients: $(tail -n 3 "$dir/apply.log" | tr '\n' ' ')"
  env "${environment[@]}" "$binary" serve > "$dir/server.log" 2>&1 &
  echo "$!"
}

# server_up NAME PORT: waits for the arm NAME to answer its SMART
# configuration, else exits 2 quoting the end of its log.
server_up() {
  local name="$1" port="$2"
  for _ in $(seq 1 60); do
    curl --fail --silent "http://localhost:$port/.well-known/smart-configuration" > /dev/null 2>&1 && return 0
    sleep 1
  done
  die "the $name server did not come up: $(tail -n 5 "$WORK/$name/server.log" 2> /dev/null | tr '\n' ' ')"
}

# access_token PORT: an access token of the server on PORT, from the code
# past the seeded ones.
access_token() {
  local port="$1" verifier
  verifier="$(printf 'perf-verifier-%07d-0123456789abcdefghijklmnopqrstuv' "$((CODES + 1))")"
  curl --fail --silent --show-error -X POST "http://localhost:$port/token" \
    -d grant_type=authorization_code -d "code=$(printf 'perf-code-%07d' "$((CODES + 1))")" \
    --data-urlencode "redirect_uri=$REDIRECT" -d client_id=perf-app -d "code_verifier=$verifier" |
    jq -er .access_token
}

start() {
  local image provider db
  image="$(pin "PostgreSQL test image")"
  provider="$(pin "Stub OpenID Provider image")"
  [[ -n "$image" && -n "$provider" ]] || die "docs/VERSIONS.md pins no test image"
  [[ -x target/release/ferrosmart ]] || die "target/release/ferrosmart is not built"
  [[ -x "$BASE_TREE/ferrosmart" ]] || die "$BASE_TREE/ferrosmart is not built: run gate.sh build first"
  rm -rf "$WORK"
  mkdir -p "$WORK"
  chmod 0700 "$WORK"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$WORK/signing.pem" 2> /dev/null
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$WORK/backend.pem" 2> /dev/null
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$WORK/dpop.pem" 2> /dev/null
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$WORK/client.pem" 2> /dev/null
  clients "$WORK/clients" "$WORK/client.pem" || die "the Backend Services client's JWK Set could not be written"
  codes "$CODES" > "$WORK/codes.jsonl"

  # TLS 1.3 alone, the key handed to the postgres user inside the
  # container, and TCP admitted over TLS alone (pg_tls).
  pg_tls "$WORK/pg-tls"
  docker run --detach --name "$PG_NAME" --publish 127.0.0.1:5432:5432 \
    --env POSTGRES_PASSWORD="$PG_PASSWORD" --env POSTGRES_DB=ferrosmart \
    --volume "$root/$WORK/pg-tls:/tls-src:ro" --entrypoint bash "$image" -c \
    'install -d -o postgres -g postgres -m 0700 /etc/pg-tls &&
     install -o postgres -g postgres -m 0600 /tls-src/server-key.pem /etc/pg-tls/ &&
     install -o postgres -g postgres -m 0644 /tls-src/server.pem /tls-src/pg_hba.conf /etc/pg-tls/ &&
     exec docker-entrypoint.sh postgres -c ssl=on -c ssl_min_protocol_version=TLSv1.3 \
       -c ssl_cert_file=/etc/pg-tls/server.pem -c ssl_key_file=/etc/pg-tls/server-key.pem \
       -c hba_file=/etc/pg-tls/pg_hba.conf' > /dev/null
  wait_for PostgreSQL 60 docker exec "$PG_NAME" pg_isready --username postgres --dbname ferrosmart --host 127.0.0.1
  # The server's own role, never a superuser; the tool reads the backends
  # as the superuser. Each instance has a database of its own, so each
  # counts its own transactions.
  local -a create=(--command "CREATE ROLE ferrosmart LOGIN PASSWORD '${PG_PASSWORD}'")
  local instance name port
  for instance in "${HEAD_INSTANCES[@]}" "${BASE_INSTANCES[@]}"; do
    read -r name port db <<< "$instance"
    create+=(--command "CREATE DATABASE $db OWNER ferrosmart")
  done
  docker exec "$PG_NAME" psql --quiet -v ON_ERROR_STOP=1 --username postgres --dbname ferrosmart \
    "${create[@]}" > /dev/null

  docker run --detach --name "$PROVIDER_NAME" --publish 127.0.0.1:8180:8180 \
    --env SERVER_PORT=8180 "$provider" > /dev/null
  wait_for "the OpenID Provider" 60 curl --fail --silent "$PROVIDER/.well-known/openid-configuration"

  for instance in "${HEAD_INSTANCES[@]}"; do
    read -r name port db <<< "$instance"
    pids+=("$(serve "$name" target/release/ferrosmart "$db" "$port")")
  done
  for instance in "${BASE_INSTANCES[@]}"; do
    read -r name port db <<< "$instance"
    pids+=("$(serve "$name" "$BASE_TREE/ferrosmart" "$db" "$port")")
  done
  for instance in "${HEAD_INSTANCES[@]}" "${BASE_INSTANCES[@]}"; do
    read -r name port db <<< "$instance"
    server_up "$name" "$port"
    seed_sql "$((CODES + 1))" perf-app | docker exec --interactive "$PG_NAME" \
      psql --quiet -v ON_ERROR_STOP=1 --username ferrosmart --dbname "$db" > /dev/null \
      || die "the codes could not be seeded into $db"
  done
}

# arm_flags ARM FIRST DIR INSTANCE...: the `ferrohealth-perf ab` flags of
# the arm ARM (base or head), one set per instance, whose pid is the
# FIRST-th of `pids` onward and whose apply log is under DIR: its URL, pid,
# database and plan values, each value numbered for its instance.
arm_flags() {
  local arm="$1" at="$2" work="$3" n=0 instance name port db secret token
  shift 3
  for instance in "$@"; do
    read -r name port db <<< "$instance"
    n=$((n + 1))
    secret="$(secret "$work/$name/apply.log" perf-introspector)"
    [[ -n "$secret" ]] || die "the $name server issued the introspecting client no secret"
    token="$(access_token "$port")" || die "the $name server issued no access token"
    printf '%s\n' "--$arm-url" "http://localhost:$port" "--$arm-pid" "${pids[$((at + n - 1))]}" \
      "--$arm-database-url" "$(admin_url "$db")" \
      "--$arm-var" "$n:INTROSPECTOR_BASIC=$(printf 'perf-introspector:%s' "$secret" | base64 | tr -d '\n')" \
      "--$arm-var" "$n:ACCESS_TOKEN=$token"
  done
}

# setup_fails_unjudged: any command of the setup that fails, in a function
# or a subshell too, ends the run with exit 2, a run that could not be judged
# and says nothing about the code, such as an image the runner cannot pull.
setup_fails_unjudged() {
  set -E
  trap 'echo "perf-gate: a setup step failed (exit $?), so the run cannot be judged" >&2; exit 2' ERR
}

run() {
  [[ $# -eq 0 ]] || die "usage: gate.sh run"
  cd "$root"
  command -v ferrohealth-perf > /dev/null || die "ferrohealth-perf is not on PATH"
  trap cleanup EXIT
  setup_fails_unjudged
  start
  local code=0 instance name port db
  local -a base_flags head_flags
  mapfile -t head_flags < <(arm_flags head 0 "$WORK" "${HEAD_INSTANCES[@]}")
  mapfile -t base_flags < <(arm_flags base "${#HEAD_INSTANCES[@]}" "$WORK" "${BASE_INSTANCES[@]}")
  [[ "${#head_flags[@]}" -eq $((10 * ${#HEAD_INSTANCES[@]})) && "${#base_flags[@]}" -eq $((10 * ${#BASE_INSTANCES[@]})) ]] \
    || die "an instance's flags could not be read"
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    printf "The base is \`%s\`.\n\n" "$(< "$BASE_TREE/rev")" >> "$GITHUB_STEP_SUMMARY"
  fi
  mkdir -p target/perf
  ferrohealth-perf ab --plan "$PLAN" --pairs 4 "${base_flags[@]}" "${head_flags[@]}" \
    --out-dir target/perf || code=$?
  if [[ "$code" -ne 0 ]]; then
    for instance in "${HEAD_INSTANCES[@]}" "${BASE_INSTANCES[@]}"; do
      read -r name port db <<< "$instance"
      echo "perf-gate: the $name server's log follows" >&2
      tail -n 50 "$WORK/$name/server.log" >&2
    done
  fi
  exit "$code"
}

self_test() {
  local work n=0 failed=0
  work="$(mktemp -d)"
  # shellcheck disable=SC2064 # expand $work now
  trap "rm -r -- '$work'" EXIT
  check() {
    local what="$1" expected="$2" actual="$3"
    n=$((n + 1))
    if [[ "$expected" != "$actual" ]]; then
      echo "  FAIL: $what: expected [$expected], got [$actual]" >&2
      failed=1
    fi
  }
  # shellcheck disable=SC2016 # the backticks are the row's, never expanded
  printf '| Item | Pin | Repeated in |\n|---|---|---|\n| PostgreSQL test image | `postgres:19.0`, index digest `sha256:00ab`, the oldest | x |\n' > "$work/matrix.md"
  check "a pin is read as name:tag@digest" "postgres:19.0@sha256:00ab" "$(pin "PostgreSQL test image" "$work/matrix.md")"
  # shellcheck disable=SC2016 # the backticks are the row's, never expanded
  printf '| Stub | `ghcr.io/x/y:1@sha256:00cd`, a stub | x |\n' >> "$work/matrix.md"
  check "a pin written with its digest is read as written" "ghcr.io/x/y:1@sha256:00cd" "$(pin "Stub" "$work/matrix.md")"
  check "a missing row reads empty" "" "$(pin "Nothing" "$work/matrix.md")"
  check "the pinned images are read from docs/VERSIONS.md" 1 "$([[ "$(pin "PostgreSQL test image")" == postgres:*@sha256:* && "$(pin "Stub OpenID Provider image")" == *@sha256:* ]] && echo 1 || echo 0)"
  codes 3 > "$work/codes.jsonl"
  check "one code a line" 3 "$(wc -l < "$work/codes.jsonl" | tr -d ' ')"
  check "every line is a code and a verifier" 3 "$(jq -s '[.[] | select(.code and (.verifier | length) >= 43 and (.verifier | length) <= 128)] | length' "$work/codes.jsonl")"
  check "the codes differ" 3 "$(jq -r .code "$work/codes.jsonl" | sort -u | wc -l | tr -d ' ')"
  check "the SQL seeds the codes the file holds" 1 "$(seed_sql 3 perf-app | grep -c 'generate_series(1, 3)')"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$work/client.pem" 2> /dev/null
  local key
  key="$(jwk "$work/client.pem" k1)"
  check "the JWK names a P-384 key for ES384" "EC P-384 ES384 k1" "$(jq -r '"\(.kty) \(.crv) \(.alg) \(.kid)"' <<< "$key")"
  check "x and y are 48 bytes each, base64url" "64 64" "$(jq -r '"\(.x | length) \(.y | length)"' <<< "$key")"
  check "the coordinates are the key's own" \
    "$(openssl pkey -in "$work/client.pem" -pubout -outform DER 2> /dev/null | tail -c 96 | od -An -v -tx1 | tr -d ' \n')" \
    "$(for c in x y; do jq -r ".$c" <<< "$key" | tr -- '-_' '+/' | awk '{ n = length($0) % 4; if (n) $0 = $0 substr("==", 1, 4 - n); print }' | base64 -d | od -An -v -tx1 | tr -d ' \n'; done)"
  clients "$work/clients" "$work/client.pem"
  check "the Backend Services client carries the key's JWK Set" perf-backend-1 "$(jq -r '.jwks.keys[0].kid' "$work/clients/perf-backend.json")"
  check "every client document is written" "$(find "$root/$CLIENTS" -name '*.json' | wc -l | tr -d ' ')" "$(find "$work/clients" -name '*.json' | wc -l | tr -d ' ')"
  printf 'ok: client "perf-app" applied\nok: client "perf-introspector" client_secret s3cr3t\n' > "$work/apply.log"
  check "the issued secret is read" s3cr3t "$(secret "$work/apply.log" perf-introspector)"
  check "a client with no secret reads empty" "" "$(secret "$work/apply.log" perf-app)"
  pg_tls "$work/pg-tls"
  check "the run's CA signs the PostgreSQL certificate" OK \
    "$(openssl verify -CAfile "$work/pg-tls/ca.pem" "$work/pg-tls/server.pem" 2> /dev/null | awk '{ print $NF }')"
  check "the certificate names localhost and 127.0.0.1" "DNS:localhost, IP Address:127.0.0.1" \
    "$(openssl x509 -in "$work/pg-tls/server.pem" -noout -ext subjectAltName 2> /dev/null | tail -n 1 | sed 's/^ *//')"
  check "the CA's key is discarded" no "$([[ -e "$work/pg-tls/ca-key.pem" ]] && echo yes || echo no)"
  check "TCP is admitted over TLS alone" "hostssl" "$(awk '$1 != "local" { print $1 }' "$work/pg-tls/pg_hba.conf")"
  check "every database URL is verified in full against the run's CA" 2 \
    "$({ server_url db; echo; admin_url db; echo; } | grep -c "^postgresql://[a-z]*:perf@localhost:5432/db?sslmode=verify-full&sslrootcert=$root/$WORK/pg-tls/ca.pem\$")"
  check "the interaction URL is https, which the base and the head both take" \
    "https://console.invalid/interaction" \
    "$(arm_env base1 8081 | sed -n 's/^FERROSMART__FERROSMART__INTERACTION__URL=//p')"
  check "the plan's cycle is an odd count of requests, so neither arm pays for the order" 1 \
    "$(($(grep -c '^\[\[requests\]\]$' "$root/$PLAN") % 2))"
  mkdir -p "$work/flags/i1" "$work/flags/i2"
  printf 'ok: client "perf-introspector" client_secret one\n' > "$work/flags/i1/apply.log"
  printf 'ok: client "perf-introspector" client_secret two\n' > "$work/flags/i2/apply.log"
  local flags
  flags="$(
    pids=(11 12 21 22)
    access_token() { echo "token-$1"; }
    arm_flags base 2 "$work/flags" "i1 9001 db1" "i2 9002 db2"
  )" 2> /dev/null || true
  check "each instance of an arm gets its URL, pid, database and values" 20 "$(wc -l <<< "$flags" | tr -d ' ')"
  check "an arm's pids are read from its own offset" "21 22" "$(grep -A1 '^--base-pid$' <<< "$flags" | grep -v -- '^--' | paste -sd' ' -)"
  check "each value is numbered for its instance" "1:ACCESS_TOKEN=token-9001 2:ACCESS_TOKEN=token-9002" \
    "$(grep '^[12]:ACCESS_TOKEN=' <<< "$flags" | paste -sd' ' -)"
  check "each instance's credential carries its own secret" "perf-introspector:two" \
    "$(grep '^2:INTROSPECTOR_BASIC=' <<< "$flags" | cut -d= -f2- | base64 -d)"
  local repo="$work/repo" saved_root="$root"
  git init --quiet "$repo"
  commit() {
    local subject="$1"
    git -C "$repo" -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit --quiet --allow-empty -m "$subject"
  }
  commit one
  commit two
  git -C "$repo" -c tag.gpgsign=false tag ferrosmart-v0.0.1
  git -C "$repo" -c tag.gpgsign=false tag ferrohealth-smart-v9.9.9
  commit three
  git -C "$repo" branch side
  commit four
  git -C "$repo" checkout --quiet side
  commit side-only
  git -C "$repo" checkout --quiet -
  root="$repo"
  check "with no BASE the base is the newest ferrosmart tag before HEAD" \
    "$(git -C "$repo" rev-parse ferrosmart-v0.0.1)" "$(base_rev "")"
  check "a BASE names its merge base with HEAD" \
    "$(git -C "$repo" rev-parse HEAD~1)" "$(base_rev side)"
  check "an all-zero BASE takes the previous release" \
    "$(git -C "$repo" rev-parse ferrosmart-v0.0.1)" "$(base_rev 0000000000000000000000000000000000000000)"
  check "with no tag before it the base is the first parent" \
    "$(git -C "$repo" rev-parse ferrosmart-v0.0.1~1)" "$(base_rev "" ferrosmart-v0.0.1)"
  root="$saved_root"
  local code=0
  # A separate shell, since a list's `||` would suspend the trap it tests.
  bash -c "$(declare -f setup_fails_unjudged); setup_fails_unjudged; failing() { false; }; failing; echo unreached" \
    > "$work/setup.out" 2> /dev/null || code=$?
  check "a setup step that fails exits 2" 2 "$code"
  check "nothing after the failed step runs" "" "$(< "$work/setup.out")"
  [[ "$failed" -eq 0 ]] || exit 1
  echo "perf-gate: self-test OK ($n checks)."
}

case "${1:-}" in
  build)
    shift
    build "$@"
    ;;
  run)
    shift
    run "$@"
    ;;
  --self-test) self_test ;;
  *) die "usage: gate.sh build [BASE] | run | --self-test" ;;
esac
