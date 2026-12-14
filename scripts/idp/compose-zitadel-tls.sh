#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# ZITADEL's own database connection in the quickstart's ZITADEL example
# (#1129): `compose.yaml` with `compose.zitadel.yaml` brought up as their
# comments tell an operator to, as far as ZITADEL, with its secret made the
# way that comment makes it. Once ZITADEL's health check passes, every
# session ZITADEL holds in `zitadel-postgres` over the compose network must be
# TLS 1.3; ZITADEL reaches it under the DSN's sslmode=verify-full, so a
# certificate or host name it could not verify leaves it unhealthy and fails
# the run. Then, with a CA that did not sign the database's certificate in
# place of the development CA (#1131), ZITADEL must refuse the connection.
# Every secret is made for the run and removed after it. No specification
# governs the check itself: our own design.
#
#   scripts/idp/compose-zitadel-tls.sh
#
# It expects docker with compose and openssl, no `secrets/` directory in the
# checkout, and ports 8080, 8280 and 3000 free on the loopback interface. It
# writes its logs to LANE_DIR.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${LANE_DIR:?the run directory}"
mkdir -p "$LANE_DIR"

fail() {
  echo "compose-zitadel-tls: $*" >&2
  exit 1
}

[[ -e "$root/secrets" ]] && fail "a secrets/ directory exists in the checkout; this run makes its own"

compose=(docker compose -f "$root/compose.yaml" -f "$root/compose.zitadel.yaml")

cleanup() {
  "${compose[@]}" logs --no-color > "$LANE_DIR/compose.log" 2>&1 || true
  "${compose[@]}" down --volumes --remove-orphans > /dev/null 2>&1 || true
  rm -rf "$root/secrets"
}
trap cleanup EXIT

# The masterkey, made as the comment of compose.zitadel.yaml makes it; the
# services this run starts read no other secret.
mkdir -p "$root/secrets"
openssl rand -hex 16 | tr -d '\n' > "$root/secrets/zitadel_masterkey"
chmod 0644 "$root/secrets/zitadel_masterkey"

"${compose[@]}" up --detach --pull missing --quiet-pull zitadel > "$LANE_DIR/up.log" 2>&1 ||
  fail "ZITADEL and its database did not come up ($LANE_DIR/up.log)"
# NOTE: compose.zitadel.yaml, the zitadel service's health check: `zitadel ready` passes once
# ZITADEL has initialised its database and serves.
health=""
for _ in $(seq 1 120); do
  health=$(docker inspect --format '{{.State.Health.Status}}' ferrosmart-zitadel 2> /dev/null || true)
  [[ "$health" = healthy ]] && break
  sleep 3
done
[[ "$health" = healthy ]] || fail "ZITADEL is not healthy ($health; $LANE_DIR/compose.log)"

# NOTE: PostgreSQL 19 documentation, the pg_stat_ssl view: each session's TLS version, read
# here inside ZITADEL's database over its socket, which has no client address.
sessions=$("${compose[@]}" exec -T zitadel-postgres psql -U postgres -d postgres -Atc \
  "SELECT s.ssl, s.version FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid)
   WHERE a.usename = 'postgres' AND a.client_addr IS NOT NULL")
echo "compose-zitadel-tls: ZITADEL's database sessions (ssl|version): $(tr '\n' ' ' <<< "$sessions")"
[[ -n "$sessions" ]] || fail "ZITADEL holds no database session over the network"
! grep -vxF 't|TLSv1.3' <<< "$sessions" > /dev/null ||
  fail "a database session of ZITADEL is not TLS 1.3: $sessions"
echo "compose-zitadel-tls: ZITADEL reaches its database over TLS 1.3"

# The same ZITADEL with a CA that did not sign the database's certificate in
# place of the development CA: under sslmode=verify-full it must refuse the
# connection, name the unknown authority and hold no session.
foreign="$LANE_DIR/foreign-ca"
mkdir -p "$foreign"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj "/CN=ferrosmart-foreign-ca" -keyout "$foreign/ca-key.pem" -out "$foreign/ca.pem" 2> /dev/null
rm -f "$foreign/ca-key.pem"
chmod 0644 "$foreign/ca.pem"
"${compose[@]}" run --rm --no-deps -v "$foreign:/foreign:ro" --entrypoint sh zitadel-postgres-tls \
  -c 'rm -f /ca/ca.pem && cp /foreign/ca.pem /ca/ca.pem' > "$LANE_DIR/foreign-ca.log" 2>&1 ||
  fail "the foreign CA was not put in place ($LANE_DIR/foreign-ca.log)"
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
"${compose[@]}" restart zitadel > /dev/null 2>&1 || fail "ZITADEL did not restart"
refused=false
for _ in $(seq 1 60); do
  # NOTE: Go crypto/x509, UnknownAuthorityError: a chain to no root in the pool.
  if grep -q 'x509: certificate signed by unknown authority' \
    < <(docker logs --since "$since" ferrosmart-zitadel 2>&1); then
    refused=true
    break
  fi
  sleep 3
done
[[ "$refused" = true ]] ||
  fail "ZITADEL named no unknown authority with a foreign CA ($LANE_DIR/compose.log)"
sessions=$("${compose[@]}" exec -T zitadel-postgres psql -U postgres -d postgres -Atc \
  "SELECT s.ssl, s.version FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid)
   WHERE a.usename = 'postgres' AND a.client_addr IS NOT NULL")
[[ -z "$sessions" ]] || fail "ZITADEL holds a database session with a foreign CA: $sessions"
echo "compose-zitadel-tls: ZITADEL refuses its database under a foreign CA"
