#!/bin/sh
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
#
# A quickstart PostgreSQL's TLS (compose.yaml, the `postgres-tls` service),
# run by each `docker compose up`. It makes a development CA, NOT for
# anything real, and with it a certificate for the name $1: the certificate,
# its key (0600, owned by postgres) and a pg_hba.conf that admits the
# network over TLS alone, by the method $2, go onto the volume PostgreSQL
# mounts, the CA's certificate onto the volume its clients trust, and the
# CA's key is discarded. A set already on the volumes is kept. No
# specification governs this: our own design.
set -eu

name=$1
method=$2
if [ -f /tls/server.pem ] && [ -f /tls/server-key.pem ] && [ -f /tls/pg_hba.conf ] &&
  [ -f /ca/ca.pem ]; then
  exit 0
fi
work="$(mktemp -d)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
  -subj "/CN=ferrosmart-quickstart-$name-ca" -keyout "$work/ca-key.pem" \
  -out "$work/ca.pem" 2> /dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=$name" -keyout "$work/server-key.pem" -out "$work/server.csr" 2> /dev/null
printf '%s\n' "subjectAltName = DNS:$name" 'basicConstraints = critical, CA:FALSE' \
  'keyUsage = critical, digitalSignature' 'extendedKeyUsage = serverAuth' > "$work/server.ext"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.pem" -CAkey "$work/ca-key.pem" \
  -set_serial 1 -days 3650 -extfile "$work/server.ext" -out "$work/server.pem" 2> /dev/null
rm -f "$work/ca-key.pem" "$work/server.csr" "$work/server.ext"
printf 'local all all trust\nhostssl all all all %s\n' "$method" > "$work/pg_hba.conf"
chmod 0444 "$work/server.pem" "$work/pg_hba.conf" "$work/ca.pem"
chmod 0600 "$work/server-key.pem"
cp -f "$work/server.pem" "$work/server-key.pem" "$work/pg_hba.conf" /tls/
chown postgres:postgres /tls/server-key.pem
cp -f "$work/ca.pem" /ca/
rm -f "$work/server.pem" "$work/server-key.pem" "$work/pg_hba.conf" "$work/ca.pem"
rmdir "$work"
