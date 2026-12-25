#!/bin/sh
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
#
# The quickstart's secrets and its console's client (compose.yaml, the
# `setup` service), run once by `docker compose run --rm setup`, so a machine
# needs Docker alone. It writes them under /here, the folder of compose.yaml:
# secrets/ and config/console.json, with the files of the provider
# FERROSMART_SETUP names, or of the book's first system client when it says
# first-system. A file that is there is kept. FerroSMART and its
# console run as uid 65532 and read the files as they are on the host, so
# they are readable by every user of this machine: a trial setup, NOT for
# anything real. No specification governs this: our own design.
set -eu

cd /here
owner=$(stat -c %u:%g .)
mkdir -p secrets config

# new PATH: whether PATH is still to be made, saying what happens to it.
new() {
  if [ -s "$1" ]; then
    echo "kept  $1"
    return 1
  fi
  echo "made  $1"
}

# FerroSMART's own Backend Services key (docs/architecture.md §13.33).
backend_key() {
  if new secrets/backend_assertion_key.pem; then
    openssl genpkey -algorithm ML-DSA-65 -out secrets/backend_assertion_key.pem 2> /dev/null
  fi
}

if new secrets/postgres_password; then
  openssl rand -hex 24 > secrets/postgres_password
  printf 'postgresql://ferrosmart:%s@postgres:5432/ferrosmart?sslmode=verify-full&sslrootcert=/etc/postgres-ca/ca.pem' \
    "$(cat secrets/postgres_password)" > secrets/database_url
fi
if new secrets/signing_key.pem; then
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out secrets/signing_key.pem 2> /dev/null
fi
if new secrets/console_key.pem; then
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out secrets/console_key.pem 2> /dev/null
fi
if new secrets/console.env; then
  printf 'APP_KEY=base64:%s\n' "$(openssl rand -base64 32)" > secrets/console.env
fi

case "${FERROSMART_SETUP:-}" in
  '') ;;
  keycloak)
    if new secrets/keycloak_user_password; then
      openssl rand -hex 16 | tr -d '\n' > secrets/keycloak_user_password
    fi
    if new secrets/upstream_assertion_key.pem; then
      openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
        -out secrets/upstream_assertion_key.pem 2> /dev/null
    fi
    backend_key
    # The overlay's example app, which `client apply` reads from config/.
    cp /example-app.json config/example-app.json
    echo "made  config/example-app.json"
    ;;
  zitadel)
    if new secrets/zitadel_masterkey; then
      openssl rand -hex 16 | tr -d '\n' > secrets/zitadel_masterkey
    fi
    # ZITADEL's password policy asks an upper case letter, a digit and a symbol.
    if new secrets/zitadel_user_password; then
      printf 'A1!%s' "$(openssl rand -hex 12)" > secrets/zitadel_user_password
    fi
    if new secrets/zitadel_login_cookie_secret; then
      openssl rand -hex 32 | tr -d '\n' > secrets/zitadel_login_cookie_secret
    fi
    backend_key
    ;;
  first-system)
    # The key and the document of the book's first system client.
    if new config/first-system.pem; then
      openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out config/first-system.pem 2> /dev/null
    fi
    ;;
  *)
    echo "setup: no provider is called $FERROSMART_SETUP" >&2
    exit 1
    ;;
esac

# The console's client, written again each time for the console's address,
# with the public half of its key by value (RFC 7518 §6.2.1: the point is the
# last bytes of the key's DER form, x then y, 32 each on P-256 and 48 on P-384).
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
# point KEY SIZE HALF: the coordinate head (x) or tail (y) of KEY, SIZE bytes.
point() { openssl pkey -in "$1" -pubout -outform DER | tail -c $((2 * $2)) | "$3" -c "$2" | b64url; }
cat > config/console.json <<JSON
{
  "client_id": "ferrosmart-console",
  "client_name": "FerroSMART console",
  "token_endpoint_auth_method": "private_key_jwt",
  "jwks": { "keys": [{ "kty": "EC", "crv": "P-256", "kid": "console",
    "x": "$(point secrets/console_key.pem 32 head)", "y": "$(point secrets/console_key.pem 32 tail)" }] },
  "scope": "openid user/admin system/interaction",
  "grant_types": ["client_credentials", "authorization_code"],
  "redirect_uris": ["$FERROSMART_CONSOLE_URL/auth/callback"],
  "post_logout_redirect_uris": ["$FERROSMART_CONSOLE_URL/signed-out"]
}
JSON
echo "made  config/console.json for $FERROSMART_CONSOLE_URL"

if [ "${FERROSMART_SETUP:-}" = first-system ]; then
  cat > config/first-system.json <<JSON
{
  "client_id": "first-system",
  "client_name": "My first system",
  "token_endpoint_auth_method": "private_key_jwt",
  "jwks": { "keys": [{ "kty": "EC", "crv": "P-384", "kid": "my-key-1",
    "x": "$(point config/first-system.pem 48 head)", "y": "$(point config/first-system.pem 48 tail)" }] },
  "resources": ["http://localhost:8090/fhir"],
  "scope": "system/Observation.rs system/introspect",
  "grant_types": ["client_credentials"]
}
JSON
  chmod 0644 config/first-system.pem
  chown "$owner" config/first-system.pem
  echo "made  config/first-system.json"
fi

chmod 0755 secrets config
chmod 0644 secrets/* config/*.json
chown "$owner" secrets secrets/* config config/*.json
