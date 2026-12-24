#!/bin/sh
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
#
# The quickstart's secrets and its console's client (compose.yaml, the
# `setup` service), run once by `docker compose run --rm setup`, so a machine
# needs Docker alone. It writes them under /here, the folder of compose.yaml:
# secrets/ and config/console.json, with the files of the provider
# FERROSMART_SETUP names, when it names one. A file that is there is kept. FerroSMART and its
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
  *)
    echo "setup: no provider is called $FERROSMART_SETUP" >&2
    exit 1
    ;;
esac

# The console's client, written again each time for the console's address,
# with the public half of its key by value (RFC 7518 §6.2.1: the P-256 point
# is the last 64 bytes of the key's DER form, x then y).
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
point() { openssl pkey -in secrets/console_key.pem -pubout -outform DER | tail -c 64; }
cat > config/console.json <<JSON
{
  "client_id": "ferrosmart-console",
  "client_name": "FerroSMART console",
  "token_endpoint_auth_method": "private_key_jwt",
  "jwks": { "keys": [{ "kty": "EC", "crv": "P-256", "kid": "console",
    "x": "$(point | head -c 32 | b64url)", "y": "$(point | tail -c 32 | b64url)" }] },
  "scope": "openid user/admin system/interaction",
  "grant_types": ["client_credentials", "authorization_code"],
  "redirect_uris": ["$FERROSMART_CONSOLE_URL/auth/callback"],
  "post_logout_redirect_uris": ["$FERROSMART_CONSOLE_URL/signed-out"]
}
JSON
echo "made  config/console.json for $FERROSMART_CONSOLE_URL"

chmod 0755 secrets config
chmod 0644 secrets/* config/*.json
chown "$owner" secrets secrets/* config config/*.json
