<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Quickstart

**For:** operators trying FerroSMART for the first time, on one machine.

The quickstart is one file, `compose.yaml`, which runs the FerroSMART image
and its console beside PostgreSQL. It needs Docker with Compose and no
checkout of the repository. It pulls `ghcr.io/ferrohealth/ferrosmart` and
`ghcr.io/ferrohealth/ferrosmart-console` at the release the file shipped
with, v{{version:ferrosmart}} ([the images](image.md)). The console draws
every page a person sees during an authorization: the sign-in choice, the
consent, the launch picker and the connected apps. Its second container,
`ferrosmart-console-ssr`, renders those pages on the server, so they work
in a browser that runs no script too.

## Run it

Download `compose.yaml` from the repository or from a release, and create
the five secret files beside it. FerroSMART and its console run as uid
65532, so the four files they read must be readable by that user:

```sh
mkdir -p secrets
openssl rand -hex 24 > secrets/postgres_password
printf 'postgresql://ferrosmart:%s@postgres:5432/ferrosmart?sslmode=verify-full&sslrootcert=/etc/postgres-ca/ca.pem' \
  "$(cat secrets/postgres_password)" > secrets/database_url
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out secrets/signing_key.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out secrets/console_key.pem
printf 'APP_KEY=base64:%s\n' "$(openssl rand -base64 32)" > secrets/console.env
chmod 0644 secrets/database_url secrets/signing_key.pem secrets/console_key.pem secrets/console.env
docker compose up
```

FerroSMART migrates its database at start. Read its SMART configuration:

```sh
curl http://localhost:8080/.well-known/smart-configuration
```

With no identity provider configured, this is the Backend Services document:
FerroSMART issues tokens to registered systems and nobody logs in.

The console key signs the console's client assertions when it calls
FerroSMART's interaction API, and `console.env` holds the key the console
seals its cookies with. The console answers on `http://localhost:8081`
once FerroSMART has its client (Add the clients, below).

## What the file sets

The environment of the `ferrosmart` service sets the issuer, the signing
key, the database URL, one FHIR server and the console as the interaction
UI ([the interaction API](../integrate/consent-ui.md)). The environment of
the `ferrosmart-console` service sets FerroSMART's issuer and the console's
client. Two variables change the
defaults, in your shell or a `.env` file beside `compose.yaml`:

| Variable | Default | What it is |
|---|---|---|
| `FERROSMART_ISSUER` | `http://localhost:8080` | The URL clients and resource servers reach FerroSMART by: `https`, or `http` on a loopback host |
| `FERROSMART_RESOURCE` | `http://localhost:8090/fhir` | The base URL of the FHIR server the tokens are for, their `aud` |
| `FERROSMART_CONSOLE_URL` | `http://localhost:8081` | The URL the browser reaches the console by; FerroSMART sends the browser to its `/interaction` page |

Everything else goes in a configuration file in the `config` directory,
which `FERROSMART_CONFIG` names (`FERROSMART_CONFIG=/etc/ferrosmart/ferrosmart.toml`).
The environment wins over the file. `docker compose run --rm ferrosmart
config check` prints the configuration as FerroSMART reads it, every secret
masked. [Configuration](../configure/configuration.md) lists every key.

## Add the clients

Clients live in FerroSMART's database. Write each as a JSON client document
in the `config` directory and apply it; the first is the administrator, a
Backend Services client whose `system/admin` scope reaches the
[admin API](../configure/admin-api.md):

```sh
cat > config/admin.json <<'JSON'
{
  "client_id": "admin",
  "client_name": "Administrator",
  "token_endpoint_auth_method": "private_key_jwt",
  "jwks_uri": "https://admin.example.org/jwks.json",
  "scope": "system/admin",
  "grant_types": ["client_credentials"]
}
JSON
docker compose run --rm ferrosmart client apply /etc/ferrosmart/admin.json
```

The console is the second, a client whose `system/interaction` scope
reaches the interaction API. It is also the client an operator signs in to
the console through: `user/admin` reaches a token only for a person whose
role grants it ([Sign in to the console](#sign-in-to-the-console)). Its
document carries the public half of the console key by value: the P-256
point is the last 64 bytes of the key's DER form, `x` then `y` (RFC 7518
§6.2.1):

```sh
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
  "redirect_uris": ["${FERROSMART_CONSOLE_URL:-http://localhost:8081}/auth/callback"],
  "post_logout_redirect_uris": ["${FERROSMART_CONSOLE_URL:-http://localhost:8081}/signed-out"]
}
JSON
docker compose run --rm ferrosmart client apply /etc/ferrosmart/console.json
```

`client apply` creates the client or replaces the one with its
`client_id`. [Clients, roles and consent](../configure/clients.md) describes
the document.

## Add a login

To have people log in, run an identity provider upstream. The repository
carries two overlays of this file that do it on your machine:

```sh
docker compose -f compose.yaml -f compose.keycloak.yaml up
docker compose -f compose.yaml -f compose.zitadel.yaml up
```

Each needs a few more secret files, listed at the top of the overlay, and a
checkout of the repository for its realm file or bootstrap script.
[Identity providers](upstream.md) describes both, and Entra ID and Okta.

## Sign in to the console

An operator signs in to the console at FerroSMART itself, which issues
them a token with `user/admin` for its admin API, and the console reads
the overview with it. The Keycloak overlay sets this up: Keycloak holds
the role `ferrosmart-operator`, which FerroSMART's role table maps to
`user/admin`, and the user `operator`, who holds it. Open
`http://localhost:8081`, choose to sign in and log in at Keycloak as
`operator` with the password in `secrets/keycloak_user_password`. The
`clinician` signs in too, but holds no `user/admin`, so the console shows
the forbidden page.

The overlay runs the console on plain `http` on `localhost`, so it sets
`FERROSMART_CONSOLE__SESSION__SECURE_COOKIE` to `false`. A deployment
serves the console over TLS and keeps its cookies `Secure`.

## The hardening the file applies

- **The ports bind loopback.** A published port on `0.0.0.0` is reachable
  from the network even when the host firewall says otherwise, so the file
  binds `127.0.0.1`. To serve other machines, put a reverse proxy that
  terminates TLS in front and set `FERROSMART_ISSUER` and
  `FERROSMART_CONSOLE_URL` to its `https` URLs.
- **A read-only root.** Every piece of state is in PostgreSQL or, for the
  console, in sealed cookies, and every secret is read once at start, so
  both containers' filesystems are read-only.
- **No capabilities.** FerroSMART and its console drop every Linux capability and cannot
  gain new privileges. PostgreSQL keeps the five its entrypoint needs to
  hand its data directory to the `postgres` user, and publishes no port.
- **The database connection is verified TLS.** PostgreSQL runs with TLS
  1.3 alone and admits a connection over the network only over TLS, and
  FerroSMART's URL asks for `sslmode=verify-full`, so it checks the
  server's certificate and host name. The `postgres-tls` service makes a
  development CA for this on the first `up`, writes a certificate for the
  name `postgres` and discards the CA's key. It is not for anything real:
  a deployment names its own PostgreSQL and its CA's certificate in
  `sslrootcert`.
- **Secrets as files.** The database password, the database URL, the
  signing key, the console key and the console's cookie key are Compose
  secrets, never environment values.

## The whole file

```yaml
{{#include ../../../../compose.yaml}}
```
