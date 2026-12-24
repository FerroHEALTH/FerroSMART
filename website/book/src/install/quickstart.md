<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Quickstart

**For:** operators trying FerroSMART for the first time, on one machine.

The quickstart is one file, `compose.yaml`, which runs the FerroSMART image
and its console beside PostgreSQL. It needs Docker with Compose, on Linux,
macOS or Windows, and no checkout of the repository. It pulls
`ghcr.io/ferrohealth/ferrosmart` and
`ghcr.io/ferrohealth/ferrosmart-console` at the release the file shipped
with, v{{version:ferrosmart}} ([the images](image.md)). The console draws
every page a person sees during an authorization: the sign-in choice, the
consent, the launch picker and the connected apps. Its second container,
`ferrosmart-console-ssr`, renders those pages on the server, so they work
in a browser that runs no script too.

## Run it

Download [`compose.yaml` of the newest release](https://github.com/FerroHEALTH/FerroSMART/releases/latest/download/compose.yaml)
into an empty folder, and run there:

```sh
docker compose run --rm setup
docker compose up
```

The first command makes the secret files the services read, under `secrets`,
and the console's client document in `config`. It runs in a container, so
the page is the same on Linux, macOS and Windows and needs no other tool. A
file that is there is kept. To make the files yourself, read the `setup-sh`
script in the file below. They are for a trial on one machine: every user
of it can read them.

FerroSMART migrates its database at start. Read its SMART configuration:

```sh
curl http://localhost:8080/.well-known/smart-configuration
```

With no identity provider configured, this is the Backend Services document:
FerroSMART issues tokens to registered systems and nobody logs in.

The console key signs the console's client assertions when it calls
FerroSMART's interaction API, and `console.env` holds the key the console
seals its cookies with. The console answers on `http://localhost:8081`
once FerroSMART has its client ([Add the clients](#add-the-clients)). To let
people log in, go to [Sign in for the first time](#sign-in-for-the-first-time).

## Sign in for the first time

FerroSMART keeps no passwords: people log in at an identity provider. The
Keycloak overlay runs one on your machine, with two users and an example
app. Download
[`compose.keycloak.yaml` of the same release](https://github.com/FerroHEALTH/FerroSMART/releases/latest/download/compose.keycloak.yaml)
beside `compose.yaml`, and run:

```sh
docker compose -f compose.yaml -f compose.keycloak.yaml run --rm setup
docker compose -f compose.yaml -f compose.keycloak.yaml up --detach
docker compose -f compose.yaml -f compose.keycloak.yaml run --rm ferrosmart client apply /etc/ferrosmart/console.json
docker compose -f compose.yaml -f compose.keycloak.yaml run --rm ferrosmart client apply /etc/ferrosmart-example/example-app.json
```

Open `http://localhost:8081` and sign in as `operator`, with the password in
`secrets/keycloak_user_password`: the console shows the overview.

`example-app` is a public SMART app of the user `clinician`, who has the same
password. Its redirect URI is `http://localhost:9000/callback`, and it may
ask for `openid fhirUser user/Patient.rs user/Observation.rs` at
`http://localhost:8090/fhir`. No FHIR server runs there: put your own in
`FERROSMART_RESOURCE`, or read the token alone.
[The flows](../integrate/flows.md) show each request of its launch.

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
role grants it ([Sign in to the console](#sign-in-to-the-console)).
The `setup` service wrote its document, `config/console.json`, with the public
half of the console key by value. Run `setup` again when
`FERROSMART_CONSOLE_URL` changes:

```sh
docker compose run --rm ferrosmart client apply /etc/ferrosmart/console.json
```

`client apply` creates the client or replaces the one with its
`client_id`. [Clients, roles and consent](../configure/clients.md) describes
the document.

## Add a login

To have people log in, run an identity provider upstream. Two overlays of
this file do it on your machine. Keycloak's is a file of the release
([Sign in for the first time](#sign-in-for-the-first-time)). ZITADEL's runs
from a checkout of the repository, whose bootstrap script and claim target
it uses:

```sh
docker compose -f compose.yaml -f compose.zitadel.yaml run --rm setup
docker compose -f compose.yaml -f compose.zitadel.yaml up
```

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
  binds `127.0.0.1`. To serve other machines, run the
  [Caddy overlay](../operate/proxy.md).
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
