<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# The admin API

**For:** administrators and the tools they write against the registry.

The admin API and the registration endpoint change the client registry
while FerroSMART runs, so a new app, a changed redirect URI or a disabled
client needs no restart. They write the PostgreSQL store every replica
reads, and every change takes effect on the next request at every replica.
Clients are registered and managed through RFC 7591 and RFC 7592, the
process SMART App Launch 2.2.0 recommends (Register App with EHR); the
admin routes keep what RFC 7592 has no operation for.

## Access

Register a Backend Services client for your administration tool, with
`system/admin` in its ceiling. The first one has no API to go through, so
apply its document with `ferrosmart client apply registry-admin.json`
([the client registry](clients.md#the-client-registry)):

```json
{
  "client_id": "registry-admin",
  "client_name": "Registry administration",
  "token_endpoint_auth_method": "private_key_jwt",
  "jwks_uri": "https://admin.example.org/jwks.json",
  "scope": "system/admin",
  "grant_types": ["client_credentials"]
}
```

The tool asks the token endpoint for `system/admin` with FerroSMART's own
issuer as the `resource`, and sends the token as a bearer token:

```sh
curl -s https://smart.example.org/token \
  -d grant_type=client_credentials -d scope=system/admin \
  -d resource=https://smart.example.org \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d client_assertion="$assertion"
```

No role grants a `system/` scope, so no person's token carries it.
FerroSMART checks every admin request against its store: the token not
revoked or expired, issued for its own issuer, and its client still
registered and enabled. A request without a token answers `401
invalid_token`, a token without `system/admin` `403 insufficient_scope`.

## The OpenAPI document

`GET {issuer}/admin/openapi.json` answers, without a token, the OpenAPI
3.1 document of the registration endpoint, the admin routes and the audit
records, with their request and answer schemas, their scopes and their
refusals. Its server is your issuer, so a console or a client generator
can read it straight from the deployment:

```sh
curl -s https://smart.example.org/admin/openapi.json
```

The standard endpoints (`/authorize`, `/token`, `/introspect`, `/revoke`
and the discovery documents) are described by their RFCs and are not in
it.

## The routes

| Request | What it does |
|---|---|
| `POST /register` | Registers a client (RFC 7591 §3), the admin token as the initial access token; answers `201` |
| `GET /register/{client_id}` | Reads one client (RFC 7592 §2.1) |
| `GET /admin/settings` | Lists the settings the deployment runs on, each with where its value came from (the default, the file, the environment or a `--set` argument); it answers no secret |
| `PUT /register/{client_id}` | Replaces a client with the document sent, which names its `client_id` (RFC 7592 §2.2) |
| `DELETE /register/{client_id}` | Deletes a client and ends everything it held; answers `204` (RFC 7592 §2.3) |
| `GET /admin/clients` | Lists every client, disabled ones included, each with how many of its grants hold a live token and when it was registered and last changed |
| `POST /admin/clients/{client_id}/disable` | Disables a client and ends everything it holds |
| `POST /admin/clients/{client_id}/enable` | Enables a disabled client |
| `GET /admin/clients/{client_id}/keys` | Lists the `kid`, `kty`, `alg` and `use` of each key of a client's JWK Set, read now through the token endpoint's cache; a set at a `jwks_uri` that cannot be read answers `502` with `jwks_unavailable` |
| `GET /admin/keys` | Lists the token signing keys, each public key with its state and where it stands in its rotation |

Every answer is JSON with `Cache-Control: no-store`.

## The client document

The registration endpoint takes the document `ferrosmart client apply`
reads ([the client registry](clients.md#the-client-registry)) and ignores a
member it does not read (RFC 7591 §2). An omitted
`token_endpoint_auth_method` is `client_secret_basic` and omitted
`grant_types` are `authorization_code`. An administrator's registration
may name its `client_id`; without one FerroSMART issues it. For a client that
authenticates with a secret, the answer that registers it carries the
secret FerroSMART issued, once, as `client_secret` with
`client_secret_expires_at` 0 (RFC 7591 §3.2.1); a `PUT` keeps the stored
secret, and no answer repeats it.

```json
{
  "client_id": "growth-chart",
  "client_name": "Growth chart",
  "token_endpoint_auth_method": "none",
  "redirect_uris": ["https://growth-chart.example.org/callback"],
  "resources": ["https://ehr.example.org/fhir"],
  "scope": "openid fhirUser launch user/Observation.rs",
  "grant_types": ["authorization_code"],
  "first_party": false
}
```

An answer adds `registered_by`, `admin` or `self`
for an app that registered itself (RFC 7591 §5), and `disabled_at` for a
disabled client.

## Refusals

| Status | `error` | When |
|---|---|---|
| `401` | `invalid_token` | The request carries no live access token of FerroSMART (RFC 6750 §3.1) |
| `403` | `insufficient_scope` | The token does not hold the scope the route needs (RFC 6750 §3.1) |
| `415` | `invalid_request` | The body is not `application/json` |
| `413` | `invalid_request` | The body is over 64 KiB |
| `400` | `invalid_request` | The body is not JSON, or names another `client_id` than the path |
| `422` | `invalid_request` | The JSON is not a client document object, or holds a member the document does not have |
| `400` | `invalid_redirect_uri` | A redirect URI is not an absolute URL without a fragment (RFC 7591 §3.2.2) |
| `400` | `invalid_client_metadata` | Any other rule of the registry is broken, or the client names an identity provider that is not configured (RFC 7591 §3.2.2) |
| `404` | `not_found` | Nothing is held under the id: no client, grant, audit record or provider |
| `409` | `client_exists` | A client is registered under the id already |
| `409` | `launch_uri_taken` | Another client registers the launch URL |
| `409` | `unchanged` | The client is in that state already: disabled or enabled |
| `500` | `server_error` | FerroSMART could not make or record the change; the answer names no cause |
| `502` | `jwks_unavailable` | The client's key set could not be read |
| `503` | `temporarily_unavailable` | The access token could not be checked |

A refusal other than `401`, `403`, `500` and `503` carries an
`error_description` that names the rule broken, and `member`, the metadata member it is about, when it is
one (RFC 7591 §3.2.2).

## Apps that register themselves

With `[ferrosmart.registration] open = true`, `POST /register` also
answers a request with no token: the app registers itself. FerroSMART
issues its `client_id`, holds its `scope` to `[ferrosmart.registration]
scope` (all of it when the app asks none), lets its tokens name every
configured resource server, and refuses `resources`, `launch_uri`,
`upstreams` and `first_party` with `invalid_client_metadata`. The answer
carries a `registration_access_token` and the `registration_client_uri`
where the app reads, changes and deletes its own registration with it
(RFC 7592). A change may repeat those four members as the app was given
them (RFC 7592 §2.2); one that differs is refused, to an administrator as
well. Once open registration is closed, an administrator alone changes the
app, within the scopes it holds. The person always sees the consent page for such an app
([the consent rules](consent.md)).

```toml
[ferrosmart.registration]
open = true
scope = "openid fhirUser launch/patient patient/Observation.rs offline_access"
```

The scope takes no `user/` or `system/` scope: an administrator registers
professional and backend apps.

## Clearing `first_party` and disabling

A `PUT` that clears `first_party` revokes, in the same transaction, every
grant issued on it with no page, with its refresh and access tokens, and
drops its unredeemed codes. The person's next refresh fails, and
introspection answers every revoked token inactive at once.

Disabling a client ends everything it holds: every grant and access token
is revoked with its refresh tokens, its codes, launches and pending
requests are dropped, and the people's remembered consents for it are
forgotten. No request finds the client again until it is enabled, and an
enabled client starts with nothing: its people see the consent page again.

A resource server that checks each JWT itself, without introspection,
still accepts a revoked access token until it expires, at most
`access_token_lifetime` later (five minutes by default).

## Records

Every change commits with an audit record that names the administration
client, or `ferrosmart client apply`, as the requester and the client
changed: `client-created`,
`client-updated`, `client-disabled` with how many grants, access tokens
and consents it ended, and `client-enabled`; a `client-updated` that
cleared `first_party` names the grants it revoked ([audit records](../operate/audit.md)). Every admin request also writes the
`ferrohealth_smart::audit` log line with the client and the route.

## The keys

`GET /admin/keys` lists the token signing ring the replica publishes: the
public JWK of each key with its state, `active` (signs), `next` (published
ahead of the rotation that makes it sign) and `retiring` (published until
the tokens it signed have expired), with when it was published and began
and stopped signing, when the active key hands over to the next
(`signs_until` and `signs_from`), when a retiring key stops being
published (`retires_at`), and the `rotation_period` and `retirement` in
seconds. The private keys stay in the files
`[ferrosmart.keys]` names ([keys and rotation](../operate/keys.md)).

## The upstream providers

`GET /admin/upstreams` shows whether each provider people log in at can
still be read, in configuration order, without reading the logs. Each
entry carries the provider's `name`, `label`, `protocol` (`oidc`, `saml`
or `openid4vp`), its `issuer` (the issuer identifier, the SAML entity ID,
or for a wallet the first of `vct_values`, which a person's `sub` is
derived under), the
`clients` that name it in their `upstreams` (a client that names none may
use every provider), and its `documents`:

- an OpenID Connect provider's `openid_configuration` and `jwks`, read
  when the request is answered, since the key set is read at each login
  and FerroSMART holds no copy of it;
- a SAML provider's `saml_metadata` as this replica last read it, with
  `last_good_read_at` (the copy in use) and the metadata's `valid_until`;
- a wallet's `pid_providers_list` as this replica last read it, with the
  `valid_until` of the list in use, its next update.

Each document has `read_at`, `ok` and, for a failed read, `error`. A key
set or metadata also lists `certificates_expire_at`, the `notAfter` of
each signing certificate it carries. A failed SAML read leaves the last
good copy in use until its `validUntil`. The providers' configuration and
secrets stay in the file and are never answered.

```json
{
  "upstreams": [
    {
      "name": "national",
      "label": "National login",
      "protocol": "saml",
      "issuer": "https://idp.example.org/saml",
      "clients": ["clinic"],
      "documents": [
        {
          "document": "saml_metadata",
          "read_at": "2026-11-23T10:00:00Z",
          "ok": false,
          "error": "the identity provider's metadata cannot be fetched",
          "last_good_read_at": "2026-11-22T10:00:00Z",
          "certificates_expire_at": ["2027-06-01T00:00:00Z"]
        }
      ]
    }
  ]
}
```

## The overview counts

`GET /admin/overview` answers what the operator console's overview shows,
read from the store in one call. It holds counts and times alone, never a
person or a client:

- `clients`: the `registered` clients, disabled ones included, and the
  `disabled` ones;
- `people`: the people who hold a live grant, each once;
- `grants`: the `live` grants and the `offline` ones among them, which
  outlast the person's sign-out;
- `sign_ins`, `tokens` and `refused`: the logins that succeeded, the tokens
  issued and the token requests refused, each over the `last_24h` and the
  same 24 hours a week before (`week_before`);
- `unanswered`: the refreshes whose access stood though the identity
  provider gave no answer about the person
  ([how long access lasts](../explanation/token-decision.md#how-long-access-lasts)),
  over the same two periods; watch it to see an outage;
- `launches`: the EHR launches registered in the `last_24h`;
- `issued`: the tokens issued as three series, `24h` per hour, `7d` per
  four hours and `30d` per day, each with the start of its first point
  (`from`), its `step_hours` and its `counts`, the last point the one now
  running.

The providers' state and the signing keys stay with `GET /admin/upstreams`
and `GET /admin/keys`.

## A person's access

An administrator finds a person and ends their access through the API,
as the person can on the management page. Withdrawing is as easy as
giving (GDPR Art 7(3)), and each change commits with its record naming
the admin client and the person.

- `GET /admin/subjects?upstream=<name>&sub=<sub>` answers the person's
  FerroSMART `subject`: the pairwise subject of their `sub` at the
  provider `name`, as `ferrosmart subject` prints it.
- `GET /admin/subjects/{subject}/grants` lists their live grants, newest
  first (`grant_id`, `client_id`, `aud`, `scope`, `basis`, `access`,
  `issued_at` and `last_used_at`, the last token issued under it), and the
  `consents` they remembered (`client_id`, `aud`, `scope`, `granted_at`).
  A grant is live while a refresh token or an access token under it is.
- `DELETE /admin/subjects/{subject}/grants/{grant_id}` revokes one grant
  with every token under it, answering `204`; a grant that is not the
  person's or no longer live answers `404`.
- `DELETE /admin/subjects/{subject}/consents/{client_id}` disconnects the
  app from the person: their remembered consent is forgotten and every
  grant and token of the app about them is revoked. The answer counts
  them: `{"remembered": true, "grants": 1}`.
- `DELETE /admin/subjects/{subject}/sessions` ends every upstream login
  the person's grants were issued in, with the `online_access` grants in
  them, as a logout at the provider would. `offline_access` grants stay.
  The answer counts them: `{"sessions": 1, "grants": 1}`.

## Everyone's access

Five reads list what FerroSMART holds across every person, a page at a
time: `_count` (1 to 100, 25 when left out) rows from position `_offset`,
with the `total` that match. Each answers subjects, client ids, grant ids,
`jti`s and times, never a token, a hash, a name or the provider's own
subject for the person.

- `GET /admin/people`: each person by their FerroSMART `sub`, with the
  provider, the `roles` and the login level (`acr`) of their newest grant,
  how many live `grants` and remembered `consents` they hold, and when an
  app was last authorized for them (`authorized_at`).
- `GET /admin/grants`: every live grant, newest first, with its person,
  app, `access`, `scope`, whether its tokens are bound to a DPoP key
  (`dpop`) and when it was made.
- `GET /admin/access-tokens`: every live access token by its `jti`, with
  its person, app, grant, issue and expiry.
- `GET /admin/refresh-tokens`: each grant whose refresh token is live,
  with when a token of it was last used, when the live one expires and how
  many were used (`uses`).
- `GET /admin/sessions`: each login session at an upstream provider, the
  one seen last first, with the person of its first grant, the login
  level of its newest, how many live grants it holds and when it ended.

## A client's new secret

`POST /admin/clients/{client_id}/secret` issues a confidential symmetric
client a new secret, the same job as `ferrosmart client secret`. The
answer is the client with `client_secret`, once, and
`client_secret_expires_at` 0 (RFC 7591 §3.2.1); the old secret no longer
authenticates, and the record of the change never holds the secret. A
public or `private_key_jwt` client answers `400` with `invalid_request`.
