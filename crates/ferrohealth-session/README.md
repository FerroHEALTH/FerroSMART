<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# ferrohealth-session

The sign-in and the session of a FerroHEALTH operator console. The operator
signs in at the deployment's OpenID Provider with the authorization code
flow and PKCE, through the relying party of `ferrohealth-smart`, which keeps
no state; this crate keeps the pending sign-in between the redirect and the
callback, and the session once the sign-in completes.

| Module | Feature | What it holds |
|---|---|---|
| `config` | always | `config::oidc`, `config::client` and `config::session`: the `[oidc]` and `[session]` sections, `deny_unknown_fields`, every secret through `ferrohealth-secret`'s `<key>` / `<key>_file` rule, and the console's client authentication |
| `sessions` | always | `Sessions`, the store: bounded pools in the console's process, an opaque id in the cookie |
| `clock` | always | `Clock`, what every lifetime is counted on (the wall clock by default), and `ManualClock` behind `test-clock`, a time a console's tests set and move and hand to `Sessions::with_clock` |
| `lifetime` | always | the idle and the absolute lifetime, the absolute one counted from the sign-in time, and what is left as the session watch answers it |
| `refresh` | always | the renewal of an access token before it expires, one at a time per session |
| `launch` | always | `[oidc.launch]`, the trust of an EHR launch's `iss` and the launch context a session keeps for the context scopes it asked for (SMART App Launch 2.2.0) |
| `record` | always | `SignedIn` (from an OpenID Connect sign-in or a Basic one the console checked), `Held`, `Session`, `Ended` |
| `routes` | `axum` | the handlers of `GET /login`, `GET /launch`, `GET /auth/callback`, `POST /logout` and `GET`/`POST /session`, an axum `router` of them, and `SessionLayer`, the tower layer every page sits behind |

```toml
[dependencies]
ferrohealth-session = { version = "=0.45.0", features = ["axum"] }

[dev-dependencies]
ferrohealth-session = { version = "=0.45.0", features = ["axum", "test-clock"] }
```

```toml
[oidc]
issuer = "https://idp.example.org/realms/console"
client_id = "console"
client_secret_file = "/run/secrets/oidc-client"
# private_key_file = "/run/secrets/console-key.pem"  # private_key_jwt in place of the secret
# kid = "console-1"                            # the key's registered kid; unset, its RFC 7638 thumbprint
redirect_uri = "https://console.example.org/auth/callback"
# resolve = ["idp.internal=10.0.0.12:443"]     # a host reached at a fixed address
# timeout = "10s"                              # one call to the provider
# algorithms = ["ML-DSA-65", "ES256"]          # the ID Token algorithms accepted; unset, the relying party's list

# [oidc.tls]                                   # built by the console's TLS reader
# trust_roots_file = "/run/secrets/private-ca.pem"   # roots beside the platform's, revocation-checked
# trust_roots_without_revocation_file = "/run/secrets/lab-ca.pem"  # a private PKI with no CRL or OCSP
# client_identity_file = "/run/secrets/console.pem"  # mutual TLS (RFC 8705 §2): chain and key
# min_version = "1.2"                          # the default is "1.3"

# [oidc.launch]                                # SMART App Launch 2.2.0; empty, OpenID Connect alone
# audience = "https://ehr.example.org/fhir"   # the aud of a standalone launch
# trusted_issuers = ["https://ehr.example.org/fhir"]  # the iss an EHR launch may name
# context_scopes = ["launch/patient"]          # asked for; a session keeps only their context

[session]
store = "memory"
idle_timeout = "30min"
absolute_timeout = "12h"
```

`[oidc] tls` is the family's outbound TLS table, and the crate reads no TLS
file: a console checks a section that names TLS material with
`OidcSection::check_with_tls`, handing it `ferrohealth-smart`'s
`config::ServerTls` (feature `server-tls`). Every duration is a whole
number and a unit (`"30min"`), and an unknown key is refused.

A confidential console authenticates at the token endpoint with a client
secret (HTTP Basic, RFC 6749 §2.3.1) or with a private key
(`private_key_jwt`, SMART App Launch 2.2.0 Client Authentication:
Asymmetric), never both. With a key, every call to the token and
revocation endpoints carries a fresh RFC 7523 assertion whose `aud` is the
issuer (RFC 10070 §4), signed with the key's own algorithm when the
provider lists it in `token_endpoint_auth_signing_alg_values_supported`,
else with the first listed one the key signs with: RS256 to PS512 for an
RSA key, ES256 or ES384 for an EC key, `EdDSA`, or the ML-DSA parameter
set of an ML-DSA key. The console reads the provider's metadata at start
even when the section names every endpoint, and refuses to start when the
metadata does not list `private_key_jwt` or no algorithm the key signs
with.

The store is `memory`, the only one: the session, its refresh token, its
tokens for other resource servers and its justifications stay in the
console's process and never reach the browser. A restart signs every
operator out. A console that runs as several instances routes each session
to one of them at its ingress (sticky sessions, on the session cookie).
`store` takes `memory` alone, and the section refuses a key it does not
know.

```rust,ignore
use ferrohealth_session::cookies::CookieNames;
use ferrohealth_session::routes::{SessionLayer, SignIn, router};
use ferrohealth_session::sessions::Sessions;

let oidc = config.oidc.check()?;
let sessions = Sessions::new(config.session.check()?, CookieNames::for_console("ferrobridge_console"));
let sign_in = SignIn::new(sessions, Some(oidc.relying_party().await?), ConsolePages);
let app = pages
    .layer(SessionLayer::new(sign_in.clone()))
    .merge(router(sign_in));
```

Every page then reads the request's `record::Held` from its extensions,
and the `SignIn` itself (for `Sessions::token_for`, say) from the same
place.
`POST /logout` ends the session and removes its cookie whatever the
provider: a session signed in at the provider is sent to its end-session
endpoint with its ID Token as the hint. A session with no ID Token (a Basic
sign-in), a provider with no end-session endpoint, or no provider configured
at all redirects to the console's `Pages::signed_out`. A sign-out never answers `503`. The
console implements `routes::Pages` to draw a stopped sign-in in its own
locale, and keeps its stack's same-origin check in front of the two `POST`
routes.

## Mounting in a Laravel for Rust console

A console on Laravel for Rust (`laravel-rust` 0.4) registers the handlers
on its `web` routes and appends `SessionLayer` to its `web` group through
`laravel::http::layer`. Build the `SignIn` before `Application::configure`,
since discovering the provider is async:

```rust,ignore
use ferrohealth_session::paths::{CALLBACK, LAUNCH, LOGIN, LOGOUT, SESSION};
use ferrohealth_session::routes::{SessionLayer, callback, launch, login, logout, watch};
use http::Method;
use laravel::http::layer;

Application::configure()
    .with_middleware(move |middleware, _| {
        middleware.web(|web| {
            web.append(inertia::middleware(HandleInertiaRequests))
                .append(layer(SessionLayer::new(sign_in)));
        });
    })
    .with_routing(|routing, _| {
        routing.web(|route| {
            route.get(LOGIN, login::<ConsolePages>);
            route.get(LAUNCH, launch::<ConsolePages>);
            route.get(CALLBACK, callback::<ConsolePages>);
            route.post(LOGOUT, logout::<ConsolePages>);
            route.on(&[Method::GET, Method::POST], SESSION, watch::<ConsolePages>);
        });
    })
```

A page handler takes `Extension<record::Held>`. A console that wants
Laravel's `Authenticate` middleware and `Authenticated<User>` extractor
implements a `RequestGuard` that maps the request's `Held` to its operator
type; the guard reads only what the layer put there, so the layer sits in the
`web` group and `Authenticate` on the routes, which run after it.
`Pages::stopped` answers with an Inertia page whose props carry the data,
`Stopped::code` and `Stopped::retry`, and the console's React page words
them:

```rust,ignore
let page = inertia::render("SignIn/Stopped", props! { code => why.code(), retry => why.retry() })
    .with_status(why.status());
std::future::ready(page.into_response().into_http())
```

What holds in such a console:

- **Tokens stay in the process.** The access, refresh, ID and onward
  tokens live in `Sessions`; the browser holds only the `__Host-` cookie
  with an opaque id. Laravel's `EncryptCookies` encrypts that cookie too and
  keeps its `Secure`, `HttpOnly` and `Path=/` attributes.
- **One forgery check covers every unsafe method.** The `web` group's
  `PreventRequestForgery` runs before the layer and refuses a `POST
  /logout` or `POST /session` that is not same-origin (`Sec-Fetch-Site`) and
  carries no `X-XSRF-TOKEN`, with a `403`. The crate adds no check of its
  own, so the console never removes `PreventRequestForgery` from its `web`
  group. `GET /launch` and `GET /auth/callback` arrive from the EHR and the
  provider, and change only the pending sign-in their own `state` guards.
- **Laravel's own session is separate.** It carries the CSRF token and
  flash data, never a credential, and the sign-in does not rotate it.
- **Laravel's social login is not used.** It sends no `nonce`, checks no
  ID Token signature and knows no SMART App Launch.

## Deploying a console

The sessions live in the console's process, so:

- **One instance** is the deployment the store is made for. Every session
  is in that process.
- **A restart signs every operator out.** Each signs in again at the
  provider; nothing else is lost, since a console keeps no domain state.
- **Several replicas** need each session routed to the replica that holds
  it: session affinity at the load balancer or ingress, on a cookie the
  balancer sets or on the console's session cookie
  (`__Host-<console>_session`, or `<console>_session` with
  `secure_cookie = false`). A request that reaches another replica finds no
  session and is sent to sign in. A replica that stops signs out the
  operators routed to it.

No shared store is offered: one would add a component every deployment
runs, or reach a database past the console's server, for a need no
deployment has.

## Licence

Business Source License 1.1 (`LICENSE` in the repository): free for every
non-production use and for non-commercial production use; a commercial
licence for other production use; Apache License 2.0 four years after each
version. The crate is hand-written code that implements the specifications
it cites, which is the family's rule for its own code.
