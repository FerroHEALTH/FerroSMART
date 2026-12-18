// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The sign-in mounted in a Laravel for Rust 0.4 console: the handlers on
//! its `web` routes, `SessionLayer` appended to its `web` group, and a
//! stopped sign-in drawn as an Inertia page.

use std::future::Future;

use axum::extract::Extension;
use axum::response::Response;
use ferrohealth_session::paths::{CALLBACK, LAUNCH, LOGIN, LOGOUT, SESSION};
use ferrohealth_session::record::Held;
use ferrohealth_session::routes::{
    Pages, SessionLayer, SignIn, Stopped, callback, launch, login, logout, watch,
};
use http::request::Parts;
use http::{Method, StatusCode};
use laravel::Application;
use laravel::config::Env;
use laravel::crypt::{Cipher, Encrypter};
use laravel::http::{IntoResponse as _, layer};
use laravel::inertia::{self, props};
use laravel::testing::{MakesHttpRequests as _, TestResponse};
use tempfile::TempDir;

use crate::console::{query, store_and_party};
use crate::provider::Provider;

/// The session cookie of the synthetic console.
const SESSION_COOKIE: &str = "__Host-synthetic_console_session";

/// The pending sign-in cookie of the synthetic console.
const SIGN_IN_COOKIE: &str = "__Host-synthetic_console_sign_in";

/// The access token the provider issues.
const ACCESS: &str = "synthetic-access-1";

/// The refresh token the provider issues.
const REFRESH: &str = "synthetic-refresh-1";

/// The console's pages: a stopped sign-in is the Inertia page
/// `SignIn/Stopped` whose props say why and whether to try again.
#[derive(Debug, Clone)]
struct InertiaPages;

impl Pages for InertiaPages {
    fn stopped(&self, _parts: Parts, why: Stopped) -> impl Future<Output = Response> + Send {
        let page = inertia::render(
            "SignIn/Stopped",
            props! { code => why.code(), retry => why.retry() },
        )
        .with_status(why.status());
        std::future::ready(page.into_response().into_http())
    }

    fn sign_in_page(&self) -> &'static str {
        "/sign-in"
    }

    fn signed_out(&self) -> &'static str {
        "/signed-out"
    }

    fn home(&self) -> &'static str {
        "/"
    }
}

/// Inertia with its defaults.
struct HandleInertiaRequests;

impl inertia::Middleware for HandleInertiaRequests {}

/// What the console's home page says the request holds: the operator's
/// name, never a credential.
async fn home(Extension(held): Extension<Held>) -> String {
    match held {
        Held::SignedIn(session) => session.operator().unwrap_or_default().to_owned(),
        _ => String::from("signed out"),
    }
}

/// A Laravel for Rust console whose sign-in is `sign_in`, with its files
/// under `root`.
fn console(sign_in: SignIn<InertiaPages>, root: &TempDir) -> Application {
    let base = root.path().to_str().expect("a UTF-8 path").to_owned();
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            ("APP_URL", "https://console.example.org"),
            ("APP_BASE_PATH", base.as_str()),
            ("SESSION_DRIVER", "memory"),
        ]))
        .with_config(|config, _| {
            config.app.cipher = Cipher::Aes256Gcm;
            config.app.key = Some(Encrypter::generate_key(Cipher::Aes256Gcm));
        })
        .with_middleware(move |middleware, _| {
            middleware.web(|web| {
                web.append(inertia::middleware(HandleInertiaRequests))
                    .append(layer(SessionLayer::new(sign_in)));
            });
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get(LOGIN, login::<InertiaPages>);
                route.get(LAUNCH, launch::<InertiaPages>);
                route.get(CALLBACK, callback::<InertiaPages>);
                route.post(LOGOUT, logout::<InertiaPages>);
                route.on(&[Method::GET, Method::POST], SESSION, watch::<InertiaPages>);
                route.get("/", home);
            });
        })
        .create()
}

/// A console signed in at `provider`.
async fn console_at(provider: &Provider, root: &TempDir) -> Application {
    let (sessions, party) = store_and_party(provider, None).await;
    console(SignIn::new(sessions, Some(party), InertiaPages), root)
}

/// Everything `response` carries: its status, every header and its body.
fn carried(response: &TestResponse) -> String {
    let headers: Vec<String> = response
        .headers()
        .iter()
        .map(|(name, value)| format!("{name}: {}", String::from_utf8_lossy(value.as_bytes())))
        .collect();
    format!(
        "{}\n{}\n{}",
        response.status(),
        headers.join("\n"),
        response.text()
    )
}

/// The raw `Set-Cookie` value of `response` that sets `name`.
fn set_cookie<'a>(response: &'a TestResponse, name: &str) -> &'a str {
    response
        .headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with(&format!("{name}=")))
        .expect("the cookie is set")
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_laravel_console_signs_an_operator_in_and_no_answer_carries_a_token() {
    let provider = Provider::start().await;
    let root = TempDir::new().expect("a directory");
    let app = console_at(&provider, &root).await;

    // NOTE: RFC 6749 §4.1.1 and RFC 7636 §4.3: the sign-in redirects with a code request and
    // an S256 challenge, and keeps its verifier in the console.
    let begun = app.get("/login?return=%2F").await;
    begun.assert_status(StatusCode::SEE_OTHER);
    let location = begun.header("location").expect("a redirect").to_owned();
    assert!(
        location.starts_with(&format!("{}/authorize?", provider.uri())),
        "{location}"
    );
    let sent = query(&location);
    assert_eq!(Some("code"), sent.get("response_type").map(String::as_str));
    assert_eq!(
        Some("S256"),
        sent.get("code_challenge_method").map(String::as_str)
    );
    let challenge = sent.get("code_challenge").expect("a challenge");
    let state = sent.get("state").expect("a state");
    let nonce = sent.get("nonce").expect("a nonce");
    let pending = begun.cookie(SIGN_IN_COOKIE).expect("a pending sign-in");
    assert!(
        !pending.contains(state) && !pending.contains(nonce),
        "the pending sign-in cookie carries an opaque id"
    );

    let id_token = provider.id_token(nonce);
    provider
        .mount_exchange(
            challenge,
            serde_json::json!({
                "access_token": ACCESS,
                "refresh_token": REFRESH,
                "token_type": "Bearer",
                "expires_in": 300,
                "id_token": id_token,
            }),
        )
        .await;
    let back = app
        .get(format!("{CALLBACK}?code=synthetic-code&state={state}"))
        .with_cookies_from(&begun)
        .await;
    back.assert_redirect_to("/");
    let raw = set_cookie(&back, SESSION_COOKIE);
    for attribute in ["Secure", "HttpOnly", "Path=/"] {
        assert!(raw.contains(attribute), "{attribute} survives: {raw}");
    }
    assert!(!raw.contains("Domain"), "a __Host- cookie names no domain");
    let session = back.cookie(SESSION_COOKIE).expect("a session cookie");

    let page = app.get("/").cookie(SESSION_COOKIE, &session).await;
    page.assert_ok().assert_see("Synthetic Operator");
    let left = app.get(SESSION).cookie(SESSION_COOKIE, &session).await;
    left.assert_ok().assert_header("cache-control", "no-store");
    assert!(left.json()["idle"].as_u64().is_some(), "{}", left.text());

    for answer in [&begun, &back, &page, &left] {
        let carried = carried(answer);
        for secret in [ACCESS, REFRESH, id_token.as_str()] {
            assert!(
                !carried.contains(secret),
                "a token reached the browser: {carried}"
            );
        }
    }
    for value in [&pending, &session] {
        for secret in [ACCESS, REFRESH, id_token.as_str()] {
            assert!(!value.contains(secret), "a cookie carries a token");
        }
    }
    provider.server.verify().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_web_groups_forgery_check_covers_the_sign_out() {
    let provider = Provider::start().await;
    let root = TempDir::new().expect("a directory");
    let app = console_at(&provider, &root).await;
    let begun = app.get(LOGIN).await;
    let sent = query(begun.header("location").expect("a redirect"));
    let nonce = sent.get("nonce").expect("a nonce");
    provider
        .mount_exchange(
            sent.get("code_challenge").expect("a challenge"),
            serde_json::json!({
                "access_token": ACCESS,
                "token_type": "Bearer",
                "expires_in": 300,
                "id_token": provider.id_token(nonce),
            }),
        )
        .await;
    let back = app
        .get(format!(
            "{CALLBACK}?code=synthetic-code&state={}",
            sent.get("state").expect("a state")
        ))
        .with_cookies_from(&begun)
        .await;
    let session = back.cookie(SESSION_COOKIE).expect("a session cookie");

    // NOTE: laravel-rust 0.4 csrf.md, "How Laravel protects your application": a request
    // another site sends with no token is refused before the sign-out runs.
    app.post(LOGOUT)
        .cookie(SESSION_COOKIE, &session)
        .header("sec-fetch-site", "cross-site")
        .await
        .assert_forbidden()
        .assert_header("x-csrf-error", "token-mismatch");
    app.get(SESSION)
        .cookie(SESSION_COOKIE, &session)
        .await
        .assert_ok();

    provider.mount_revoke(ACCESS, "access_token").await;
    let out = app.post(LOGOUT).cookie(SESSION_COOKIE, &session).await;
    out.assert_status(StatusCode::SEE_OTHER)
        .assert_cookie_expired(SESSION_COOKIE);
    app.get(SESSION)
        .cookie(SESSION_COOKIE, &session)
        .await
        .assert_unauthorized();
}

#[tokio::test]
async fn a_stopped_sign_in_is_an_inertia_page_with_its_code() {
    let provider = Provider::start().await;
    let root = TempDir::new().expect("a directory");
    let app = console_at(&provider, &root).await;
    let stopped = app
        .get(format!("{CALLBACK}?code=synthetic-code&state=synthetic"))
        .header("x-inertia", "true")
        .await;
    stopped.assert_bad_request();
    stopped
        .assert_inertia()
        .component("SignIn/Stopped")
        .equals("code", "no_sign_in_pending")
        .equals("retry", true);
}
