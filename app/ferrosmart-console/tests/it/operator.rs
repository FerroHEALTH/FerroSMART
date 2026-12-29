// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The operator's console (`docs/architecture.md` 13.27, The guard): the
//! sign-in at FerroSMART itself with `aud` its issuer and `user/admin`, the
//! gate in front of every operator page, and the overview read from the
//! admin API with the operator's own token, which no answer carries.

use std::collections::BTreeMap;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use ferrohealth_session::paths::{CALLBACK, LOGIN};
use http::StatusCode;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use laravel::testing::{MakesHttpRequests as _, TestResponse};
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::support::{Console, carried, refusal};

/// The operator's access token FerroSMART issues at the sign-in.
pub(crate) const OPERATOR: &str = "synthetic-operator-access-token";

/// The session cookie of the console.
pub(crate) const SESSION_COOKIE: &str = "__Host-ferrosmart_console_session";

/// FerroSMART as the operator's OpenID Provider: its metadata, its key set
/// and the key its ID Tokens are signed with.
pub(crate) struct Provider {
    key: EncodingKey,
}

impl Provider {
    /// Mounts the metadata (RFC 8414 §3) and the key set of `smart`.
    async fn mount(smart: &MockServer) -> Self {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .expect("a key pair");
        let key = EncodingKey::from_ec_der(pkcs8.as_ref());
        let mut jwk =
            serde_json::to_value(Jwk::from_encoding_key(&key, Algorithm::ES256).expect("a JWK"))
                .expect("the JWK serializes");
        jwk["kid"] = serde_json::json!("smart-1");
        let uri = smart.uri();
        Mock::given(method("GET"))
            .and(path("/.well-known/oauth-authorization-server"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "issuer": uri,
                "authorization_endpoint": format!("{uri}/authorize"),
                "token_endpoint": format!("{uri}/token"),
                "jwks_uri": format!("{uri}/jwks"),
                "end_session_endpoint": format!("{uri}/logout"),
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["private_key_jwt"],
                "token_endpoint_auth_signing_alg_values_supported": ["ES256", "ES384"],
            })))
            .mount(smart)
            .await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "keys": [jwk] })),
            )
            .mount(smart)
            .await;
        Self { key }
    }

    /// Mounts the code exchange answering an ID Token with `nonce` and the
    /// operator's token granted `scope`, ahead of the console's own grant.
    async fn exchange(&self, smart: &MockServer, nonce: &str, scope: &str) {
        let now = jiff::Timestamp::now().as_second();
        let claims = serde_json::json!({
            "iss": smart.uri(),
            "aud": "console",
            "sub": "synthetic-operator",
            "nonce": nonce,
            "iat": now,
            "exp": now + 300,
            "name": "Sam Example",
        });
        let mut head = Header::new(Algorithm::ES256);
        head.kid = Some(String::from("smart-1"));
        let id_token = jsonwebtoken::encode(&head, &claims, &self.key).expect("the ID Token signs");
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("grant_type=authorization_code"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": OPERATOR,
                "token_type": "Bearer",
                "expires_in": 300,
                "scope": scope,
                "id_token": id_token,
            })))
            .with_priority(1)
            .mount(smart)
            .await;
    }
}

/// The `[oidc]` of a console that signs its operator in at `issuer`.
fn sign_in_section(issuer: &str) -> String {
    format!(
        "[oidc]\nissuer = \"{issuer}\"\nclient_id = \"console\"\nprivate_key_file = \"{{key}}\"\n\
         kid = \"console\"\nredirect_uri = \"https://console.example.org/auth/callback\"\n\
         scopes = [\"openid\", \"user/admin\"]\n\
         [oidc.launch]\naudience = \"{issuer}\"\n\
         [session]\nsecure_cookie = true\n"
    )
}

/// The query of `url`, decoded.
fn query(url: &str) -> BTreeMap<String, String> {
    url::Url::parse(url)
        .expect("a URL")
        .query_pairs()
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect()
}

/// A console that signs its operator in at its `wiremock` FerroSMART.
pub(crate) async fn operator_console() -> (Console, Provider) {
    operator_console_with("").await
}

/// The console of [`operator_console`], its file closing with `tail`.
async fn operator_console_with(tail: &str) -> (Console, Provider) {
    let smart = MockServer::start().await;
    let provider = Provider::mount(&smart).await;
    let issuer = smart.uri();
    let section = format!("{}{tail}", sign_in_section(&issuer));
    let console = Console::over(smart, issuer, &section)
        .await
        .expect("the console starts");
    (console, provider)
}

/// Signs the operator in, granted `scope`, and returns the answers of the
/// flow with the session cookie.
pub(crate) async fn signed_in(
    console: &Console,
    provider: &Provider,
    scope: &str,
) -> (Vec<TestResponse>, String) {
    let begun = console.app.get(LOGIN).await;
    begun.assert_status(StatusCode::SEE_OTHER);
    let location = begun.header("location").expect("a redirect").to_owned();
    let sent = query(&location);
    let nonce = sent.get("nonce").expect("a nonce");
    let state = sent.get("state").expect("a state");
    provider.exchange(&console.smart, nonce, scope).await;
    let back = console
        .app
        .get(format!("{CALLBACK}?code=synthetic-code&state={state}"))
        .with_cookies_from(&begun)
        .await;
    back.assert_redirect_to("/");
    let session = back.cookie(SESSION_COOKIE).expect("a session cookie");
    (vec![begun, back], session)
}

/// Mounts the three reads of the overview, each answering only the
/// operator's token.
async fn mount_admin(smart: &MockServer) {
    for (route, body) in [
        (
            "/admin/overview",
            serde_json::json!({
                "clients": { "registered": 24, "disabled": 1 },
                "people": 1284,
                "grants": { "live": 312, "offline": 58 },
                "sign_ins": { "last_24h": 1842, "week_before": 1738 },
                "tokens": { "last_24h": 48210, "week_before": 47264 },
                "refused": { "last_24h": 27, "week_before": 39 },
                "launches": { "last_24h": 96 },
                "issued": [{ "period": "24h", "from": "2026-12-19T11:00:00Z", "step_hours": 1, "counts": [3, 5] }],
            }),
        ),
        (
            "/admin/upstreams",
            serde_json::json!({ "upstreams": [{
                "name": "hospital", "label": "Hospital account", "protocol": "oidc",
                "issuer": "https://idp.example.org", "clients": [],
                "documents": [{ "document": "jwks", "read_at": "2026-12-20T10:00:00Z", "ok": false,
                    "error": "synthetic failure text" }],
            }]}),
        ),
        (
            "/admin/keys",
            serde_json::json!({ "rotation_period": 7_776_000, "retirement": 3960, "keys": [
                { "state": "active", "jwk": { "kty": "EC", "crv": "P-256", "alg": "ES256", "kid": "k1",
                  "x": "synthetic-x", "y": "synthetic-y" } },
            ]}),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .and(header(
                "authorization",
                format!("Bearer {OPERATOR}").as_str(),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount(smart)
            .await;
    }
}

#[tokio::test]
async fn the_sign_in_asks_ferrosmart_for_its_own_issuer_and_the_admin_scope() {
    let (console, _provider) = operator_console().await;
    let begun = console.app.get(LOGIN).await;
    begun.assert_status(StatusCode::SEE_OTHER);
    let location = begun.header("location").expect("a redirect").to_owned();
    assert!(
        location.starts_with(&format!("{}/authorize?", console.smart.uri())),
        "{location}"
    );
    let sent = query(&location);
    // NOTE: docs/architecture.md 13.27, The guard; SMART App Launch 2.2.0, Standalone Launch:
    // the request names FerroSMART's own issuer as `aud`, compared as a URL, and asks for `user/admin`.
    let aud = url::Url::parse(sent.get("aud").expect("an aud")).expect("a URL");
    assert_eq!(url::Url::parse(&console.smart.uri()).expect("a URL"), aud);
    let scope = sent.get("scope").expect("a scope");
    assert!(scope.split(' ').any(|s| s == "user/admin"), "{scope}");
    assert!(scope.split(' ').any(|s| s == "openid"), "{scope}");
}

#[tokio::test]
async fn an_operator_page_without_a_session_goes_to_the_sign_in() {
    let (console, _provider) = operator_console().await;
    for page in ["/", "/help", "/profile", "/preferences"] {
        let answer = console.app.get(page).await;
        answer.assert_status(StatusCode::SEE_OTHER);
        answer.assert_header("location", "/sign-in");
    }
    let sign_in = console.app.get("/sign-in").await;
    sign_in.assert_redirect_to(LOGIN);
}

#[tokio::test]
async fn a_cookie_of_an_ended_session_goes_to_the_session_expired_page() {
    let (console, _provider) = operator_console().await;
    let answer = console
        .app
        .get("/")
        .cookie(SESSION_COOKIE, "synthetic-ended-session")
        .await;
    answer.assert_status(StatusCode::SEE_OTHER);
    answer.assert_header("location", "/session-expired");
    let expired = console.app.get("/session-expired").await;
    expired.assert_ok();
    expired.assert_inertia().component("Auth/SessionExpired");
}

#[tokio::test]
async fn the_overview_reads_the_admin_api_with_the_operators_token_and_no_answer_carries_it() {
    let (console, provider) = operator_console().await;
    mount_admin(&console.smart).await;
    let (mut answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    let page = console.app.get("/").cookie(SESSION_COOKIE, &session).await;
    page.assert_ok();
    page.assert_inertia()
        .component("Overview")
        .equals("operator.name", "Sam Example")
        .equals("operator.role", "admin")
        .equals("overview.sign_ins.last_24h", 1842)
        .equals("overview.grants.offline", 58)
        .equals("providers.state", "read")
        .equals("providers.items.0.ok", false)
        .equals("keys.items.0.alg", "ES256")
        .equals("keys.items.0.state", "active");
    answers.push(page);
    for answer in &answers {
        let carried = carried(answer);
        for (kept, secret) in [OPERATOR, "synthetic failure text", "synthetic-x"]
            .into_iter()
            .enumerate()
        {
            assert!(
                !carried.contains(secret),
                "kept value {kept} reached the browser at {}",
                answer.status()
            );
        }
    }
    console.smart.verify().await;
}

#[tokio::test]
async fn a_refusal_of_the_counts_draws_the_forbidden_page_and_a_failed_card_its_failure() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid").await;
    Mock::given(method("GET"))
        .and(path("/admin/overview"))
        .respond_with(refusal(403, "insufficient_scope"))
        .mount(&console.smart)
        .await;
    let page = console.app.get("/").cookie(SESSION_COOKIE, &session).await;
    page.assert_status(StatusCode::FORBIDDEN);
    page.assert_inertia()
        .component("Error")
        .equals("operator.role", "person");
}

#[tokio::test]
async fn an_unreadable_card_is_drawn_as_its_failure_beside_the_counts() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("GET"))
        .and(path("/admin/overview"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "clients": { "registered": 0, "disabled": 0 },
            "people": 0,
            "grants": { "live": 0, "offline": 0 },
            "sign_ins": { "last_24h": 0, "week_before": 0 },
            "tokens": { "last_24h": 0, "week_before": 0 },
            "refused": { "last_24h": 0, "week_before": 0 },
            "launches": { "last_24h": 0 },
            "issued": [],
        })))
        .mount(&console.smart)
        .await;
    Mock::given(method("GET"))
        .and(path("/admin/upstreams"))
        .respond_with(refusal(500, "server_error"))
        .mount(&console.smart)
        .await;
    let page = console.app.get("/").cookie(SESSION_COOKIE, &session).await;
    page.assert_ok();
    page.assert_inertia()
        .component("Overview")
        .equals("providers.state", "failed")
        .equals("providers.status", 503)
        .equals("keys.state", "failed");
}

#[tokio::test]
async fn an_unreachable_ferrosmart_draws_the_unavailable_page() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("GET"))
        .and(path("/admin/overview"))
        .respond_with(ResponseTemplate::new(502))
        .mount(&console.smart)
        .await;
    let page = console.app.get("/").cookie(SESSION_COOKIE, &session).await;
    page.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    page.assert_inertia().component("Error");
}

#[tokio::test]
async fn the_profile_shows_the_session_and_reads_nothing_of_the_admin_api() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    let page = console
        .app
        .get("/profile")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Profile")
        .equals("account.scopes.0", "openid")
        .equals("account.scopes.1", "user/admin")
        .equals(
            "account.manage",
            format!("{}/manage", console.smart.uri()).as_str(),
        );
    for page in ["/help", "/preferences"] {
        console
            .app
            .get(page)
            .cookie(SESSION_COOKIE, &session)
            .await
            .assert_ok();
    }
}

#[tokio::test]
async fn the_preferences_are_kept_in_their_cookie() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid").await;
    let saved = console
        .app
        .put("/preferences")
        .cookie(SESSION_COOKIE, &session)
        .header("referer", "https://console.example.org/preferences")
        .json(serde_json::json!({
            "language": "nl",
            "density": "compact",
            "dateFormat": "iso",
            "timeZone": "Europe/Amsterdam",
            "singleKeyShortcuts": false,
        }))
        .await;
    saved.assert_status(StatusCode::SEE_OTHER);
    let kept = saved
        .cookie(app::preferences::COOKIE)
        .expect("the choices are kept");
    let page = console
        .app
        .get("/preferences")
        .cookie(SESSION_COOKIE, &session)
        .cookie(app::preferences::COOKIE, &kept)
        .await;
    page.assert_inertia()
        .component("Preferences")
        .equals("locale", "nl")
        .equals("preferences.density", "compact")
        .equals("preferences.singleKeyShortcuts", false);
}

#[tokio::test]
async fn a_console_without_a_sign_in_still_draws_the_pages_of_an_authorization() {
    let console = Console::start().await.expect("the console starts");
    console.app.get("/signed-out").await.assert_ok();
    // An operator who opens the console reads that no sign-in is set up (#1478).
    console.app.get("/").await.assert_redirect_to("/sign-in");
    console.app.get("/sign-in").await.assert_redirect_to(LOGIN);
    let stopped = console.app.get(LOGIN).await;
    stopped.assert_status(503);
    stopped.assert_inertia().component("Auth/NotSetUp");
}

#[tokio::test]
async fn an_oidc_section_for_another_issuer_or_without_the_admin_scope_is_refused() {
    let issuer = "https://smart.example.org";
    let keys = tempfile::tempdir().expect("a directory");
    let key = keys.path().join("console.pem");
    std::fs::write(
        &key,
        rcgen::KeyPair::generate().expect("a key").serialize_pem(),
    )
    .expect("the key is written");
    let key = key.display().to_string();
    let base = format!(
        "[ferrosmart]\nissuer = \"{issuer}\"\n[ferrosmart.oauth]\nissuer = \"{issuer}\"\n\
         client_id = \"console\"\nclient_auth = \"private_key_jwt\"\n\
         private_key_file = \"{key}\"\nscope = \"system/interaction\"\n"
    );
    for section in [
        sign_in_section("https://other.example.org"),
        sign_in_section(issuer).replace("\"user/admin\"", "\"user/Patient.rs\""),
        sign_in_section(issuer).replace(&format!("[oidc.launch]\naudience = \"{issuer}\"\n"), ""),
    ] {
        let file = format!("{base}{}", section.replace("{key}", &key));
        let refused = app::config::Config::from_sources(Some(&file), &BTreeMap::new())
            .expect("the file reads")
            .resolve();
        assert!(
            matches!(refused, Err(app::config::error::Error::Operator)),
            "{refused:?}"
        );
    }
}

#[tokio::test]
async fn a_refused_form_goes_back_to_the_page_the_script_names() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    // Another tab of the same session is the last page the session saw.
    console
        .app
        .get("/help")
        .cookie(SESSION_COOKIE, &session)
        .await
        .assert_ok();
    let answer = console
        .app
        .put("/preferences")
        .header("sec-fetch-site", "same-origin")
        .header("x-inertia", "true")
        .header("console-page", "/preferences")
        .cookie(SESSION_COOKIE, &session)
        .form([
            ("language", "en"),
            ("density", "invented"),
            ("dateFormat", "medium"),
            ("singleKeyShortcuts", "true"),
        ])
        .await;
    answer.assert_redirect_to("/preferences");
}

/// The page a browser names as the one a form came from.
const PAGE: (&str, &str) = ("referer", "https://console.example.org/preferences");

/// Where a refused form lands: sent from `peer` over plain `http` with the
/// headers of a proxy that ends TLS and `name`, to a console that trusts
/// `10.0.0.0/8`.
async fn refused_form_from(peer: [u8; 4], (name, value): (&str, &str)) -> String {
    let (console, provider) =
        operator_console_with("[server]\ntrusted_proxies = [\"10.0.0.0/8\"]\n").await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    let answer = console
        .app
        .put("http://console.example.org/preferences")
        .with_ip(peer)
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-for", "203.0.113.7")
        .header("sec-fetch-site", "same-origin")
        .header("x-inertia", "true")
        .header(name, value)
        .cookie(SESSION_COOKIE, &session)
        .form([
            ("language", "en"),
            ("density", "invented"),
            ("dateFormat", "medium"),
            ("singleKeyShortcuts", "true"),
        ])
        .await;
    answer.assert_status(StatusCode::SEE_OTHER);
    answer.header("location").expect("a location").to_owned()
}

#[tokio::test]
async fn a_refused_form_behind_a_trusted_proxy_goes_back_to_its_page_over_https() {
    assert_eq!(
        refused_form_from([10, 0, 0, 5], PAGE).await,
        "https://console.example.org/preferences"
    );
}

// NOTE: laravel-rust 0.6 middleware.md, "Trusting proxies": a proxy may pass a client's
// `X-Forwarded-Host` along, and a redirect with no page to go back to is built from the host.
#[tokio::test]
async fn a_forged_forwarded_host_reaches_no_redirect() {
    assert_eq!(
        refused_form_from([10, 0, 0, 5], ("x-forwarded-host", "evil.example.org")).await,
        "https://console.example.org/"
    );
}

// NOTE: RFC 7239 §8.1: a forwarded header anybody can send says nothing about the browser.
#[tokio::test]
async fn the_forwarded_headers_of_any_other_sender_are_ignored() {
    assert_eq!(
        refused_form_from([192, 0, 2, 9], PAGE).await,
        "http://console.example.org/",
        "the console takes the request as it came, over http"
    );
}

/// The addresses the calls to the admin API name, for a page asked from
/// `peer` with `forwarded` as its `X-Forwarded-For`.
async fn addresses_named(peer: [u8; 4], forwarded: &str) -> Vec<String> {
    let (console, provider) =
        operator_console_with("[server]\ntrusted_proxies = [\"10.0.0.0/8\"]\n").await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    crate::apps::mount_registry(&console.smart).await;
    console
        .app
        .get("/apps")
        .with_ip(peer)
        .header("x-forwarded-for", forwarded)
        .cookie(SESSION_COOKIE, &session)
        .await
        .assert_ok();
    console
        .smart
        .received_requests()
        .await
        .expect("the requests are recorded")
        .iter()
        .filter(|call| call.url.path().starts_with("/admin/"))
        .map(|call| {
            let named = call.headers.get("x-forwarded-for").expect("an address");
            named.to_str().expect("ASCII").to_owned()
        })
        .collect()
}

#[tokio::test]
async fn a_call_to_ferrosmart_names_the_address_a_trusted_proxy_reports() {
    assert_eq!(
        vec!["203.0.113.7"],
        addresses_named([10, 0, 0, 5], "203.0.113.7").await
    );
}

// NOTE: RFC 7239 §8.1: an address anybody can write says nothing about where they are.
#[tokio::test]
async fn an_address_any_other_sender_writes_is_not_passed_on() {
    assert_eq!(
        vec!["192.0.2.9"],
        addresses_named([192, 0, 2, 9], "203.0.113.7").await
    );
}
