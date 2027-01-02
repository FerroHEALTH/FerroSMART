// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The external UI a test server hands each step to
//! (`docs/architecture.md` §13.34): its `[ferrosmart.interaction]` table,
//! its clients and their key, and the calls it makes to the interaction
//! API over any server's router.

use axum::Router;
use axum::body::Body;
use ferrohealth_smart::client::assertion::AssertionKey;
use ferrosmart::authorize::COOKIE;
use http::{Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use url::Url;

use crate::authorize::{location, param};
use crate::support::{Keys, from_client};

/// FerroSMART's issuer in every case.
const ISSUER: &str = "https://smart.example.org";
/// FerroSMART's token endpoint, the audience of a client assertion.
const TOKEN_URL: &str = "https://smart.example.org/token";
/// Where the external UI answers.
pub(crate) const UI: &str = "https://ui.example.org/consent";
/// The `[ferrosmart.interaction]` table of a server with the UI.
pub(crate) const INTERACTION: &str = "[ferrosmart.interaction]\n\
                                      url = \"https://ui.example.org/consent\"\n\
                                      client_id = \"ui\"\n";

/// The UI's clients `ui` and `another-ui` and the key both sign with.
pub(crate) struct Ui {
    /// The key of both clients.
    pub(crate) key: AssertionKey,
}

impl Ui {
    /// Returns the UI with a fresh key, its PEM written beside `keys`.
    pub(crate) fn new(keys: &Keys) -> Self {
        let pem =
            std::fs::read(crate::support::ec_key(keys.dir.path(), "ui.pem")).expect("the key");
        let key = AssertionKey::from_pem(
            &pem,
            Some(ferrohealth_smart::jws::algorithm::Algorithm::Es384),
            Some(String::from("ui-1")),
        )
        .expect("a client key");
        Self { key }
    }

    /// Returns the `[[client]]` tables of the UI's client `ui` and a second
    /// client `another-ui` whose ceiling also lists `system/interaction`, both
    /// reaching every base `resource` configures.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    pub(crate) fn clients(&self, resource: &str) -> String {
        let set = crate::support::inline(&json!({ "keys": [self.key.public_jwk()] }));
        let listing = crate::support::resources_of(resource);
        format!(
            "\n[[client]]\nclient_id = \"ui\"\ntoken_endpoint_auth_method = \"private_key_jwt\"\n\
             jwks = {set}\n{listing}scope = [\"system/interaction\"]\n\
             grant_types = [\"client_credentials\"]\n\
             [[client]]\nclient_id = \"another-ui\"\ntoken_endpoint_auth_method = \"private_key_jwt\"\n\
             jwks = {set}\n{listing}scope = [\"system/interaction\", \"system/introspect\"]\n\
             grant_types = [\"client_credentials\"]\n"
        )
    }

    /// Asks for an access token for FerroSMART at `app` with `scope` as
    /// `client`, by the client credentials grant, and returns the status and
    /// the body.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    pub(crate) async fn token_answer(
        &self,
        app: &Router,
        client: &str,
        scope: &str,
    ) -> (StatusCode, String) {
        let now = jiff::Timestamp::now().as_second();
        let mut jti = [0_u8; 16];
        aws_lc_rs::rand::fill(&mut jti).expect("random");
        let claims = json!({
            "iss": client, "sub": client, "aud": TOKEN_URL, "exp": now + 120,
            "jti": ferrosmart::authorize::sha256(&format!("{jti:?}")),
        });
        let assertion = self.key.sign("JWT", &claims).expect("signs");
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "client_credentials"),
                ("scope", scope),
                ("resource", ISSUER),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", assertion.as_str()),
            ])
            .finish();
        let request = Request::post("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .expect("a request");
        let (status, _, body) = send(app, request).await;
        (status, body)
    }

    /// Returns an access token of `client` for `scope` at `app`.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    pub(crate) async fn token(&self, app: &Router, client: &str, scope: &str) -> String {
        let (status, body) = self.token_answer(app, client, scope).await;
        assert_eq!(StatusCode::OK, status, "{body}");
        let body: Value = serde_json::from_str(&body).expect("JSON");
        body.get("access_token")
            .and_then(Value::as_str)
            .expect("a token")
            .to_owned()
    }

    /// Returns what the UI reads of `challenge` at `app`.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    pub(crate) async fn shown(&self, app: &Router, challenge: &str) -> Value {
        let ui = self.token(app, "ui", "system/interaction").await;
        let (status, _, shown) = call(app, &route(challenge, ""), Some(&ui), None).await;
        assert_eq!(StatusCode::OK, status, "{shown}");
        shown
    }

    /// Accepts `challenge` at `app` with `body`, or rejects it when there is
    /// none, as the UI, and follows the browser back with `cookie`,
    /// returning where it lands.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    pub(crate) async fn decide(
        &self,
        app: &Router,
        (cookie, challenge): (&str, &str),
        body: Option<&Value>,
    ) -> Url {
        let ui = self.token(app, "ui", "system/interaction").await;
        let verb = if body.is_some() { "/accept" } else { "/reject" };
        let (status, _, decided) = call(app, &route(challenge, verb), Some(&ui), body).await;
        assert_eq!(StatusCode::OK, status, "{decided}");
        let redirect_to = decided.get("redirect_to").expect("a redirect_to");
        let (status, headers) = back(app, redirect_to, Some(cookie)).await;
        assert_eq!(StatusCode::SEE_OTHER, status, "back to the app");
        location(&headers)
    }
}

/// Returns the interaction API's route for `challenge` with `suffix`.
pub(crate) fn route(challenge: &str, suffix: &str) -> String {
    format!("/interaction/challenges/{challenge}{suffix}")
}

/// Follows the browser with `cookie` from the callback's `back` to the
/// consent step or the picker at `app`, which hands it to the UI, and
/// returns the challenge it carries there.
pub(crate) async fn challenged(app: &Router, cookie: &str, back: &Url) -> String {
    assert!(
        ["/consent", "/picker"].contains(&back.path()),
        "on to the consent step or the picker: {back}"
    );
    let (status, headers, page) = get(app, back.path(), Some(cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "never the page: {page}");
    let ui = location(&headers);
    assert!(ui.as_str().starts_with(UI), "to the UI: {ui}");
    assert_eq!(
        Some("no-referrer"),
        headers
            .get(header::REFERRER_POLICY)
            .and_then(|value| value.to_str().ok()),
        "the challenge leaves in no Referer"
    );
    param(&ui, "challenge").expect("a challenge")
}

/// Calls the interaction API at `app` and `path` with `token`, posting
/// `body` when it is one, and returns the status, the headers and the JSON
/// answer.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(crate) async fn call(
    app: &Router,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (StatusCode, http::HeaderMap, Value) {
    let mut request = if body.is_some() || path.ends_with("/reject") {
        Request::post(path)
    } else {
        Request::get(path)
    };
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = match body {
        Some(body) => request
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    }
    .expect("a request");
    let (status, headers, text) = send(app, request).await;
    let value = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, headers, value)
}

/// Follows `redirect_to` at `app` with the request cookie `cookie`, if any.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(crate) async fn back(
    app: &Router,
    redirect_to: &Value,
    cookie: Option<&str>,
) -> (StatusCode, http::HeaderMap) {
    let url = Url::parse(redirect_to.as_str().expect("a redirect_to")).expect("a URL");
    assert_eq!("/interaction/return", url.path(), "the return route");
    let path = format!("{}?{}", url.path(), url.query().unwrap_or_default());
    let (status, headers, _) = get(app, &path, cookie).await;
    (status, headers)
}

/// Gets `path` at `app` with the request cookie `cookie`, if any.
async fn get(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
) -> (StatusCode, http::HeaderMap, String) {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, format!("{COOKIE}={cookie}"));
    }
    send(app, request.body(Body::empty()).expect("a request")).await
}

/// Sends `request` to `app` and returns the status, the headers and the
/// body.
pub(crate) async fn send(
    app: &Router,
    request: Request<Body>,
) -> (StatusCode, http::HeaderMap, String) {
    let response = app
        .clone()
        .oneshot(from_client(request))
        .await
        .expect("an answer");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("the body")
        .to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}
