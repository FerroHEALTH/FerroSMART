// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The consent step through an external UI over the interaction API
//! (`docs/architecture.md` §13.34, #825): the challenge, the accept and the
//! reject as the UI's client, and the browser's return that checks the
//! verifier and the request cookie before the code is issued. No
//! specification governs the API: our own design.

use ferrohealth_smart::client::assertion::AssertionKey;
use tempfile::TempDir;

use super::self_registered::{execute, registers_itself};
use super::*;

/// Where the UI answers.
const UI: &str = "https://ui.example.org/consent";

/// The scope every request of these cases asks for.
const SCOPE: &str = "openid fhirUser user/Observation.rs";

/// FerroSMART's token endpoint, the audience of a client assertion.
const TOKEN_URL: &str = "https://smart.example.org/token";

/// The `[ferrosmart.interaction]` table of every case.
const INTERACTION: &str = "[ferrosmart.interaction]\nurl = \"https://ui.example.org/consent\"\n\
                           client_id = \"ui\"\n";

/// FerroSMART with an external UI, its client `ui` and a second client
/// `other` whose ceiling also lists `system/interaction`.
pub(super) struct Case {
    /// FerroSMART.
    pub(super) smart: Smart,
    /// The key both clients sign their assertions with.
    key: AssertionKey,
    /// The key's directory, kept for the case's length.
    _dir: TempDir,
    /// The scope every request asks for.
    scope: String,
    /// The resource server every request is for.
    aud: String,
}

/// What a case is started over: the app's ceiling and the clinician
/// role's scopes as TOML arrays, the `[[ferrosmart.resource]]` tables and
/// the base the UI's clients name, and the scope every request asks for.
pub(super) struct Over<'a> {
    /// The app's grant types, as a TOML array.
    pub(super) grants: &'a str,
    /// The app's ceiling.
    pub(super) ceiling: &'a str,
    /// The clinician role's scopes.
    pub(super) role: &'a str,
    /// The resource tables.
    pub(super) resource: &'a str,
    /// The base the UI's clients name.
    pub(super) base: &'a str,
    /// The scope every request asks for.
    pub(super) scope: &'a str,
    /// More `[ferrosmart]` tables, such as another upstream provider.
    pub(super) extra: &'a str,
}

impl Case {
    /// Starts the case over the default resource server.
    pub(super) async fn start() -> Self {
        Self::start_over(&Over {
            grants: "[\"authorization_code\"]",
            ceiling: "[\"openid\", \"fhirUser\", \"user/Observation.rs\", \"user/Patient.rs\"]",
            role: "[\"user/Observation.rs\"]",
            resource: "",
            base: RESOURCE,
            scope: SCOPE,
            extra: "",
        })
        .await
    }

    /// Starts the case over `over`.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    pub(super) async fn start_over(over: &Over<'_>) -> Self {
        let base = over.base;
        let dir = tempfile::tempdir().expect("a directory");
        let pem = std::fs::read(crate::support::ec_key(dir.path(), "ui.pem")).expect("the key");
        let key = AssertionKey::from_pem(
            &pem,
            Some(ferrohealth_smart::jws::algorithm::Algorithm::Es384),
            Some(String::from("ui-1")),
        )
        .expect("a client key");
        let set = crate::support::inline(&json!({ "keys": [key.public_jwk()] }));
        let clients = format!(
            "[[client]]\nclient_id = \"ui\"\ntoken_endpoint_auth_method = \"private_key_jwt\"\n\
             jwks = {set}\nresources = [{base:?}]\nscope = [\"system/interaction\"]\n\
             grant_types = [\"client_credentials\"]\n\
             [[client]]\nclient_id = \"other\"\ntoken_endpoint_auth_method = \"private_key_jwt\"\n\
             jwks = {set}\nresources = [{base:?}]\n\
             scope = [\"system/interaction\", \"system/introspect\"]\n\
             grant_types = [\"client_credentials\"]\n{resource}",
            resource = over.resource
        );
        let smart = Smart::start_setting(
            over.grants,
            over.ceiling,
            over.role,
            &clients,
            &[REDIRECT],
            &format!("{INTERACTION}{}", over.extra),
        )
        .await;
        Self {
            smart,
            key,
            _dir: dir,
            scope: over.scope.to_owned(),
            aud: base.to_owned(),
        }
    }

    /// Returns an access token for FerroSMART itself that `client` holds
    /// with `scope`, from the client credentials grant.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    pub(super) async fn token(&self, client: &str, scope: &str) -> String {
        let now = jiff::Timestamp::now().as_second();
        let mut jti = [0_u8; 16];
        aws_lc_rs::rand::fill(&mut jti).expect("random");
        let claims = json!({
            "iss": client, "sub": client, "aud": TOKEN_URL, "exp": now + 120,
            "jti": ferrosmart::authorize::sha256(&format!("{jti:?}")),
        });
        let assertion = self.key.sign("JWT", &claims).expect("signs");
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", scope),
            ("resource", ISSUER),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", assertion.as_str()),
        ];
        let (status, _, body) = self.smart.post("/token", &form, None).await;
        assert_eq!(StatusCode::OK, status, "{body}");
        let body: Value = serde_json::from_str(&body).expect("JSON");
        body.get("access_token")
            .and_then(Value::as_str)
            .expect("a token")
            .to_owned()
    }

    /// Calls the interaction API at `path` with `token`, posting `body` when
    /// it is one, and returns the status, the headers and the JSON answer.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    pub(super) async fn api(
        &self,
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
        let (status, headers, text) = self.smart.send(request).await;
        let value = serde_json::from_str(&text).unwrap_or(Value::Null);
        (status, headers, value)
    }

    /// Runs a request with `overrides` past the login and returns the
    /// cookie and where the callback sends the browser.
    async fn login(&self, overrides: &[(&str, &str)]) -> (String, Url) {
        self.login_as(overrides, PERSON).await
    }

    /// Runs a request with `overrides` past the login of the clinician
    /// whose `fhirUser` is `fhir_user`, and returns the cookie and where the
    /// callback sends the browser.
    pub(super) async fn login_as(
        &self,
        overrides: &[(&str, &str)],
        fhir_user: &str,
    ) -> (String, Url) {
        let mut asked = vec![("scope", self.scope.as_str()), ("aud", self.aud.as_str())];
        asked.extend_from_slice(overrides);
        let (status, headers, body) = self.smart.get(&authorize_path(&asked), None).await;
        assert_eq!(StatusCode::SEE_OTHER, status, "{body}");
        let upstream = location(&headers);
        let cookie = set_cookie(&headers);
        self.smart
            .provider
            .answer_as(
                &param(&upstream, "nonce").expect("a nonce"),
                &["clinician"],
                "synthetic-person",
                fhir_user,
            )
            .await;
        let callback = format!(
            "/callback?code=c&state={}",
            param(&upstream, "state").expect("a state")
        );
        let (status, headers, _) = self.smart.get(&callback, Some(&cookie)).await;
        assert_eq!(StatusCode::SEE_OTHER, status, "the login returns");
        (cookie, location(&headers))
    }

    /// Runs a request with `overrides` to the UI and returns the cookie and
    /// the challenge the browser carries there.
    async fn to_ui(&self, overrides: &[(&str, &str)]) -> (String, String) {
        self.to_ui_as(overrides, PERSON).await
    }

    /// Runs a request with `overrides` to the UI as the person whose
    /// `fhirUser` is `fhir_user`, through the consent step or the picker,
    /// and returns the cookie and the challenge the browser carries there.
    pub(super) async fn to_ui_as(
        &self,
        overrides: &[(&str, &str)],
        fhir_user: &str,
    ) -> (String, String) {
        let (cookie, back) = self.login_as(overrides, fhir_user).await;
        assert!(
            ["/consent", "/picker"].contains(&back.path()),
            "on to the consent step or the picker: {back}"
        );
        let (status, headers, page) = self.smart.get(back.path(), Some(&cookie)).await;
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
        (cookie, param(&ui, "challenge").expect("a challenge"))
    }

    /// Follows `redirect_to` with the request cookie `cookie`, if any.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    pub(super) async fn back(
        &self,
        redirect_to: &Value,
        cookie: Option<&str>,
    ) -> (StatusCode, http::HeaderMap) {
        let url = Url::parse(redirect_to.as_str().expect("a redirect_to")).expect("a URL");
        assert_eq!("/interaction/return", url.path(), "the return route");
        let path = format!("{}?{}", url.path(), url.query().unwrap_or_default());
        let (status, headers, _) = self.smart.get(&path, cookie).await;
        (status, headers)
    }
}

/// Returns the challenge route of `challenge` with `suffix`.
pub(super) fn route(challenge: &str, suffix: &str) -> String {
    format!("/interaction/challenges/{challenge}{suffix}")
}

/// Returns the fault code of the UI's error page the answer `status` and
/// `headers` send the browser to: a `303` to `error` beside the UI's URL
/// with the code alone in the query, uncached and with no Referer.
pub(super) fn error_code(status: StatusCode, headers: &http::HeaderMap) -> String {
    assert_eq!(StatusCode::SEE_OTHER, status, "the fault goes to the UI");
    let page = location(headers);
    assert_eq!(
        "https://ui.example.org/error",
        format!(
            "{}://{}{}",
            page.scheme(),
            page.host_str().unwrap_or_default(),
            page.path()
        ),
        "the UI's error page"
    );
    let pairs: Vec<(String, String)> = page.query_pairs().into_owned().collect();
    assert_eq!(1, pairs.len(), "the code alone: {page}");
    let (name, code) = pairs.first().expect("the code");
    assert_eq!("code", name, "{page}");
    assert_eq!(
        Some("no-store"),
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        "nothing cached"
    );
    assert_eq!(
        Some("no-referrer"),
        headers
            .get(header::REFERRER_POLICY)
            .and_then(|value| value.to_str().ok()),
        "no Referer"
    );
    code.clone()
}

/// Returns the `AuditEvent` records of `smart` whose own event is `code`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) async fn recorded(smart: &Smart, code: &str) -> Vec<Value> {
    records(&smart.store)
        .await
        .into_iter()
        .filter(|record| {
            events(std::slice::from_ref(record))
                .iter()
                .any(|event| event == code)
        })
        .collect()
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_challenge_shows_the_request_and_each_answer_holds_to_its_schema() {
    let case = Case::start().await;
    let ui = case.token("ui", "system/interaction").await;
    let (_, challenge) = case.to_ui(&[]).await;
    let (_, _, document) = case.smart.get("/admin/openapi.json", None).await;
    let document: Value = serde_json::from_str(&document).expect("the OpenAPI document");
    let (status, headers, shown) = case.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status, "{shown}");
    let answer = (status, headers.clone(), shown.clone());
    let template = "/interaction/challenges/{challenge}";
    crate::openapi::holds(&document, "get", template, "application/json", &answer);
    assert_eq!(
        Some("no-store"),
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok())
    );
    assert_eq!(json!("consent"), shown["kind"]);
    assert_eq!(json!("app"), shown["client"]["client_id"]);
    assert_eq!(json!("Synthetic App"), shown["client"]["client_name"]);
    assert_eq!(
        json!("https://app.example.org/privacy"),
        shown["client"]["policy_uri"]
    );
    assert_eq!(json!("admin"), shown["client"]["registered_by"]);
    assert_eq!(json!("Synthetic Clinician"), shown["person"]["name"]);
    assert_eq!(json!(RESOURCE), shown["aud"]);
    assert_eq!(json!(false), shown["remembered"]);
    assert_eq!(json!(true), shown["remember_allowed"]);
    assert_eq!(json!([]), shown["prompt"]);
    let scopes = shown["scopes"].as_array().expect("the offered scopes");
    let of = |scope: &str| {
        scopes
            .iter()
            .find(|offered| offered["scope"] == json!(scope))
            .cloned()
            .unwrap_or_else(|| panic!("{scope} is offered: {shown}"))
    };
    assert_eq!(json!(true), of("openid")["fixed"]);
    let observations = of("user/Observation.rs");
    assert_eq!(json!(false), observations["fixed"]);
    assert_eq!(2, observations["operations"].as_array().map_or(0, Vec::len));
    assert!(
        observations["words"]
            .as_str()
            .is_some_and(|words| !words.is_empty()),
        "{observations}"
    );
    assert!(
        !scopes
            .iter()
            .any(|offered| offered["scope"] == json!("user/Patient.rs")),
        "no role grants it, so it is not offered"
    );

    let (status, _, decided) = case
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "scope": "user/Observation.rs" })),
        )
        .await;
    assert_eq!(StatusCode::OK, status, "{decided}");
    let accept = format!("{template}/accept");
    let answer = (status, http::HeaderMap::new(), decided.clone());
    crate::openapi::holds(&document, "post", &accept, "application/json", &answer);
    let (status, _, again) = case.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(
        StatusCode::NOT_FOUND,
        status,
        "the accept used it up: {again}"
    );
    let answer = (status, http::HeaderMap::new(), again);
    crate::openapi::holds(&document, "get", template, "application/json", &answer);

    case.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_consent_step_runs_through_the_ui_and_the_code_names_it() {
    let case = Case::start().await;
    let ui = case.token("ui", "system/interaction").await;
    let (cookie, challenge) = case.to_ui(&[]).await;

    let (status, _, decided) = case
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "scope": "user/Observation.rs" })),
        )
        .await;
    assert_eq!(StatusCode::OK, status, "{decided}");
    let (status, _, again) = case.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(
        StatusCode::NOT_FOUND,
        status,
        "the accept used it up: {again}"
    );

    let (status, headers) = case.back(&decided["redirect_to"], Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    let back = location(&headers);
    assert!(back.as_str().starts_with(REDIRECT), "{back}");
    assert_eq!(Some(String::from("synthetic-state")), param(&back, "state"));
    let code = param(&back, "code").expect("a code");
    let exchange = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
        ("client_id", "app"),
    ];
    let (status, _, body) = case.smart.post("/token", &exchange, None).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let body: Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(json!(SCOPE), body["scope"], "the fixed scopes stay");

    let accepted = recorded(&case.smart, "interaction-accepted").await;
    assert_eq!(1, accepted.len(), "one acceptance recorded");
    let text = accepted[0].to_string();
    assert!(
        text.contains("\"ui\"") && text.contains("user/Observation.rs"),
        "{text}"
    );
    let issued = recorded(&case.smart, "authorization-code").await;
    let text = issued.first().expect("the code is recorded").to_string();
    assert!(
        text.contains("interaction_client") && text.contains("\"ui\""),
        "{text}"
    );
    assert_eq!(
        vec![String::from("page")],
        bases(&records(&case.smart.store).await)
    );
    case.smart.stop().await;
}

#[tokio::test]
async fn a_rejected_challenge_sends_access_denied_back_and_is_recorded() {
    let case = Case::start().await;
    let ui = case.token("ui", "system/interaction").await;
    let (cookie, challenge) = case.to_ui(&[]).await;
    let (status, _, decided) = case
        .api(&route(&challenge, "/reject"), Some(&ui), None)
        .await;
    assert_eq!(StatusCode::OK, status, "{decided}");
    let (status, headers) = case.back(&decided["redirect_to"], Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    let back = location(&headers);
    assert!(back.as_str().starts_with(REDIRECT), "{back}");
    assert_eq!(Some(String::from("access_denied")), param(&back, "error"));
    assert_eq!(None, param(&back, "code"));
    assert_eq!(1, recorded(&case.smart, "interaction-rejected").await.len());
    case.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_unknown_expired_or_used_challenge_is_one_404() {
    let case = Case::start().await;
    let ui = case.token("ui", "system/interaction").await;
    let (status, _, unknown) = case
        .api(&route("synthetic-unknown-challenge", ""), Some(&ui), None)
        .await;
    assert_eq!(StatusCode::NOT_FOUND, status);
    assert_eq!(json!("not_found"), unknown["error"]);

    let (_, used) = case.to_ui(&[]).await;
    let (status, _, _) = case.api(&route(&used, "/reject"), Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status);
    for suffix in ["", "/accept", "/reject"] {
        let body = (suffix == "/accept").then(|| json!({}));
        let (status, _, answer) = case
            .api(&route(&used, suffix), Some(&ui), body.as_ref())
            .await;
        assert_eq!(StatusCode::NOT_FOUND, status, "{suffix}");
        assert_eq!(unknown, answer, "one answer for each: {suffix}");
    }

    let (_, expired) = case.to_ui(&[]).await;
    execute(
        &case.smart,
        "UPDATE pending_authorization SET expires_at = now() - interval '1 second'",
    )
    .await
    .expect("the request lapses");
    let (status, _, answer) = case.api(&route(&expired, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::NOT_FOUND, status);
    assert_eq!(unknown, answer, "an expired challenge answers the same");
    case.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_scope_outside_the_offer_is_refused_recorded_and_leaves_the_challenge_live() {
    let case = Case::start().await;
    let ui = case.token("ui", "system/interaction").await;
    let (_, challenge) = case.to_ui(&[]).await;
    let accept = route(&challenge, "/accept");
    for scope in ["user/Patient.rs", "user/Observation.rs system/introspect"] {
        let (status, _, refused) = case
            .api(&accept, Some(&ui), Some(&json!({ "scope": scope })))
            .await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{scope}");
        assert_eq!(json!("invalid_scope"), refused["error"], "{scope}");
    }
    let (status, _, refused) = case
        .api(
            &accept,
            Some(&ui),
            Some(&json!({ "subject": "someone-else" })),
        )
        .await;
    assert_eq!(
        StatusCode::BAD_REQUEST,
        status,
        "the UI never names the person"
    );
    assert_eq!(json!("invalid_request"), refused["error"]);
    assert_eq!(2, recorded(&case.smart, "interaction-refused").await.len());
    let (status, _, _) = case
        .api(
            &accept,
            Some(&ui),
            Some(&json!({ "scope": "user/Observation.rs" })),
        )
        .await;
    assert_eq!(StatusCode::OK, status, "the challenge stayed live");
    case.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn remember_is_refused_for_an_app_that_registered_itself() {
    let case = Case::start().await;
    registers_itself(&case.smart).await;
    let ui = case.token("ui", "system/interaction").await;
    let (_, challenge) = case.to_ui(&[]).await;
    let (_, _, shown) = case.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(json!("self"), shown["client"]["registered_by"]);
    assert_eq!(json!(false), shown["remember_allowed"]);
    let (status, _, refused) = case
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "scope": "user/Observation.rs", "remember": true })),
        )
        .await;
    assert_eq!(StatusCode::BAD_REQUEST, status);
    assert_eq!(json!("invalid_request"), refused["error"]);
    assert_eq!(1, recorded(&case.smart, "interaction-refused").await.len());
    case.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn another_browser_is_refused_at_the_return_and_a_replayed_verifier_lapses() {
    let case = Case::start().await;
    let ui = case.token("ui", "system/interaction").await;
    let (cookie, challenge) = case.to_ui(&[]).await;
    let (_, _, decided) = case
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "scope": "user/Observation.rs" })),
        )
        .await;
    let redirect_to = &decided["redirect_to"];
    let (status, headers) = case.back(redirect_to, None).await;
    assert_eq!(
        "other_browser",
        error_code(status, &headers),
        "no cookie, another browser"
    );
    let (status, headers) = case
        .back(redirect_to, Some("synthetic-other-request"))
        .await;
    assert_eq!(
        "other_browser",
        error_code(status, &headers),
        "another request's cookie"
    );
    let (status, headers) = case.back(redirect_to, Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "the browser that began it");
    assert!(param(&location(&headers), "code").is_some());
    let (status, headers) = case.back(redirect_to, Some(&cookie)).await;
    assert_eq!(
        "lapsed",
        error_code(status, &headers),
        "a verifier is used once"
    );
    case.smart.stop().await;
}

#[tokio::test]
async fn only_the_ui_client_with_its_scope_reaches_the_api() {
    let case = Case::start().await;
    let (_, challenge) = case.to_ui(&[]).await;
    let path = route(&challenge, "");
    let (status, headers, _) = case.api(&path, None, None).await;
    assert_eq!(StatusCode::UNAUTHORIZED, status);
    assert!(headers.contains_key(header::WWW_AUTHENTICATE));
    let introspect = case.token("other", "system/introspect").await;
    let (status, _, refused) = case.api(&path, Some(&introspect), None).await;
    assert_eq!(
        StatusCode::FORBIDDEN,
        status,
        "a token without system/interaction"
    );
    assert_eq!(json!("insufficient_scope"), refused["error"]);
    let other = case.token("other", "system/interaction").await;
    let (status, _, refused) = case.api(&path, Some(&other), None).await;
    assert_eq!(StatusCode::FORBIDDEN, status, "a token of another client");
    assert_eq!(json!("insufficient_scope"), refused["error"]);
    let ui = case.token("ui", "system/interaction").await;
    let (status, _, _) = case.api(&path, Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status, "the challenge is untouched");
    case.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn prompt_none_never_reaches_the_ui_and_prompt_consent_always_does() {
    let case = Case::start().await;
    let (status, headers, _) = case
        .smart
        .get(
            &authorize_path(&[("scope", SCOPE), ("prompt", "none")]),
            None,
        )
        .await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    let back = location(&headers);
    assert!(back.as_str().starts_with(REDIRECT), "{back}");
    assert_eq!(Some(String::from("login_required")), param(&back, "error"));

    let ui = case.token("ui", "system/interaction").await;
    let (cookie, challenge) = case.to_ui(&[]).await;
    let (_, _, decided) = case
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "scope": "user/Observation.rs", "remember": true })),
        )
        .await;
    let (status, _) = case.back(&decided["redirect_to"], Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    let (_, back) = case.login(&[]).await;
    assert!(back.as_str().starts_with(REDIRECT), "remembered: {back}");
    let (cookie, challenge) = case.to_ui(&[("prompt", "consent")]).await;
    let (_, _, shown) = case.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(json!(["consent"]), shown["prompt"]);
    assert_eq!(json!(true), shown["remembered"]);
    let (status, headers, _) = case
        .smart
        .post("/consent", &[("decision", "approve")], Some(&cookie))
        .await;
    // NOTE: #828, the built-in page's refusal of the decision is an error
    // challenge for the UI, never a code.
    assert_eq!(StatusCode::SEE_OTHER, status);
    let refused = location(&headers);
    assert!(
        refused.as_str().starts_with(UI) && param(&refused, "code").is_none(),
        "the built-in page takes no decision while the UI answers: {refused}"
    );
    let error = param(&refused, "challenge").expect("an error challenge");
    let (_, _, shown) = case.api(&route(&error, ""), Some(&ui), None).await;
    assert_eq!(json!("bad_request"), shown["error"]);
    case.smart.stop().await;
}
