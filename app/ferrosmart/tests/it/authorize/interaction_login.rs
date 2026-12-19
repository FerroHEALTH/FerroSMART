// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The upstream chooser through the interaction API (`docs/architecture.md`
//! §13.34, #826): a `login` challenge with the providers the client may
//! use, the UI's choice, and the return that checks the request cookie
//! before the provider's login begins, carrying the request's `login_hint`
//! (OpenID Connect Core 1.0 §3.1.2.1). No specification governs the
//! chooser: our own design.

use tempfile::TempDir;

use super::interaction::{Case, Over, error_code, recorded, route};
use super::interaction_context::holds_answer;
use super::*;

/// The `login_hint` every request of these cases sends.
const HINT: &str = "synthetic.person@example.org";

/// A case whose app may log in at two providers, `patients` and `idp`, with
/// the second provider and its key kept alive.
pub(super) async fn over_two() -> (Case, Provider, TempDir) {
    let patients = Provider::start().await;
    let dir = tempfile::tempdir().expect("a directory");
    let assertion = crate::support::upstream_assertion(dir.path());
    let extra = format!(
        "[[ferrosmart.upstream]]\nname = \"patients\"\nlabel = \"Patients\"\n\
         [ferrosmart.upstream.oidc]\nissuer = {:?}\nclient_id = {UPSTREAM_CLIENT:?}\n\
         fhir_user_claim = \"fhir_user\"\n{assertion}{ASSURANCE}",
        patients.server.uri()
    );
    let case = Case::start_over(&Over {
        grants: "[\"authorization_code\"]",
        ceiling: "[\"openid\", \"fhirUser\", \"user/Observation.rs\"]",
        role: "[\"user/Observation.rs\"]",
        resource: "",
        base: RESOURCE,
        scope: "openid fhirUser user/Observation.rs",
        extra: &extra,
    })
    .await;
    (case, patients, dir)
}

/// Runs a request with the `login_hint` to the UI's login challenge and
/// returns the cookie and the challenge.
pub(super) async fn to_login(case: &Case) -> (String, String) {
    let path = authorize_path(&[
        ("scope", "openid fhirUser user/Observation.rs"),
        ("login_hint", HINT),
    ]);
    let (status, headers, body) = case.smart.get(&path, None).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{body}");
    assert_eq!(
        "/login",
        location(&headers).path(),
        "two providers, so the chooser"
    );
    let cookie = set_cookie(&headers);
    let (status, headers, page) = case.smart.get("/login", Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "never the page: {page}");
    let ui = location(&headers);
    assert!(
        ui.as_str().starts_with("https://ui.example.org/consent"),
        "{ui}"
    );
    (cookie, param(&ui, "challenge").expect("a challenge"))
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_ui_chooses_the_provider_and_the_login_carries_the_hint() {
    let (case, _patients, _dir) = over_two().await;
    let ui = case.token("ui", "system/interaction").await;
    let (cookie, challenge) = to_login(&case).await;

    let (status, _, shown) = case.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status, "{shown}");
    let template = "/interaction/challenges/{challenge}";
    holds_answer(&case, ("get", template), (status, shown.clone())).await;
    assert_eq!(json!("login"), shown["kind"]);
    assert_eq!(json!("app"), shown["client"]["client_id"]);
    assert_eq!(json!(HINT), shown["login_hint"]);
    let names: Vec<&Value> = shown["upstreams"]
        .as_array()
        .expect("the providers")
        .iter()
        .map(|upstream| &upstream["name"])
        .collect();
    assert!(
        names.contains(&&json!("idp")) && names.contains(&&json!("patients")),
        "{shown}"
    );
    assert_eq!(json!("oidc"), shown["upstreams"][0]["protocol"]);

    let (status, _, decided) = case
        .api(
            &route(&challenge, "/login"),
            Some(&ui),
            Some(&json!({ "upstream": "idp" })),
        )
        .await;
    assert_eq!(StatusCode::OK, status, "{decided}");
    let login = "/interaction/challenges/{challenge}/login";
    holds_answer(&case, ("post", login), (status, decided.clone())).await;
    let redirect_to = decided.get("redirect_to").expect("a redirect_to");
    let (status, headers) = case.back(redirect_to, None).await;
    assert_eq!(
        "other_browser",
        error_code(status, &headers),
        "another browser never begins the login"
    );
    let (status, headers) = case.back(redirect_to, Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    let upstream = location(&headers);
    assert!(
        upstream
            .as_str()
            .starts_with(&case.smart.provider.server.uri()),
        "to the chosen provider: {upstream}"
    );
    assert_eq!(Some(String::from(HINT)), param(&upstream, "login_hint"));

    let (status, _, again) = case.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::NOT_FOUND, status, "a used challenge: {again}");
    let (status, headers) = case.back(redirect_to, Some(&cookie)).await;
    assert_eq!(
        "lapsed",
        error_code(status, &headers),
        "a verifier is used once"
    );
    assert_eq!(1, recorded(&case.smart, "interaction-accepted").await.len());
    case.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_upstream_the_client_may_not_use_or_another_kind_is_refused() {
    let (case, _patients, _dir) = over_two().await;
    let ui = case.token("ui", "system/interaction").await;
    let (_, challenge) = to_login(&case).await;
    let (status, _, refused) = case
        .api(
            &route(&challenge, "/login"),
            Some(&ui),
            Some(&json!({ "upstream": "elsewhere" })),
        )
        .await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(json!("invalid_request"), refused["error"]);
    assert_eq!(1, recorded(&case.smart, "interaction-refused").await.len());
    for (suffix, body) in [
        ("/accept", Some(json!({}))),
        ("/reject", None),
        ("/patients?name=x", None),
    ] {
        let (status, _, refused) = case
            .api(&route(&challenge, suffix), Some(&ui), body.as_ref())
            .await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{suffix}: {refused}");
    }
    let (status, _, _) = case
        .api(
            &route(&challenge, "/login"),
            Some(&ui),
            Some(&json!({ "upstream": "patients" })),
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
async fn a_consent_challenge_takes_no_login() {
    let (case, _patients, _dir) = over_two().await;
    let ui = case.token("ui", "system/interaction").await;
    let (cookie, challenge) = to_login(&case).await;
    let (_, _, decided) = case
        .api(
            &route(&challenge, "/login"),
            Some(&ui),
            Some(&json!({ "upstream": "idp" })),
        )
        .await;
    let (_, headers) = case
        .back(
            decided.get("redirect_to").expect("a redirect_to"),
            Some(&cookie),
        )
        .await;
    let upstream = location(&headers);
    case.smart
        .provider
        .answer(&param(&upstream, "nonce").expect("a nonce"), &["clinician"])
        .await;
    let callback = format!(
        "/callback?code=c&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (_, headers, _) = case.smart.get(&callback, Some(&cookie)).await;
    assert_eq!("/consent", location(&headers).path());
    let (_, headers, _) = case.smart.get("/consent", Some(&cookie)).await;
    let consent = param(&location(&headers), "challenge").expect("a consent challenge");
    let (status, _, refused) = case
        .api(
            &route(&consent, "/login"),
            Some(&ui),
            Some(&json!({ "upstream": "idp" })),
        )
        .await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    let (status, _, shown) = case.api(&route(&consent, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status);
    assert_eq!(json!("consent"), shown["kind"]);
    case.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_management_visit_chooses_its_provider_through_the_ui() {
    let (case, _patients, _dir) = over_two().await;
    let ui = case.token("ui", "system/interaction").await;
    let (status, headers, _) = case.smart.get("/manage", None).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    assert_eq!(
        "/login",
        location(&headers).path(),
        "two providers, so the chooser"
    );
    let cookie = set_cookie(&headers);
    let (status, headers, page) = case.smart.get("/login", Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "never the page: {page}");
    let challenge = param(&location(&headers), "challenge").expect("a challenge");

    let (status, _, shown) = case.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status, "{shown}");
    holds_answer(
        &case,
        ("get", "/interaction/challenges/{challenge}"),
        (status, shown.clone()),
    )
    .await;
    assert_eq!(json!("login"), shown["kind"]);
    assert_eq!(
        Value::Null,
        shown["client"],
        "a management visit has no client"
    );
    assert_eq!(
        2,
        shown["upstreams"].as_array().map_or(0, Vec::len),
        "{shown}"
    );

    let login = route(&challenge, "/login");
    let (status, _, _) = case
        .api(&login, Some(&ui), Some(&json!({ "upstream": "elsewhere" })))
        .await;
    assert_eq!(StatusCode::BAD_REQUEST, status);
    assert_eq!(1, recorded(&case.smart, "interaction-refused").await.len());
    let (status, _, decided) = case
        .api(&login, Some(&ui), Some(&json!({ "upstream": "idp" })))
        .await;
    assert_eq!(StatusCode::OK, status, "{decided}");
    let redirect_to = decided.get("redirect_to").expect("a redirect_to");
    let (status, headers) = case.back(redirect_to, None).await;
    assert_eq!(
        "other_browser",
        error_code(status, &headers),
        "another browser never begins the login"
    );
    let (status, headers) = case.back(redirect_to, Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    let upstream = location(&headers);
    case.smart
        .provider
        .answer(&param(&upstream, "nonce").expect("a nonce"), &["clinician"])
        .await;
    let callback = format!(
        "/callback?code=m&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (_, headers, _) = case.smart.get(&callback, Some(&cookie)).await;
    assert_eq!("/manage", location(&headers).path());
    let (status, headers, _) = case.smart.get("/manage", Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    let manage = param(&location(&headers), "challenge").expect("a manage challenge");
    let (_, _, shown) = case.api(&route(&manage, ""), Some(&ui), None).await;
    assert_eq!(json!("manage"), shown["kind"]);
    case.smart.stop().await;
}
