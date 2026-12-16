// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The SMART App Launch 2.2.0 launches through the routes: the EHR launch
//! with its trusted issuer, its SMART configuration, `launch`, the `launch`
//! scope and `aud`; the standalone launch; the refusals; and the launch
//! context a session keeps.

#![expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]

use std::collections::BTreeMap;

use axum::Router;
use ferrohealth_session::launch::LaunchSection;
use http::StatusCode;

use crate::console::{Browser, console_of, query, sign_in_launching};
use crate::provider::Provider;

/// The path of the synthetic EHR's FHIR base on the stub.
const FHIR: &str = "/fhir";

/// The resource server a standalone launch names.
const AUDIENCE: &str = "https://ehr.example.org/fhir";

/// The launch value the synthetic EHR hands the console.
const LAUNCH_ID: &str = "synthetic-launch-1";

/// The FHIR base of the synthetic EHR on `provider`.
fn fhir(provider: &Provider) -> String {
    format!("{}{FHIR}", provider.uri())
}

/// `[oidc.launch]` trusting the synthetic EHR, asking for `context_scopes`.
fn section(provider: &Provider, context_scopes: &[&str]) -> LaunchSection {
    LaunchSection {
        audience: Some(String::from(AUDIENCE)),
        trusted_issuers: vec![fhir(provider)],
        context_scopes: context_scopes
            .iter()
            .map(|scope| (*scope).to_owned())
            .collect(),
    }
}

/// A console on `provider` whose EHR's SMART configuration names `provider`.
async fn launching(provider: &Provider, context_scopes: &[&str]) -> Router {
    provider.mount_smart_configuration(FHIR, provider).await;
    console_of(sign_in_launching(provider, section(provider, context_scopes)).await)
}

/// The launch URL the EHR opens, with `iss` and `launch` given.
fn launch_url(iss: Option<&str>, launch: Option<&str>) -> String {
    let mut url = url::Url::parse("https://console.example.org/launch").expect("a URL");
    {
        let mut pairs = url.query_pairs_mut();
        if let Some(iss) = iss {
            pairs.append_pair("iss", iss);
        }
        if let Some(launch) = launch {
            pairs.append_pair("launch", launch);
        }
    }
    match url.query() {
        Some(query) => format!("/launch?{query}"),
        None => String::from("/launch"),
    }
}

/// Opens `path` and answers the query of the authorization request it
/// redirects to.
async fn authorize(
    app: &Router,
    browser: &mut Browser,
    provider: &Provider,
    path: &str,
) -> BTreeMap<String, String> {
    let answer = browser.get(app, path).await;
    assert_eq!(StatusCode::SEE_OTHER, answer.status, "{answer:?}");
    let location = answer.location.expect("a redirect");
    assert!(
        location.starts_with(&format!("{}/authorize?", provider.uri())),
        "{location}"
    );
    let sent = query(&location);
    assert_eq!(
        Some("S256"),
        sent.get("code_challenge_method").map(String::as_str),
        "SMART App Launch 2.2.0, Obtain authorization code: PKCE"
    );
    assert!(sent.contains_key("state"), "a state");
    sent
}

/// Completes the sign-in `sent` began, the provider answering `extra`
/// beside the tokens.
async fn complete(
    app: &Router,
    browser: &mut Browser,
    provider: &Provider,
    sent: &BTreeMap<String, String>,
    extra: serde_json::Value,
) {
    let mut tokens = serde_json::json!({
        "access_token": "synthetic-access-1",
        "token_type": "Bearer",
        "expires_in": 300,
        "scope": sent.get("scope").expect("a scope"),
        "id_token": provider.id_token(sent.get("nonce").expect("a nonce"))
    });
    if let (Some(tokens), Some(extra)) = (tokens.as_object_mut(), extra.as_object()) {
        tokens.extend(extra.clone());
    }
    provider
        .mount_exchange(sent.get("code_challenge").expect("a challenge"), tokens)
        .await;
    let answer = browser
        .get(
            app,
            &format!(
                "/auth/callback?code=synthetic-code&state={}",
                sent.get("state").expect("a state")
            ),
        )
        .await;
    assert_eq!(StatusCode::SEE_OTHER, answer.status, "{answer:?}");
    assert_eq!(Some("/"), answer.location.as_deref(), "home");
}

/// The launch context of the synthetic EHR.
fn ehr_context() -> serde_json::Value {
    serde_json::json!({
        "patient": "synthetic-patient",
        "encounter": "synthetic-encounter",
        "ehrId": "synthetic-ehr",
        "fhirContext": [{"reference": "ImagingStudy/synthetic-study"}],
        "need_patient_banner": false
    })
}

#[tokio::test]
async fn an_ehr_launch_asks_with_launch_the_launch_scope_and_aud_and_keeps_no_context() {
    let provider = Provider::start().await;
    let app = launching(&provider, &[]).await;
    let mut browser = Browser::default();
    let iss = fhir(&provider);
    let sent = authorize(
        &app,
        &mut browser,
        &provider,
        &launch_url(Some(&iss), Some(LAUNCH_ID)),
    )
    .await;
    assert_eq!(
        Some(LAUNCH_ID),
        sent.get("launch").map(String::as_str),
        "SMART App Launch 2.2.0: launch echoes the EHR's value"
    );
    assert_eq!(
        Some("openid fhirUser launch"),
        sent.get("scope").map(String::as_str),
        "the launch scope beside the configured ones, and no context scope"
    );
    assert_eq!(
        Some(iss.as_str()),
        sent.get("aud").map(String::as_str),
        "SMART App Launch 2.2.0: in an EHR launch aud is the launch's iss"
    );
    complete(&app, &mut browser, &provider, &sent, ehr_context()).await;
    let page = browser.get(&app, "/context").await;
    assert_eq!(
        "patient=- encounter=- ehr=- items=0", page.body,
        "nothing is kept when no context was asked for"
    );
}

#[tokio::test]
async fn an_ehr_launch_keeps_only_the_context_its_scopes_asked_for() {
    let provider = Provider::start().await;
    let app = launching(&provider, &["launch/patient"]).await;
    let mut browser = Browser::default();
    let sent = authorize(
        &app,
        &mut browser,
        &provider,
        &launch_url(Some(&fhir(&provider)), Some(LAUNCH_ID)),
    )
    .await;
    assert_eq!(
        Some("openid fhirUser launch launch/patient"),
        sent.get("scope").map(String::as_str)
    );
    complete(&app, &mut browser, &provider, &sent, ehr_context()).await;
    let page = browser.get(&app, "/context").await;
    assert_eq!(
        "patient=synthetic-patient encounter=- ehr=synthetic-ehr items=0",
        page.body
    );
}

#[tokio::test]
async fn a_standalone_launch_names_the_configured_audience_and_no_launch() {
    let provider = Provider::start().await;
    let app = launching(&provider, &["launch/patient"]).await;
    let mut browser = Browser::default();
    let sent = authorize(&app, &mut browser, &provider, "/login").await;
    assert_eq!(
        Some(AUDIENCE),
        sent.get("aud").map(String::as_str),
        "SMART App Launch 2.2.0: aud names the resource server"
    );
    assert_eq!(
        None,
        sent.get("launch"),
        "a standalone launch has no launch"
    );
    assert_eq!(
        Some("openid fhirUser launch/patient"),
        sent.get("scope").map(String::as_str),
        "the context scopes and no launch scope"
    );
    complete(&app, &mut browser, &provider, &sent, ehr_context()).await;
    let page = browser.get(&app, "/context").await;
    assert_eq!(
        "patient=synthetic-patient encounter=- ehr=synthetic-ehr items=0",
        page.body
    );
}

#[tokio::test]
async fn an_ehr_launch_from_an_untrusted_issuer_is_refused() {
    let provider = Provider::start().await;
    let app = launching(&provider, &[]).await;
    let mut browser = Browser::default();
    let answer = browser
        .get(
            &app,
            &launch_url(
                Some("https://counterfeit.example.org/fhir"),
                Some(LAUNCH_ID),
            ),
        )
        .await;
    assert_eq!(StatusCode::FORBIDDEN, answer.status, "{answer:?}");
    assert_eq!("UntrustedIssuer", answer.body);
    assert_eq!(None, answer.location, "no authorization request");
    assert!(
        browser.jar.is_empty(),
        "no sign-in begun: {:?}",
        browser.jar
    );
}

#[tokio::test]
async fn an_ehr_launch_whose_server_is_another_is_refused() {
    let provider = Provider::start().await;
    let other = Provider::start().await;
    provider.mount_smart_configuration(FHIR, &other).await;
    let app = console_of(sign_in_launching(&provider, section(&provider, &[])).await);
    let mut browser = Browser::default();
    let answer = browser
        .get(&app, &launch_url(Some(&fhir(&provider)), Some(LAUNCH_ID)))
        .await;
    assert_eq!(StatusCode::FORBIDDEN, answer.status, "{answer:?}");
    assert_eq!("UntrustedIssuer", answer.body);
    assert!(
        browser.jar.is_empty(),
        "no sign-in begun: {:?}",
        browser.jar
    );
}

#[tokio::test]
async fn an_ehr_launch_with_no_launch_or_no_iss_is_refused() {
    let provider = Provider::start().await;
    let app = launching(&provider, &[]).await;
    let iss = fhir(&provider);
    for path in [
        launch_url(Some(&iss), None),
        launch_url(Some(&iss), Some("")),
        launch_url(None, Some(LAUNCH_ID)),
    ] {
        let mut browser = Browser::default();
        let answer = browser.get(&app, &path).await;
        assert_eq!(StatusCode::BAD_REQUEST, answer.status, "{path}: {answer:?}");
        assert_eq!("NoLaunch", answer.body, "{path}");
        assert!(browser.jar.is_empty(), "{path}: no sign-in begun");
    }
}

#[tokio::test]
async fn a_console_with_no_launch_section_refuses_every_ehr_launch() {
    let provider = Provider::start().await;
    provider.mount_smart_configuration(FHIR, &provider).await;
    let app = crate::console::console(&provider).await;
    let mut browser = Browser::default();
    let answer = browser
        .get(&app, &launch_url(Some(&fhir(&provider)), Some(LAUNCH_ID)))
        .await;
    assert_eq!(StatusCode::FORBIDDEN, answer.status, "{answer:?}");
    assert_eq!("UntrustedIssuer", answer.body);
}

#[tokio::test]
async fn an_ehr_launch_redirect_with_another_state_is_refused() {
    let provider = Provider::start().await;
    let app = launching(&provider, &[]).await;
    let mut browser = Browser::default();
    authorize(
        &app,
        &mut browser,
        &provider,
        &launch_url(Some(&fhir(&provider)), Some(LAUNCH_ID)),
    )
    .await;
    let answer = browser
        .get(&app, "/auth/callback?code=synthetic-code&state=forged")
        .await;
    assert_eq!(StatusCode::BAD_REQUEST, answer.status, "{answer:?}");
    assert_eq!("StateMismatch", answer.body, "RFC 6749 §10.12");
}

#[tokio::test]
async fn an_ehr_launch_whose_verifier_the_server_refuses_begins_no_session() {
    let provider = Provider::start().await;
    let app = launching(&provider, &[]).await;
    let mut browser = Browser::default();
    let sent = authorize(
        &app,
        &mut browser,
        &provider,
        &launch_url(Some(&fhir(&provider)), Some(LAUNCH_ID)),
    )
    .await;
    // NOTE: RFC 7636 §4.6: the code was bound to another challenge, so the console's verifier
    // does not derive it and the server refuses the exchange.
    let other = ferrohealth_smart::oidc::challenge("synthetic-other-verifier-0123456789abcdefghij");
    assert_ne!(sent.get("code_challenge"), Some(&other));
    provider.mount_pkce_refusal(&other).await;
    let answer = browser
        .get(
            &app,
            &format!(
                "/auth/callback?code=synthetic-code&state={}",
                sent.get("state").expect("a state")
            ),
        )
        .await;
    // NOTE: RFC 6749 §5.2: `invalid_grant` refuses this sign-in, not the provider.
    assert_eq!(StatusCode::UNAUTHORIZED, answer.status, "{answer:?}");
    assert_eq!(
        "Rejected", answer.body,
        "the token endpoint refused the grant"
    );
    assert!(
        !browser.jar.contains_key("__Host-synthetic_console_session"),
        "no session: {:?}",
        browser.jar
    );
}
