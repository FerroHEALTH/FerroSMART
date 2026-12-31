// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The management page through the interaction API (`docs/architecture.md`
//! §13.34, #828): `{issuer}/manage` logs the person in and hands the UI a
//! `manage` challenge bound to them, which lists their apps, disconnects or
//! forgets with the records of the built-in page, refuses another person's
//! app, and ends with its done call (SMART App Launch 2.2.0, Conformance,
//! Metadata, `management_endpoint`). No specification governs the API: our
//! own design.

use super::interaction::recorded;
use super::interaction_context::holds_answer;
use ferrosmart::store::IssuedToken;
use ferrosmart::store::grant::NewGrant;

use super::*;
use crate::interface::route;

/// Remembers the person's consent to `app` through the UI.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn remember(smart: &Smart, ui: &str) {
    let path = authorize_path(&[("scope", "openid fhirUser user/Observation.rs")]);
    let (_, headers, _) = smart.get(&path, None).await;
    let upstream = location(&headers);
    let cookie = set_cookie(&headers);
    smart
        .provider
        .answer(&param(&upstream, "nonce").expect("a nonce"), &["clinician"])
        .await;
    let callback = format!(
        "/callback?code=c&state={}",
        param(&upstream, "state").expect("a state")
    );
    smart.get(&callback, Some(&cookie)).await;
    let (_, headers, _) = smart.get("/consent", Some(&cookie)).await;
    let challenge = param(&location(&headers), "challenge").expect("a challenge");
    let (_, _, decided) = smart
        .api(
            &route(&challenge, "/accept"),
            Some(ui),
            Some(&json!({ "scope": "user/Observation.rs", "remember": true })),
        )
        .await;
    let (status, _) = smart
        .back(
            decided.get("redirect_to").expect("a redirect_to"),
            Some(&cookie),
        )
        .await;
    assert_eq!(StatusCode::SEE_OTHER, status, "the code is issued");
}

/// Runs the management visit to the UI and returns its challenge.
pub(super) async fn to_manage(smart: &Smart) -> String {
    let (_, headers, _) = smart.get("/manage", None).await;
    let upstream = location(&headers);
    let cookie = set_cookie(&headers);
    smart
        .provider
        .answer(&param(&upstream, "nonce").expect("a nonce"), &["clinician"])
        .await;
    let callback = format!(
        "/callback?code=m&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (_, headers, _) = smart.get(&callback, Some(&cookie)).await;
    assert_eq!("/manage", location(&headers).path(), "to the page's route");
    let (status, headers, page) = smart.get("/manage", Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "never the page: {page}");
    let ui = location(&headers);
    assert!(
        ui.as_str().starts_with("https://ui.example.org/consent"),
        "{ui}"
    );
    param(&ui, "challenge").expect("a challenge")
}

/// Returns the client ids the `manage` challenge `shown` lists.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn listed(shown: &Value) -> Vec<String> {
    shown["apps"]
        .as_array()
        .expect("the apps")
        .iter()
        .filter_map(|app| app["client_id"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_ui_lists_and_disconnects_the_person_s_own_apps_alone() {
    let smart = Smart::serving(Over::default()).await;
    let ui = smart.token("ui", "system/interaction").await;
    remember(&smart, &ui).await;
    let challenge = to_manage(&smart).await;

    let (status, _, shown) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status, "{shown}");
    holds_answer(
        &smart,
        ("get", "/interaction/challenges/{challenge}"),
        (status, shown.clone()),
    )
    .await;
    assert_eq!(json!("manage"), shown["kind"]);
    assert_eq!(vec![String::from("app")], listed(&shown));
    assert_eq!(
        json!("user/Observation.rs"),
        shown["apps"][0]["servers"][0]["scopes"]
            .as_array()
            .and_then(|scopes| scopes.iter().find(|scope| scope["fixed"] == json!(false)))
            .map_or(json!(null), |scope| scope["scope"].clone()),
        "the resource scope given, with its words: {shown}"
    );

    let disconnect = route(&challenge, "/disconnect");
    let (status, _, refused) = smart
        .api(
            &disconnect,
            Some(&ui),
            Some(&json!({ "client_id": "other" })),
        )
        .await;
    assert_eq!(
        StatusCode::FORBIDDEN,
        status,
        "another person's app: {refused}"
    );
    assert_eq!(json!("access_denied"), refused["error"]);
    assert_eq!(1, recorded(&smart, "interaction-refused").await.len());
    let (status, _, accepted) = smart
        .api(&route(&challenge, "/accept"), Some(&ui), Some(&json!({})))
        .await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{accepted}");

    let (status, _, after) = smart
        .api(&disconnect, Some(&ui), Some(&json!({ "client_id": "app" })))
        .await;
    assert_eq!(StatusCode::OK, status, "{after}");
    assert!(listed(&after).is_empty(), "{after}");
    assert_eq!(1, recorded(&smart, "consent-withdrawn").await.len());
    let (status, _, after) = smart
        .api(&route(&challenge, "/forget"), Some(&ui), Some(&json!({})))
        .await;
    assert_eq!(StatusCode::OK, status, "{after}");
    assert_eq!(json!(0), after["recent_patients"]);
    assert_eq!(1, recorded(&smart, "recent-patients-forgotten").await.len());

    let (status, _, _) = smart
        .api(&route(&challenge, "/done"), Some(&ui), Some(&json!({})))
        .await;
    assert_eq!(StatusCode::NO_CONTENT, status);
    let (status, _, _) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(StatusCode::NOT_FOUND, status, "the done call ended it");
    smart.stop().await;
}

/// Records a live grant of `scope` at `audience` to the app for `subject`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn granted(smart: &Smart, subject: &str, id: &str, (audience, scope): (&str, &str)) {
    let context = json!({});
    smart
        .store
        .create_grant(&NewGrant {
            id,
            client_id: "app",
            subject,
            fhir_user: None,
            audience,
            scope,
            context: &context,
            auth_time: None,
            access: None,
            upstream_session: None,
            basis: Some("page"),
            roles: &[],
            acr: None,
            dpop_jkt: None,
            person_claims: None,
            upstream_login: None,
            upstream_provider: None,
            own_patient: false,
            asks_record: false,
        })
        .await
        .expect("the grant is recorded");
    let now = jiff::Timestamp::now().as_second();
    smart
        .store
        .record_token(&IssuedToken {
            jti: id,
            client_id: "app",
            subject,
            audience,
            scope,
            issued_at: now,
            expires_at: now + 300,
            code_hash: None,
            actor: None,
            roles: None,
            grant_id: Some(id),
        })
        .await
        .expect("the token is recorded");
}

/// Returns the resource scopes `shown` lists for its first app, by resource
/// server.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn reached(
    shown: &Value,
) -> std::collections::BTreeMap<String, std::collections::BTreeSet<String>> {
    shown
        .pointer("/apps/0/servers")
        .expect("the first app")
        .as_array()
        .expect("the servers")
        .iter()
        .map(|server| {
            let scopes = server["scopes"].as_array().expect("the scopes");
            let resource = scopes.iter().filter(|scope| scope["fixed"] == json!(false));
            (
                server["aud"].as_str().expect("an address").to_owned(),
                resource
                    .filter_map(|scope| scope["scope"].as_str().map(str::to_owned))
                    .collect(),
            )
        })
        .collect()
}

#[tokio::test]
async fn every_grant_and_consent_counts_at_its_own_resource_server() {
    const SECOND: &str = "https://second.example.org/fhir";
    let smart = Smart::serving(Over::default()).await;
    let ui = smart.token("ui", "system/interaction").await;
    remember(&smart, &ui).await;
    let challenge = to_manage(&smart).await;
    let (_, _, before) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
    let subject = before["person"]["sub"].as_str().expect("a subject");
    let only = |scope: &str| std::collections::BTreeSet::from([scope.to_owned()]);
    let remembered = reached(&before);
    let (first, scopes) = remembered.first_key_value().expect("one server");
    assert_eq!(&only("user/Observation.rs"), scopes, "{before}");

    granted(
        &smart,
        subject,
        "wide",
        (first.as_str(), "user/Observation.cruds"),
    )
    .await;
    granted(
        &smart,
        subject,
        "newest",
        (first.as_str(), "user/Condition.rs"),
    )
    .await;
    granted(&smart, subject, "second", (SECOND, "user/Observation.rs")).await;

    let (status, _, shown) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(json!(true), shown["apps"][0]["remembered"]);
    assert_eq!(json!(300), shown["access_token_lifetime"]);
    let mut wide = only("user/Observation.cruds");
    wide.extend(only("user/Condition.rs"));
    assert_eq!(
        std::collections::BTreeMap::from([
            (first.clone(), wide),
            (SECOND.to_owned(), only("user/Observation.rs")),
        ]),
        reached(&shown),
        "{shown}"
    );
    holds_answer(
        &smart,
        ("get", "/interaction/challenges/{challenge}"),
        (status, shown),
    )
    .await;
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_management_challenge_takes_only_the_ui_client_s_token() {
    let smart = Smart::serving(Over::default()).await;
    let challenge = to_manage(&smart).await;
    let other = smart.token("another-ui", "system/interaction").await;
    let (status, _, refused) = smart.api(&route(&challenge, ""), Some(&other), None).await;
    assert_eq!(StatusCode::FORBIDDEN, status, "{refused}");
    let (status, _, _) = smart
        .api(
            &route(&challenge, "/forget"),
            Some(&other),
            Some(&json!({})),
        )
        .await;
    assert_eq!(StatusCode::FORBIDDEN, status);
    smart.stop().await;
}
