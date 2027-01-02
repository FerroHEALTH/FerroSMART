// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The patient picker at an openEHR resource server: the EHR looked up by
//! the patient's identifier as the signed-in person, and its `ehrId` in the
//! launch context (SMART on openEHR draft, Context Selection).

use super::*;
use crate::interface::route;

/// The patient's identifier in the deployment's subject namespace.
pub(super) const SUBJECT: &str = "ins01";
/// The deployment's subject namespace.
pub(super) const NAMESPACE: &str = "examples";
/// The patient's EHR.
pub(super) const EHR_ID: &str = "7d44b88c-4199-4bad-97dc-d78268e01398";
/// The scope the app asks for at the openEHR server.
pub(super) const SCOPE: &str = "openid fhirUser launch/patient patient/composition-*.r";

/// An openEHR server that holds the EHR [`EHR_ID`] of one subject, which
/// only the person whose `fhirUser` is `Practitioner/synthetic-1` may see,
/// and keeps the claims of every token it was shown.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) struct OpenEhr {
    /// The subject id of the EHR, in [`NAMESPACE`].
    pub(super) subject: &'static str,
    /// The claims of the tokens it was shown.
    pub(super) seen: Arc<std::sync::Mutex<Vec<Value>>>,
}

impl wiremock::Respond for OpenEhr {
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
        let token = request
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .unwrap_or_default();
        let Ok(claims) = jsonwebtoken::dangerous::insecure_decode_claims::<Value>(token) else {
            return ResponseTemplate::new(401);
        };
        // The clinician sees every EHR; the patient p-1 sees their own.
        let allowed = claims.get("scope") == Some(&json!("user/composition-*.r"))
            && (claims.get("fhirUser") == Some(&json!("Practitioner/synthetic-1"))
                || claims.get("fhirUser") == Some(&json!("Patient/p-1")));
        self.seen.lock().expect("held").push(claims);
        let pairs: Vec<(String, String)> = request.url.query_pairs().into_owned().collect();
        let asks =
            |name: &str, value: &str| pairs.iter().any(|(key, text)| key == name && text == value);
        // NOTE: openEHR ITS-REST 1.1.0, ehr_get_by_subject, `404` when no EHR of
        // the subject exists, which a server also answers to whom may not see it.
        if !(allowed && asks("subject_id", self.subject) && asks("subject_namespace", NAMESPACE)) {
            return ResponseTemplate::new(404);
        }
        ResponseTemplate::new(200).set_body_json(json!({
            "system_id": {"value": "openEHRSys.example.com"},
            "ehr_id": {"value": EHR_ID},
            "time_created": {"value": "2015-01-20T19:30:22.765+01:00"}
        }))
    }
}

/// Starts FerroSMART over an openEHR server whose subjects are named in
/// [`NAMESPACE`], and returns them with the claims the server sees.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) async fn ehr_launch() -> (Smart, String, Arc<std::sync::Mutex<Vec<Value>>>, MockServer) {
    let openehr = MockServer::start().await;
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/openehr/v1/ehr"))
        .respond_with(OpenEhr {
            subject: SUBJECT,
            seen: Arc::clone(&seen),
        })
        .mount(&openehr)
        .await;
    let base = format!("{}/openehr/v1", openehr.uri());
    let smart = over(&base).await;
    (smart, base, seen, openehr)
}

/// Starts FerroSMART with the UI whose one resource server is the openEHR
/// base `base`.
async fn over(base: &str) -> Smart {
    let resource = format!(
        "[[ferrosmart.resource]]\nbase = {base:?}\nkind = \"openehr\"\n\
         subject_namespace = {NAMESPACE:?}\n"
    );
    Smart::serving(Over {
        ceiling: "[\"openid\", \"fhirUser\", \"launch/patient\", \"patient/composition-*.r\"]",
        role: "[\"patient/composition-*.r\"]",
        resource: &resource,
        aud: base,
        ..Over::default()
    })
    .await
}

/// Returns the access records of `stored` that look an EHR up by subject.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) fn lookups(stored: &[Value]) -> Vec<&Value> {
    stored
        .iter()
        .filter(|record| {
            record
                .get("subtype")
                .and_then(Value::as_array)
                .is_some_and(|subtypes| {
                    subtypes.iter().any(|coding| {
                        coding.get("code") == Some(&json!("ehr_get_by_subject"))
                            && coding.get("system")
                                == Some(&json!("urn:openehr:its-rest:operation"))
                    })
                })
        })
        .collect()
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_standalone_launch_at_an_openehr_server_picks_the_ehr_the_person_may_see() {
    let (smart, base, seen, _openehr) = ehr_launch().await;
    let (cookie, challenge) = to_picker_asking(
        &smart,
        &base,
        SCOPE,
        "synthetic-person",
        "Practitioner/synthetic-1",
    )
    .await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(json!(["identifier"]), shown["search_by"], "{shown}");
    assert!(seen.lock().expect("held").is_empty(), "nothing asked yet");
    let (status, found) = search(&smart, &challenge, &format!("identifier={SUBJECT}")).await;
    assert_eq!(StatusCode::OK, status, "{found}");
    assert_eq!(vec![SUBJECT], ids(&found["patients"]), "{found}");
    let back = smart
        .accept(
            (&cookie, &challenge),
            &json!({ "patient": SUBJECT, "scope": "patient/composition-*.r" }),
        )
        .await;
    let body = smart.redeem(&back).await;
    // NOTE: SMART on openEHR draft, Context Selection, the token response carries
    // `ehrId`; no FHIR Patient is known at an openEHR base, so no `patient`.
    assert_eq!(json!(EHR_ID), body["ehrId"]);
    assert!(body.get("patient").is_none(), "{body}");
    assert!(
        body["scope"]
            .as_str()
            .is_some_and(|scope| scope.contains("patient/composition-*.r")),
        "{body}"
    );
    let access: Value = jsonwebtoken::dangerous::insecure_decode_claims(
        body["access_token"].as_str().expect("a token"),
    )
    .expect("claims");
    assert_eq!(json!(EHR_ID), access["ehrId"], "the token carries it too");

    // The lookup and the lookup again ran as the person, each with a token
    // for that request alone, revoked once it was answered.
    let shown = seen.lock().expect("held").clone();
    assert_eq!(2, shown.len(), "the lookup and the lookup again");
    for claims in &shown {
        assert_eq!(access["sub"], claims["sub"], "the person, never a system");
        assert_eq!(json!("Practitioner/synthetic-1"), claims["fhirUser"]);
        assert_eq!(json!(base), claims["aud"]);
        assert_eq!(json!("user/composition-*.r"), claims["scope"]);
        let lifetime = claims["exp"].as_i64().expect("exp") - claims["iat"].as_i64().expect("iat");
        assert!(lifetime <= 30, "a minimal lifetime: {lifetime}");
        let jti = claims["jti"].as_str().expect("a jti");
        assert!(
            smart.store.revoked(jti).await.expect("read"),
            "revoked after use"
        );
    }
    // NOTE: Regulation (EU) 2025/327 Annex II 3.2, each lookup is an access
    // record that names the patient and the EHR it reached.
    let stored = records(&smart.store).await;
    let found = lookups(&stored);
    assert_eq!(2, found.len(), "{stored:?}");
    let text = serde_json::to_string(&found).expect("JSON");
    assert!(text.contains(EHR_ID), "the EHR reached: {text}");
    assert!(text.contains(SUBJECT), "the patient named: {text}");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_person_never_sees_or_picks_an_ehr_they_may_not_see() {
    let (smart, base, _seen, _openehr) = ehr_launch().await;
    let (_cookie, challenge) = to_picker_asking(
        &smart,
        &base,
        SCOPE,
        "other-person",
        "Practitioner/synthetic-2",
    )
    .await;
    let (status, found) = search(&smart, &challenge, &format!("identifier={SUBJECT}")).await;
    assert_eq!(StatusCode::OK, status, "{found}");
    assert!(
        ids(&found["patients"]).is_empty(),
        "no such EHR is shown: {found}"
    );
    let ui = smart.token("ui", "system/interaction").await;
    let (status, _, refused) = smart
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "patient": SUBJECT, "scope": "patient/composition-*.r" })),
        )
        .await;
    assert_eq!(
        StatusCode::FORBIDDEN,
        status,
        "a forged choice is refused: {refused}"
    );
    assert_eq!(json!("access_denied"), refused["error"]);
    let shown = smart.shown(&challenge).await;
    assert_eq!(Value::Null, shown["patient"], "no EHR entered the context");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_refused_lookup_is_shown_as_a_refusal_and_picks_nothing() {
    let (smart, base, _seen, openehr) = ehr_launch().await;
    Mock::given(matchers::method("GET"))
        .respond_with(ResponseTemplate::new(403))
        .with_priority(1)
        .mount(&openehr)
        .await;
    let (_cookie, challenge) = to_picker_asking(
        &smart,
        &base,
        SCOPE,
        "synthetic-person",
        "Practitioner/synthetic-1",
    )
    .await;
    let (status, refused) = search(&smart, &challenge, &format!("identifier={SUBJECT}")).await;
    assert_eq!(StatusCode::FORBIDDEN, status, "{refused}");
    assert_eq!(json!("access_denied"), refused["error"]);
    assert_eq!(
        1,
        lookups(&records(&smart.store).await).len(),
        "the refused lookup is recorded"
    );
    let ui = smart.token("ui", "system/interaction").await;
    let (status, _, refused) = smart
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "patient": SUBJECT, "scope": "patient/composition-*.r" })),
        )
        .await;
    assert_eq!(StatusCode::FORBIDDEN, status, "{refused}");
    assert_eq!(json!("access_denied"), refused["error"]);
    let shown = smart.shown(&challenge).await;
    assert_eq!(Value::Null, shown["patient"], "no EHR entered the context");
    smart.stop().await;
}

#[tokio::test]
async fn a_failed_lookup_is_an_error_and_an_access_record() {
    let openehr = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&openehr)
        .await;
    let base = format!("{}/openehr/v1", openehr.uri());
    let smart = over(&base).await;
    let (cookie, challenge) = to_picker_asking(
        &smart,
        &base,
        SCOPE,
        "synthetic-person",
        "Practitioner/synthetic-1",
    )
    .await;
    let (status, found) = search(&smart, &challenge, &format!("identifier={SUBJECT}")).await;
    assert_eq!(StatusCode::BAD_GATEWAY, status, "{found}");
    assert_eq!(
        Value::Null,
        found["patients"],
        "a failure is no empty result"
    );
    let pending = smart
        .store
        .pending(&cookie)
        .await
        .expect("read")
        .expect("pending");
    assert!(pending.launch_context.is_none(), "no context entered");
    let stored = records(&smart.store).await;
    assert_eq!(1, lookups(&stored).len(), "the failed lookup is recorded");
    smart.stop().await;
}

#[tokio::test]
async fn an_openehr_base_without_a_subject_namespace_offers_no_picker() {
    let smart = Smart::serving(Over {
        ceiling: "[\"openid\", \"fhirUser\", \"launch/patient\", \"patient/composition-*.r\"]",
        role: "[\"patient/composition-*.r\"]",
        resource: "[[ferrosmart.resource]]\nbase = \"https://ehr.example.org/openehr/v1\"\nkind = \"openehr\"\n",
        aud: "https://ehr.example.org/openehr/v1",
        ..Over::default()
    })
    .await;
    let path = authorize_path(&[
        ("aud", "https://ehr.example.org/openehr/v1"),
        ("scope", SCOPE),
    ]);
    let (_, headers, _) = smart.get(&path, None).await;
    let upstream = location(&headers);
    let cookie = set_cookie(&headers);
    smart
        .provider
        .answer(&param(&upstream, "nonce").expect("a nonce"), &["clinician"])
        .await;
    let callback = format!(
        "/callback?code=synthetic-upstream-code&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (status, headers, _) = smart.get(&callback, Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    assert_eq!(
        "/consent",
        location(&headers).path(),
        "no EHR can be looked up, so launch/patient is not offered"
    );
    let pending = smart
        .store
        .pending(&cookie)
        .await
        .expect("read")
        .expect("pending");
    let offered = pending.offered_scope.unwrap_or_default();
    assert!(!offered.contains("launch/patient"), "{offered}");
    smart.stop().await;
}
