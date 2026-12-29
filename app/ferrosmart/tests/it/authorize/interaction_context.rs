// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The patient, encounter and purpose choices of a standalone launch
//! through the interaction API (`docs/architecture.md` §13.34, #827): the
//! challenge lists what is needed, the UI searches as the person, and the
//! accept is read again as them before it enters the context (SMART App
//! Launch 2.2.0, Obtain authorization code; Scopes and Launch Context,
//! Standalone apps). No specification governs the API: our own design.

use super::ehr_picker::{EHR_ID, NAMESPACE, OpenEhr};
use super::encounter_picker::{ALLOWED, Fhir};
use super::interaction::recorded;
use super::picker_purpose::{Declaring, tables};
use super::*;
use crate::interface::route;

/// The scope the app asks for at the FHIR server.
const FHIR_SCOPE: &str = "openid fhirUser launch/patient launch/encounter patient/Observation.rs";

/// The scope the app asks for at the openEHR server.
const OPENEHR_SCOPE: &str = "openid fhirUser launch/patient patient/composition-*.r";

/// The subject id of the EHR the openEHR server holds.
const SUBJECT: &str = "ins01";

/// A case over a FHIR server holding `p-1` with the encounters `e-1`,
/// `e-2` and `e-9` of another patient, with the server kept alive.
async fn over_fhir() -> (Smart, MockServer) {
    let fhir = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .respond_with(Fhir {
            seen: Arc::new(std::sync::Mutex::new(Vec::new())),
        })
        .mount(&fhir)
        .await;
    let base = format!("{}/fhir", fhir.uri());
    let resource = format!("[[ferrosmart.resource]]\nbase = {base:?}\n");
    let smart = Smart::serving(Over {
        ceiling: "[\"openid\", \"fhirUser\", \"launch/patient\", \"launch/encounter\", \"patient/Observation.rs\"]",
        role: "[\"patient/Observation.rs\"]",
        resource: &resource,
        aud: &base,
        scope: FHIR_SCOPE,
        ..Over::default()
    })
    .await;
    (smart, fhir)
}

/// A case over an openEHR server holding the EHR of [`SUBJECT`] that lists
/// two purposes of use, with the server kept alive.
async fn over_openehr() -> (Smart, MockServer) {
    let openehr = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/openehr/v1/ehr"))
        .respond_with(Declaring {
            inner: OpenEhr {
                subject: SUBJECT,
                seen: Arc::new(std::sync::Mutex::new(Vec::new())),
            },
            header: "x-purpose-of-use",
            purposes: Arc::new(std::sync::Mutex::new(Vec::new())),
        })
        .mount(&openehr)
        .await;
    let base = format!("{}/openehr/v1", openehr.uri());
    let purposes = tables(&[("TREAT", "Treatment"), ("ETREAT", "Emergency treatment")]);
    let resource = format!(
        "[[ferrosmart.resource]]\nbase = {base:?}\nkind = \"openehr\"\n\
         subject_namespace = {NAMESPACE:?}\n{purposes}"
    );
    let smart = Smart::serving(Over {
        ceiling: "[\"openid\", \"fhirUser\", \"launch/patient\", \"patient/composition-*.r\"]",
        role: "[\"patient/composition-*.r\"]",
        resource: &resource,
        aud: &base,
        scope: OPENEHR_SCOPE,
        ..Over::default()
    })
    .await;
    (smart, openehr)
}

/// Returns the token response the code in `back` redeems for.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn redeemed(smart: &Smart, back: &Url) -> Value {
    let code = param(back, "code").expect("a code");
    let exchange = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
        ("client_id", "app"),
    ];
    let (status, _, body) = smart.post("/token", &exchange, None).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    serde_json::from_str(&body).expect("JSON")
}

/// Accepts `challenge` with `body` as the UI and follows the browser back,
/// returning where it lands.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn accepted(smart: &Smart, ui: &str, (cookie, challenge): (&str, &str), body: &Value) -> Url {
    let (status, _, decided) = smart
        .api(&route(challenge, "/accept"), Some(ui), Some(body))
        .await;
    assert_eq!(StatusCode::OK, status, "{decided}");
    let (status, headers) = smart
        .back(
            decided.get("redirect_to").expect("a redirect_to"),
            Some(cookie),
        )
        .await;
    assert_eq!(StatusCode::SEE_OTHER, status, "back to the app");
    location(&headers)
}

/// Asserts the JSON `answer` holds to the schema the served OpenAPI
/// document gives the operation `method` `template`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) async fn holds_answer(
    smart: &Smart,
    (method, template): (&str, &str),
    answer: (StatusCode, Value),
) {
    let (_, _, document) = smart.get("/admin/openapi.json", None).await;
    let document: Value = serde_json::from_str(&document).expect("the OpenAPI document");
    let (status, body) = answer;
    let answer = (status, http::HeaderMap::new(), body);
    crate::openapi::holds(&document, method, template, "application/json", &answer);
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_fhir_launch_chooses_its_patient_and_encounter_through_the_ui() {
    let (smart, _fhir) = over_fhir().await;
    let ui = smart.token("ui", "system/interaction").await;
    let (cookie, challenge) = smart.to_challenge_as(&[], ALLOWED).await;

    let (status, _, shown) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
    let template = "/interaction/challenges/{challenge}";
    holds_answer(&smart, ("get", template), (status, shown.clone())).await;
    assert_eq!(StatusCode::OK, status, "{shown}");
    assert_eq!(json!(["patient", "encounter"]), shown["needs"]);
    assert_eq!(json!(["name", "identifier"]), shown["search_by"]);
    assert_eq!(
        json!(false),
        shown["consent"],
        "the administrator's registration answers a professional's consent"
    );
    assert_eq!(json!("administrative"), shown["basis"]);
    assert_eq!(json!([]), shown["purposes"]);

    let (status, _, found) = smart
        .api(
            &route(&challenge, "/patients?name=Synthetic"),
            Some(&ui),
            None,
        )
        .await;
    assert_eq!(StatusCode::OK, status, "{found}");
    let template = "/interaction/challenges/{challenge}/patients";
    holds_answer(&smart, ("get", template), (status, found.clone())).await;
    assert_eq!(json!("p-1"), found["patients"][0]["id"]);
    assert_eq!(json!("Synthetic Patient"), found["patients"][0]["name"]);
    let (status, _, refused) = smart
        .api(&route(&challenge, "/patients"), Some(&ui), None)
        .await;
    assert_eq!(
        StatusCode::BAD_REQUEST,
        status,
        "a search names what it looks for"
    );
    assert_eq!(json!("invalid_request"), refused["error"]);

    let (status, _, found) = smart
        .api(
            &route(&challenge, "/patients/p-1/encounters"),
            Some(&ui),
            None,
        )
        .await;
    assert_eq!(StatusCode::OK, status, "{found}");
    let template = "/interaction/challenges/{challenge}/patients/{patient}/encounters";
    holds_answer(&smart, ("get", template), (status, found.clone())).await;
    let ids: Vec<&Value> = found["encounters"]
        .as_array()
        .expect("encounters")
        .iter()
        .map(|encounter| &encounter["id"])
        .collect();
    assert_eq!(
        vec![&json!("e-2"), &json!("e-1")],
        ids,
        "the other patient's left out"
    );

    let back = accepted(
        &smart,
        &ui,
        (&cookie, &challenge),
        &json!({ "patient": "p-1", "encounter": "e-2" }),
    )
    .await;
    let body = redeemed(&smart, &back).await;
    assert_eq!(json!("p-1"), body["patient"]);
    assert_eq!(json!("e-2"), body["encounter"]);
    let scope = body["scope"].as_str().expect("a scope");
    assert!(
        scope.contains("launch/encounter") && scope.contains("patient/Observation.rs"),
        "{scope}"
    );
    assert_eq!(
        vec![String::from("administrative")],
        bases(&records(&smart.store).await)
    );
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_accept_without_an_encounter_narrows_the_offer() {
    let (smart, _fhir) = over_fhir().await;
    let ui = smart.token("ui", "system/interaction").await;
    let (cookie, challenge) = smart.to_challenge_as(&[], ALLOWED).await;
    let back = accepted(
        &smart,
        &ui,
        (&cookie, &challenge),
        &json!({ "patient": "p-1" }),
    )
    .await;
    let body = redeemed(&smart, &back).await;
    assert_eq!(json!("p-1"), body["patient"]);
    assert_eq!(Value::Null, body["encounter"]);
    let scope = body["scope"].as_str().expect("a scope");
    assert!(!scope.contains("launch/encounter"), "{scope}");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_choice_the_request_does_not_allow_is_refused_and_recorded() {
    let (smart, _fhir) = over_fhir().await;
    let ui = smart.token("ui", "system/interaction").await;
    let (_, challenge) = smart.to_challenge_as(&[], ALLOWED).await;
    let accept = route(&challenge, "/accept");
    let refusals = [
        (json!({}), StatusCode::BAD_REQUEST, "invalid_request"),
        (
            json!({ "patient": "p-1", "encounter": "e-9" }),
            StatusCode::FORBIDDEN,
            "access_denied",
        ),
        (
            json!({ "patient": "p-1", "purpose": "TREAT" }),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!({ "patient": "p-1", "scope": "patient/Observation.rs" }),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
    ];
    for (body, status, error) in &refusals {
        let (answered, _, refused) = smart.api(&accept, Some(&ui), Some(body)).await;
        assert_eq!(*status, answered, "{body}: {refused}");
        assert_eq!(json!(error), refused["error"], "{body}");
    }
    assert_eq!(
        refusals.len(),
        recorded(&smart, "interaction-refused").await.len(),
        "each refusal is recorded"
    );
    let (status, _, _) = smart
        .api(
            &accept,
            Some(&ui),
            Some(&json!({ "patient": "p-1", "encounter": "e-1" })),
        )
        .await;
    assert_eq!(StatusCode::OK, status, "the challenge stayed live");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_patient_the_person_cannot_read_is_refused() {
    let (smart, _fhir) = over_fhir().await;
    let ui = smart.token("ui", "system/interaction").await;
    let (_, challenge) = smart.to_challenge_as(&[], "Practitioner/synthetic-2").await;
    let (status, _, refused) = smart
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "patient": "p-1" })),
        )
        .await;
    assert_eq!(StatusCode::FORBIDDEN, status, "{refused}");
    assert_eq!(json!("access_denied"), refused["error"]);
    assert_eq!(1, recorded(&smart, "interaction-refused").await.len());
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_patient_in_context_is_named_as_the_person_may_read_them() {
    let (smart, _fhir) = over_fhir().await;
    let ui = smart.token("ui", "system/interaction").await;
    let (cookie, challenge) = smart.to_challenge_as(&[], ALLOWED).await;
    for (id, details) in [
        (
            "p-1",
            json!({
                "id": "p-1", "name": "Synthetic Patient", "birth_date": "1970-01-01",
                "gender": "other", "identifier": null, "active": true, "merged": false,
                "merged_into": null,
            }),
        ),
        ("p-unknown", Value::Null),
    ] {
        let context = ferrosmart::launch::context::Context {
            patient: Some(id.to_owned()),
            ..ferrosmart::launch::context::Context::default()
        };
        smart
            .store
            .set_launch_context(&cookie, &context)
            .await
            .expect("the context is kept");
        let (status, _, shown) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
        let template = "/interaction/challenges/{challenge}";
        holds_answer(&smart, ("get", template), (status, shown.clone())).await;
        assert_eq!(json!(id), shown["patient"], "{shown}");
        assert_eq!(details, shown["patient_details"], "{shown}");
    }
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_openehr_launch_chooses_its_ehr_and_purpose_through_the_ui() {
    let (smart, _openehr) = over_openehr().await;
    let ui = smart.token("ui", "system/interaction").await;
    let (cookie, challenge) = smart
        .to_challenge_as(&[("prompt", "consent")], "Practitioner/synthetic-1")
        .await;
    let (_, _, shown) = smart.api(&route(&challenge, ""), Some(&ui), None).await;
    assert_eq!(json!(["patient", "purpose"]), shown["needs"]);
    assert_eq!(
        json!(["identifier"]),
        shown["search_by"],
        "an openEHR base without a pairing looks a patient up by subject id alone"
    );
    assert_eq!(json!(true), shown["consent"], "prompt=consent asks it");
    assert_eq!(json!("TREAT"), shown["purposes"][0]["code"]);

    let search = |query: &str| route(&challenge, &format!("/patients?{query}"));
    for query in [
        format!("identifier={SUBJECT}"),
        String::from("name=Synthetic&purpose=TREAT"),
        format!("identifier={SUBJECT}&purpose=UNLISTED"),
    ] {
        let (status, _, refused) = smart.api(&search(&query), Some(&ui), None).await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{query}: {refused}");
    }
    let (status, _, found) = smart
        .api(
            &search(&format!("identifier={SUBJECT}&purpose=TREAT")),
            Some(&ui),
            None,
        )
        .await;
    assert_eq!(StatusCode::OK, status, "{found}");
    assert_eq!(json!(SUBJECT), found["patients"][0]["id"]);
    assert_eq!(
        Value::Null,
        found["patients"][0]
            .get("ehr_id")
            .cloned()
            .unwrap_or(Value::Null)
    );

    let (status, _, refused) = smart
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "patient": SUBJECT, "purpose": "ETREAT" })),
        )
        .await;
    assert_eq!(
        StatusCode::BAD_REQUEST,
        status,
        "the purpose was fixed: {refused}"
    );
    let back = accepted(
        &smart,
        &ui,
        (&cookie, &challenge),
        &json!({ "patient": SUBJECT, "scope": "patient/composition-*.r" }),
    )
    .await;
    let body = redeemed(&smart, &back).await;
    assert_eq!(json!(EHR_ID), body["ehrId"]);
    smart.stop().await;
}
