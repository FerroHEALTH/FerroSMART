// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The encounter step of the picker at a FHIR server: after the patient,
//! one of that patient's encounters the person may see, read again as them
//! before it enters the launch context (SMART App Launch 2.2.0, Scopes and
//! Launch Context, Standalone apps, `context-standalone-encounter`).

use super::*;
use crate::interface::route;

/// The scope the app asks for.
const SCOPE: &str = "openid fhirUser launch/patient launch/encounter patient/Observation.rs";
/// The person who may see the patient and the encounter.
pub(super) const ALLOWED: &str = "Practitioner/synthetic-1";

/// A FHIR server that holds the patient `p-1` with the encounters `e-1` and
/// `e-2`, and `e-9` of another patient, all of which only [`ALLOWED`] may
/// see; it keeps the claims of every token it was shown.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) struct Fhir {
    /// The claims of the tokens it was shown.
    pub(super) seen: Arc<std::sync::Mutex<Vec<Value>>>,
}

impl wiremock::Respond for Fhir {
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
        let person = claims.get("fhirUser") == Some(&json!(ALLOWED));
        let scope = claims
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        self.seen.lock().expect("held").push(claims);
        let path = request.url.path();
        let encounter = |id: &str, patient: &str, start: &str| {
            json!({
                "resourceType": "Encounter", "id": id, "status": "finished",
                "class": {"system": "http://terminology.hl7.org/CodeSystem/v3-ActCode", "code": "AMB"},
                "type": [{"text": format!("Visit {id}")}],
                "subject": {"reference": format!("Patient/{patient}")},
                "period": {"start": start}
            })
        };
        let encounters = [
            encounter("e-1", "p-1", "2026-01-02T09:00:00Z"),
            encounter("e-2", "p-1", "2026-03-04T09:00:00Z"),
            encounter("e-9", "p-9", "2026-05-06T09:00:00Z"),
        ];
        if path.contains("/Patient") {
            if !(person && scope == "user/Patient.rs") {
                return ResponseTemplate::new(403);
            }
            let patient = json!({
                "resourceType": "Patient", "id": "p-1",
                "name": [{"given": ["Synthetic"], "family": "Patient"}],
                "birthDate": "1970-01-01", "gender": "other"
            });
            if path.ends_with("/Patient/p-1") {
                return ResponseTemplate::new(200).set_body_json(patient);
            }
            return ResponseTemplate::new(200).set_body_json(json!({
                "resourceType": "Bundle", "type": "searchset", "entry": [{"resource": patient}]
            }));
        }
        if !(person && scope == "user/Encounter.rs") {
            return ResponseTemplate::new(403);
        }
        if let Some(id) = path
            .rsplit('/')
            .next()
            .filter(|_| !path.ends_with("/Encounter"))
        {
            return encounters
                .iter()
                .find(|resource| resource["id"] == json!(id))
                .map_or_else(
                    || ResponseTemplate::new(404),
                    |resource| ResponseTemplate::new(200).set_body_json(resource),
                );
        }
        // NOTE: the server answers the search with the other patient's
        // encounter too, which the picker leaves out.
        let entry: Vec<Value> = encounters
            .iter()
            .map(|resource| json!({ "resource": resource }))
            .collect();
        ResponseTemplate::new(200)
            .set_body_json(json!({ "resourceType": "Bundle", "type": "searchset", "entry": entry }))
    }
}

/// Starts FerroSMART over a FHIR server for a standalone launch with
/// `launch/patient` and `launch/encounter`, runs it to the picker as the
/// person with `fhir_user`, and returns them with the cookie, the challenge
/// and the claims the server sees.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn to_encounter_picker(
    fhir_user: &str,
) -> (
    Smart,
    MockServer,
    (String, String),
    Arc<std::sync::Mutex<Vec<Value>>>,
) {
    let fhir = MockServer::start().await;
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    Mock::given(matchers::method("GET"))
        .respond_with(Fhir {
            seen: Arc::clone(&seen),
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
        ..Over::default()
    })
    .await;
    let picker = to_picker_asking(&smart, &base, SCOPE, "synthetic-person", fhir_user).await;
    (smart, fhir, picker, seen)
}

/// Searches the patient `p-1` on the picker `challenge` and returns the
/// encounters the UI lists for them.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn encounters_of_p1(smart: &Smart, challenge: &str) -> Value {
    let (status, found) = search(smart, challenge, "name=Synthetic").await;
    assert_eq!(StatusCode::OK, status, "{found}");
    let ui = smart.token("ui", "system/interaction").await;
    let (status, _, found) = smart
        .api(
            &route(challenge, "/patients/p-1/encounters"),
            Some(&ui),
            None,
        )
        .await;
    assert_eq!(StatusCode::OK, status, "{found}");
    found
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_standalone_launch_picks_an_encounter_of_the_chosen_patient() {
    let (smart, _fhir, (cookie, challenge), seen) = to_encounter_picker(ALLOWED).await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(json!(["patient", "encounter"]), shown["needs"]);
    // NOTE: docs/architecture.md §13.6 item 3, launch/encounter is a fixed line.
    let fixed = shown["scopes"]
        .as_array()
        .and_then(|scopes| {
            scopes
                .iter()
                .find(|offered| offered["scope"] == json!("launch/encounter"))
        })
        .map(|offered| offered["fixed"].clone());
    assert_eq!(Some(json!(true)), fixed, "{shown}");
    let found = encounters_of_p1(&smart, &challenge).await;
    assert_eq!(
        vec!["e-2", "e-1"],
        ids(&found["encounters"]),
        "the latest encounter first, another patient's never: {found}"
    );
    let back = smart
        .accept(
            (&cookie, &challenge),
            &json!({ "patient": "p-1", "encounter": "e-2", "scope": "patient/Observation.rs" }),
        )
        .await;
    let body = smart.redeem(&back).await;
    // NOTE: SMART App Launch 2.2.0, Launch context arrives with your access_token.
    assert_eq!(json!("p-1"), body["patient"]);
    assert_eq!(json!("e-2"), body["encounter"]);
    let access: Value = jsonwebtoken::dangerous::insecure_decode_claims(
        body["access_token"].as_str().expect("a token"),
    )
    .expect("claims");
    assert_eq!(
        json!("e-2"),
        access["encounter"],
        "the token carries it too"
    );
    assert!(
        body["scope"]
            .as_str()
            .is_some_and(|scope| scope.split(' ').any(|scope| scope == "launch/encounter")),
        "{body}"
    );
    // The patient search, the encounter listing's encounter search, and the
    // accept's patient and encounter reads, each as the person: the listing
    // reads no patient, which the accept reads before it takes the choice.
    let shown = seen.lock().expect("held").clone();
    let scopes: Vec<&str> = shown
        .iter()
        .filter_map(|claims| claims["scope"].as_str())
        .collect();
    assert_eq!(
        vec![
            "user/Patient.rs",
            "user/Encounter.rs",
            "user/Patient.rs",
            "user/Encounter.rs"
        ],
        scopes
    );
    for claims in &shown {
        assert_eq!(access["sub"], claims["sub"], "the person, never a system");
        let jti = claims["jti"].as_str().expect("a jti");
        assert!(smart.store.revoked(jti).await.expect("read"), "revoked");
    }
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_person_may_go_on_without_an_encounter() {
    let (smart, _fhir, (cookie, challenge), _seen) = to_encounter_picker(ALLOWED).await;
    encounters_of_p1(&smart, &challenge).await;
    let back = smart
        .accept(
            (&cookie, &challenge),
            &json!({ "patient": "p-1", "scope": "patient/Observation.rs" }),
        )
        .await;
    let body = smart.redeem(&back).await;
    assert_eq!(json!("p-1"), body["patient"]);
    assert!(body.get("encounter").is_none(), "{body}");
    assert!(
        body["scope"]
            .as_str()
            .is_some_and(|scope| !scope.contains("launch/encounter")),
        "no encounter, no launch/encounter: {body}"
    );
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_encounter_of_another_patient_or_unseen_is_refused() {
    let (smart, _fhir, (_cookie, challenge), _seen) = to_encounter_picker(ALLOWED).await;
    encounters_of_p1(&smart, &challenge).await;
    let ui = smart.token("ui", "system/interaction").await;
    for encounter in ["e-9", "e-404"] {
        let (status, _, refused) = smart
            .api(
                &route(&challenge, "/accept"),
                Some(&ui),
                Some(&json!({ "patient": "p-1", "encounter": encounter, "scope": "patient/Observation.rs" })),
            )
            .await;
        assert!(status.is_client_error(), "{encounter}: {status} {refused}");
    }
    let shown = smart.shown(&challenge).await;
    assert_eq!(Value::Null, shown["patient"], "nothing entered the context");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_encounter_step_is_refused_where_no_encounter_was_asked_for() {
    let (smart, fhir, _seen) = picker_launch().await;
    let base = format!("{}/fhir", fhir.uri());
    let (_cookie, challenge) = to_picker(&smart, &base, "synthetic-person", ALLOWED).await;
    let ui = smart.token("ui", "system/interaction").await;
    let (status, _, refused) = smart
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(
                &json!({ "patient": "p-1", "encounter": "e-2", "scope": "patient/Observation.rs" }),
            ),
        )
        .await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    let (status, _, _) = smart
        .api(
            &route(&challenge, "/patients/p-1/encounters"),
            Some(&ui),
            None,
        )
        .await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "no encounter to list");
    smart.stop().await;
}
