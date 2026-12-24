// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The picker shows an inactive or merged patient as what they are
//! (`docs/architecture.md` §13.6 item 4, #1474): FHIR R4 `Patient.active`,
//! and a `Patient.link` of type `replaced-by`, whose record "must no longer be
//! used". Every patient here is invented.

use super::interaction::recorded;
use super::interaction_context::holds_answer;
use super::*;
use crate::interface::route;

/// The scope the app asks for.
const LAUNCH: &str = "openid fhirUser launch/patient patient/Observation.rs";

/// A FHIR server whose search by name finds every record of [`records`] but
/// the last two, and whose search by `_id` finds those asked for.
struct Records;

/// The records: one that says nothing of its use, an inactive one, one
/// merged twice, and one merged into a record the person may not read.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn records() -> Vec<Value> {
    let record = |id: &str, name: &str, more: Value| {
        let mut record = json!({
            "resourceType": "Patient", "id": id, "name": [{ "text": name }]
        });
        if let (Some(record), Value::Object(more)) = (record.as_object_mut(), more) {
            record.extend(more);
        }
        record
    };
    let into = |id: &str| {
        json!({ "link": [
            { "type": "seealso", "other": { "reference": "Patient/elsewhere" } },
            { "type": "replaced-by", "other": { "reference": format!("Patient/{id}") } }
        ]})
    };
    vec![
        record("plain", "Jordan Sample", json!({})),
        record("inactive", "Robin Sample", json!({ "active": false })),
        record("merged", "Alex Sample", into("between")),
        record("stray", "Kim Sample", into("hidden")),
        record("between", "Alex Sample", into("current")),
        record("current", "Alex Sampleton", json!({ "active": true })),
    ]
}

impl wiremock::Respond for Records {
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
        let records = records();
        let is = |record: &Value, id: &str| record.get("id").and_then(Value::as_str) == Some(id);
        if let Some(id) = request.url.path().strip_prefix("/fhir/Patient/") {
            let read = records.iter().find(|record| is(record, id));
            return read.map_or_else(
                || ResponseTemplate::new(404),
                |record| ResponseTemplate::new(200).set_body_json(record),
            );
        }
        let ids = request
            .url
            .query_pairs()
            .find(|(name, _)| name == "_id")
            .map(|(_, ids)| ids.into_owned());
        let entry: Vec<_> = records
            .iter()
            .enumerate()
            .filter(|(at, record)| match &ids {
                Some(ids) => ids.split(',').any(|id| is(record, id)),
                None => *at < 4,
            })
            .map(|(_, record)| json!({ "resource": record }))
            .collect();
        ResponseTemplate::new(200)
            .set_body_json(json!({ "resourceType": "Bundle", "type": "searchset", "entry": entry }))
    }
}

/// Starts FerroSMART over [`Records`] and runs a launch to the picker,
/// returning the server, the FHIR server, the cookie and the challenge.
async fn picking() -> (Smart, MockServer, String, String) {
    let fhir = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .respond_with(Records)
        .mount(&fhir)
        .await;
    let base = format!("{}/fhir", fhir.uri());
    let resource = format!("[[ferrosmart.resource]]\nbase = {base:?}\n");
    let smart = Smart::serving(Over {
        ceiling: "[\"openid\", \"fhirUser\", \"launch/patient\", \"patient/Observation.rs\"]",
        role: "[\"patient/Observation.rs\"]",
        resource: &resource,
        aud: &base,
        scope: LAUNCH,
        ..Over::default()
    })
    .await;
    let (cookie, challenge) = smart.to_challenge_as(&[], "Practitioner/synthetic-1").await;
    (smart, fhir, cookie, challenge)
}

/// Searches by name on `challenge` and returns the patients by their id.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn found(smart: &Smart, challenge: &str) -> std::collections::BTreeMap<String, Value> {
    let ui = smart.token("ui", "system/interaction").await;
    let path = route(challenge, "/patients?name=Sample");
    let (status, _, answer) = smart.api(&path, Some(&ui), None).await;
    assert_eq!(StatusCode::OK, status, "{answer}");
    let template = "/interaction/challenges/{challenge}/patients";
    holds_answer(smart, ("get", template), (status, answer.clone())).await;
    let patients = answer.get("patients").and_then(Value::as_array);
    patients
        .expect("the patients")
        .iter()
        .map(|patient| {
            let id = patient.get("id").and_then(Value::as_str).expect("an id");
            (id.to_owned(), patient.clone())
        })
        .collect()
}

#[tokio::test]
async fn a_search_says_which_records_are_inactive_or_merged_and_into_what() {
    let (smart, _fhir, _, challenge) = picking().await;
    let found = found(&smart, &challenge).await;
    assert_eq!(4, found.len(), "none is left out: {found:?}");
    let state = |id: &str| (&found[id]["active"], &found[id]["merged"]);
    assert_eq!((&json!(true), &json!(false)), state("plain"));
    assert_eq!((&json!(false), &json!(false)), state("inactive"));
    assert_eq!((&json!(true), &json!(true)), state("merged"));
    assert_eq!((&json!(true), &json!(true)), state("stray"));
    let into = &found["merged"]["merged_into"];
    assert_eq!(json!("current"), into["id"], "the end of both merges");
    assert_eq!(json!("Alex Sampleton"), into["name"]);
    assert_eq!(json!(false), into["merged"]);
    for id in ["plain", "inactive", "stray"] {
        assert_eq!(Value::Null, found[id]["merged_into"], "{id}");
    }
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_merged_record_is_no_choice_and_the_one_in_use_is() {
    let (smart, _fhir, cookie, challenge) = picking().await;
    let ui = smart.token("ui", "system/interaction").await;
    for merged in ["merged", "stray"] {
        let (status, _, refused) = smart
            .api(
                &route(&challenge, "/accept"),
                Some(&ui),
                Some(&json!({ "patient": merged })),
            )
            .await;
        assert_eq!(StatusCode::FORBIDDEN, status, "{merged}: {refused}");
        assert_eq!(json!("access_denied"), refused["error"]);
    }
    assert_eq!(2, recorded(&smart, "interaction-refused").await.len());
    let accepted = json!({ "patient": "current", "scope": "patient/Observation.rs" });
    let back = smart.accept((&cookie, &challenge), &accepted).await;
    assert!(param(&back, "code").is_some(), "{back}");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_inactive_record_is_named_so_and_may_be_chosen() {
    let (smart, _fhir, cookie, challenge) = picking().await;
    let accepted = json!({ "patient": "inactive", "scope": "patient/Observation.rs" });
    let back = smart.accept((&cookie, &challenge), &accepted).await;
    assert!(param(&back, "code").is_some(), "{back}");
    smart.stop().await;
}
