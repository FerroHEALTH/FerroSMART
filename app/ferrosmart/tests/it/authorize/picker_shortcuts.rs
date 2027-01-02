// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The patients the picker offers before a search: the person's recent
//! choices at the base asked and, where the base names a search for them,
//! the patients assigned to them, each read as the person before the UI
//! shows them (`docs/architecture.md` §13.6 item 4).

use super::*;
use crate::interface::route;

/// The patient on the care team of `Practitioner/synthetic-1`.
const ASSIGNED: &str = "p-2";

/// Chooses the patient `p-1` on the picker `(cookie, challenge)` as the UI.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn choose_p1(smart: &Smart, picker: (&str, &str)) {
    let back = smart
        .accept(
            picker,
            &json!({ "patient": "p-1", "scope": "patient/Observation.rs" }),
        )
        .await;
    assert!(
        param(&back, "code").is_some(),
        "the choice is taken: {back}"
    );
}

/// Returns the ids of the patients the picker `challenge` lists under
/// `list`, `recent` or `assigned`.
async fn listed(smart: &Smart, challenge: &str, list: &str) -> Vec<String> {
    let shown = smart.shown(challenge).await;
    ids(shown
        .get("patients")
        .and_then(|patients| patients.get(list))
        .unwrap_or(&Value::Null))
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Returns the queries of the requests `fhir` received at `path`.
async fn asked(fhir: &MockServer, path: &str) -> Vec<String> {
    fhir.received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|request| request.url.path() == path)
        .map(|request| request.url.query().unwrap_or_default().to_owned())
        .collect()
}

#[tokio::test]
async fn the_picker_offers_the_person_s_recent_patients_read_again_as_them() {
    let (smart, fhir, seen) = picker_launch().await;
    let base = format!("{}/fhir", fhir.uri());
    let (cookie, challenge) = to_picker(
        &smart,
        &base,
        "synthetic-person",
        "Practitioner/synthetic-1",
    )
    .await;
    assert!(
        listed(&smart, &challenge, "recent").await.is_empty(),
        "none yet"
    );
    choose_p1(&smart, (&cookie, &challenge)).await;

    let (_, challenge) = to_picker(
        &smart,
        &base,
        "synthetic-person",
        "Practitioner/synthetic-1",
    )
    .await;
    seen.lock().expect("held").clear();
    let shown = smart.shown(&challenge).await;
    assert_eq!(vec!["p-1"], ids(&shown["patients"]["recent"]), "{shown}");
    assert_eq!(
        json!("Synthetic Patient"),
        shown["patients"]["recent"][0]["name"]
    );
    let read = seen.lock().expect("held").clone();
    assert_eq!(1, read.len(), "one search reads the recent patients again");
    assert_eq!(json!("Practitioner/synthetic-1"), read[0]["fhirUser"]);
    assert_eq!(json!("user/Patient.rs"), read[0]["scope"]);
    assert!(
        asked(&fhir, "/fhir/Patient")
            .await
            .iter()
            .any(|query| query.contains("_id=p-1")),
        "by _id"
    );

    let (_, challenge) =
        to_picker(&smart, &base, "another-person", "Practitioner/synthetic-1").await;
    assert!(
        listed(&smart, &challenge, "recent").await.is_empty(),
        "another person's list"
    );
    smart.stop().await;
}

#[tokio::test]
async fn a_recent_patient_the_person_may_no_longer_see_is_not_shown() {
    let (smart, fhir, _) = picker_launch().await;
    let base = format!("{}/fhir", fhir.uri());
    let (cookie, challenge) = to_picker(
        &smart,
        &base,
        "synthetic-person",
        "Practitioner/synthetic-1",
    )
    .await;
    choose_p1(&smart, (&cookie, &challenge)).await;
    let (_, challenge) = to_picker(
        &smart,
        &base,
        "synthetic-person",
        "Practitioner/synthetic-9",
    )
    .await;
    assert!(
        listed(&smart, &challenge, "recent").await.is_empty(),
        "the read again finds none"
    );
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_recent_list_keeps_a_choice_for_the_retention_and_the_person_forgets_it() {
    let (smart, fhir, _) = picker_launch().await;
    let base = format!("{}/fhir", fhir.uri());
    let (cookie, challenge) = to_picker(
        &smart,
        &base,
        "synthetic-person",
        "Practitioner/synthetic-1",
    )
    .await;
    let subject = smart
        .store
        .pending(&cookie)
        .await
        .expect("reads")
        .and_then(|pending| pending.subject)
        .expect("signed in");
    choose_p1(&smart, (&cookie, &challenge)).await;
    let day = std::time::Duration::from_hours(24);
    assert_eq!(
        vec![String::from("p-1")],
        smart
            .store
            .recent_patients(&subject, &base, day)
            .await
            .expect("reads")
    );
    smart.store.sweep_recent(day).await.expect("sweeps");
    assert_eq!(
        1,
        smart.store.recent_count(&subject).await.expect("counts"),
        "kept within it"
    );
    smart
        .store
        .sweep_recent(std::time::Duration::ZERO)
        .await
        .expect("sweeps");
    assert_eq!(
        0,
        smart.store.recent_count(&subject).await.expect("counts"),
        "gone past it"
    );

    let (cookie, challenge) = to_picker(
        &smart,
        &base,
        "synthetic-person",
        "Practitioner/synthetic-1",
    )
    .await;
    choose_p1(&smart, (&cookie, &challenge)).await;
    let challenge = interaction_manage::to_manage(&smart).await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(json!(1), shown["recent_patients"], "keeps one: {shown}");
    let ui = smart.token("ui", "system/interaction").await;
    let (status, _, after) = smart
        .api(&route(&challenge, "/forget"), Some(&ui), Some(&json!({})))
        .await;
    assert_eq!(StatusCode::OK, status, "{after}");
    assert_eq!(json!(0), after["recent_patients"]);
    assert_eq!(0, smart.store.recent_count(&subject).await.expect("counts"));
    let happened = events(&records(&smart.store).await);
    assert!(
        happened.contains(&String::from("recent-patients-forgotten")),
        "{happened:?}"
    );
    smart.stop().await;
}

/// A FHIR server's care-team search: the care team of
/// `Practitioner/synthetic-1` with its patient [`ASSIGNED`] included, for a
/// token of the care-team scope alone.
struct CareTeams;

impl wiremock::Respond for CareTeams {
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
        let pairs: Vec<(String, String)> = request.url.query_pairs().into_owned().collect();
        let asks =
            |name: &str, value: &str| pairs.iter().any(|(key, text)| key == name && text == value);
        let entry = if claims.get("scope") == Some(&json!("user/CareTeam.rs user/Patient.rs"))
            && asks("participant", "Practitioner/synthetic-1")
            && asks("status", "active")
            && asks("_include", "CareTeam:patient")
        {
            vec![
                json!({"resource": {"resourceType": "CareTeam", "id": "t-1",
                    "subject": {"reference": format!("Patient/{ASSIGNED}")}},
                    "search": {"mode": "match"}}),
                json!({"resource": {"resourceType": "Patient", "id": ASSIGNED,
                    "name": [{"given": ["Assigned"], "family": "Patient"}]},
                    "search": {"mode": "include"}}),
            ]
        } else {
            Vec::new()
        };
        ResponseTemplate::new(200)
            .set_body_json(json!({"resourceType": "Bundle", "type": "searchset", "entry": entry}))
    }
}

#[tokio::test]
async fn the_picker_lists_the_patients_of_the_person_s_care_teams() {
    let fhir = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/fhir/CareTeam"))
        .respond_with(CareTeams)
        .with_priority(1)
        .mount(&fhir)
        .await;
    let base = format!("{}/fhir", fhir.uri());
    let resource = format!("[[ferrosmart.resource]]\nbase = {base:?}\nassigned = \"care_team\"\n");
    let smart = Smart::serving(Over {
        ceiling: "[\"openid\", \"fhirUser\", \"launch/patient\", \"patient/Observation.rs\"]",
        role: "[\"patient/Observation.rs\"]",
        resource: &resource,
        aud: &base,
        ..Over::default()
    })
    .await;
    let (_, challenge) = to_picker(
        &smart,
        &base,
        "synthetic-person",
        "Practitioner/synthetic-1",
    )
    .await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(
        vec![ASSIGNED],
        ids(&shown["patients"]["assigned"]),
        "{shown}"
    );
    assert_eq!(
        json!("Assigned Patient"),
        shown["patients"]["assigned"][0]["name"]
    );
    let (_, challenge) =
        to_picker(&smart, &base, "another-person", "Practitioner/synthetic-9").await;
    assert!(
        listed(&smart, &challenge, "assigned").await.is_empty(),
        "on no care team"
    );
    let searched = asked(&fhir, "/fhir/CareTeam").await.len();
    let (_, challenge) = to_picker(&smart, &base, "a-relative", "RelatedPerson/synthetic-1").await;
    assert_eq!(
        Vec::<String>::new(),
        listed(&smart, &challenge, "assigned").await
    );
    assert_eq!(
        searched,
        asked(&fhir, "/fhir/CareTeam").await.len(),
        "a fhirUser that names no Practitioner or PractitionerRole is searched for no care team"
    );
    smart.stop().await;
}

#[test]
fn an_assigned_search_is_for_a_fhir_base() {
    let keys = Keys::new();
    let text = "[ferrosmart]\nissuer = \"https://smart.example.org\"\n\
         [[ferrosmart.resource]]\nbase = \"https://ehr.example.org/openehr\"\nkind = \"openehr\"\n\
         assigned = \"encounter\"\n";
    assert!(matches!(
        config(text, &keys).resolve(),
        Err(ferrosmart::config::error::Error::Resource { .. })
    ));
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_openehr_picker_offers_the_recent_ehrs_looked_up_again_as_the_person() {
    use super::ehr_picker::{EHR_ID, SCOPE, SUBJECT, ehr_launch, lookups};
    let (smart, base, _seen, _openehr) = ehr_launch().await;
    let practitioner = "Practitioner/synthetic-1";
    let (cookie, challenge) =
        to_picker_asking(&smart, &base, SCOPE, "synthetic-person", practitioner).await;
    assert!(
        listed(&smart, &challenge, "recent").await.is_empty(),
        "none yet"
    );
    let (status, found) = search(&smart, &challenge, &format!("identifier={SUBJECT}")).await;
    assert_eq!(StatusCode::OK, status, "{found}");
    let back = smart
        .accept(
            (&cookie, &challenge),
            &json!({ "patient": SUBJECT, "scope": "patient/composition-*.r" }),
        )
        .await;
    assert!(
        param(&back, "code").is_some(),
        "the choice is taken: {back}"
    );

    let (_, challenge) =
        to_picker_asking(&smart, &base, SCOPE, "synthetic-person", practitioner).await;
    let before = lookups(&records(&smart.store).await).len();
    let shown = smart.shown(&challenge).await;
    assert_eq!(vec![SUBJECT], ids(&shown["patients"]["recent"]), "{shown}");
    assert!(
        shown["patients"]["recent"][0]
            .get("time_created")
            .is_some_and(|created| !created.is_null()),
        "the EHR {EHR_ID} was looked up: {shown}"
    );
    assert_eq!(
        before + 1,
        lookups(&records(&smart.store).await).len(),
        "looked up again as the person, with its access record"
    );
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_recent_ehr_the_server_refuses_is_left_out_and_the_others_stay() {
    use super::ehr_picker::{SCOPE, SUBJECT, ehr_launch};
    let (smart, base, _seen, openehr) = ehr_launch().await;
    Mock::given(matchers::method("GET"))
        .and(matchers::query_param("subject_id", "ins02"))
        .respond_with(ResponseTemplate::new(403))
        .with_priority(1)
        .mount(&openehr)
        .await;
    let practitioner = "Practitioner/synthetic-1";
    let (cookie, challenge) =
        to_picker_asking(&smart, &base, SCOPE, "synthetic-person", practitioner).await;
    let subject = smart
        .store
        .pending(&cookie)
        .await
        .expect("reads")
        .and_then(|pending| pending.subject)
        .expect("signed in");
    for chosen in [SUBJECT, "ins02"] {
        smart
            .store
            .remember_patient(&subject, &base, chosen)
            .await
            .expect("remembers");
    }
    let shown = smart.shown(&challenge).await;
    assert_eq!(vec![SUBJECT], ids(&shown["patients"]["recent"]), "{shown}");
    smart.stop().await;
}
