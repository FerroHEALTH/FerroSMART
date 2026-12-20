// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The launch picker of a `consent` challenge that needs a patient, an
//! encounter or a purpose (`docs/architecture.md` 13.34, The patient,
//! encounter and purpose): the page, each step's form answered with the
//! next step, the reveal and the accept that carries the choices. Every
//! patient here is invented.

use std::collections::BTreeMap;

use laravel::testing::MakesHttpRequests as _;
use wiremock::matchers::{body_json, method, path, query_param};
use wiremock::{Mock, ResponseTemplate};

use crate::support::{CHALLENGE, Console, consent};

const BACK: &str = "https://smart.example.org/interaction/return?verifier=synthetic";

/// An invented identifier, which no page or JSON answer may carry in full.
const IDENTIFIER: &str = "SYNTHETIC-400-118";

/// The invented patient's id, which only a seal carries to the browser.
const PATIENT: &str = "pat-synthetic-1";

/// Another challenge, for which no seal of this one opens.
const ANOTHER: &str = "another-synthetic-challenge-0123456789";

fn patient() -> serde_json::Value {
    serde_json::json!({
        "id": PATIENT,
        "name": "Jordan Sample",
        "birth_date": "1958-03-12",
        "gender": "female",
        "identifier": IDENTIFIER,
    })
}

/// A consent that needs a patient, an encounter and a purpose.
fn picking() -> serde_json::Value {
    let mut document = consent(None);
    document["consent"] = serde_json::json!(false);
    document["needs"] = serde_json::json!(["patient", "encounter", "purpose"]);
    document["purposes"] = serde_json::json!([
        { "code": "TREAT", "display": "Treatment" },
        { "code": "ETREAT", "display": "Emergency treatment" },
    ]);
    document["patients"] = serde_json::json!({ "recent": [patient()], "assigned": [] });
    document["search_by"] = serde_json::json!(["name", "identifier"]);
    document
}

fn patients_route() -> String {
    format!("/interaction/challenges/{CHALLENGE}/patients")
}

fn encounters_route() -> String {
    format!("{}/{PATIENT}/encounters", patients_route())
}

/// The page's own address, which every step's form posts to.
fn page() -> String {
    format!("/interaction?challenge={CHALLENGE}")
}

/// A console whose FerroSMART holds the picking consent.
async fn picking_console() -> Console {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, picking()).await;
    console
}

/// Posts a step's form with `fields` beside the challenge.
async fn post(console: &Console, fields: &[(&str, &str)]) -> laravel::testing::TestResponse {
    let mut form = BTreeMap::from([("challenge", CHALLENGE)]);
    form.extend(fields.iter().copied());
    console
        .app
        .post(page())
        .header("sec-fetch-site", "same-origin")
        .form(form)
        .await
}

/// The patient the picker lists as chosen lately, as the page seals it,
/// with its sealed identifier.
async fn sealed(console: &Console) -> (String, String) {
    let drawn = console.app.get(page()).await;
    let read = |at: &str| -> String {
        drawn
            .assert_inertia()
            .prop(at)
            .and_then(serde_json::Value::as_str)
            .expect("a sealed value")
            .to_owned()
    };
    (
        read("consent.picker.recent.0.sealed"),
        read("consent.picker.recent.0.identifier.sealed"),
    )
}

/// FerroSMART's answer to the encounters of the invented patient.
async fn encounters(console: &Console) {
    Mock::given(method("GET"))
        .and(path(encounters_route()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "encounters": [
                { "id": "enc-synthetic-1", "kind": "Inpatient", "start": "2026-12-18T08:00:00Z", "status": "in-progress" },
            ],
        })))
        .mount(&console.smart)
        .await;
}

#[tokio::test]
async fn a_consent_that_needs_context_draws_the_picker_with_the_patient_sealed() {
    let console = picking_console().await;
    let drawn = console.app.get(page()).await;
    drawn
        .assert_inertia()
        .component("Auth/Consent")
        .equals("consent.asksConsent", false)
        .equals("consent.picker.needsPatient", true)
        .equals("consent.picker.needsEncounter", true)
        .equals("consent.picker.purposes.1.code", "ETREAT")
        .equals("consent.picker.purpose", serde_json::Value::Null)
        .equals("consent.picker.searchBy.0", "name")
        .equals("consent.picker.recent.0.name", "Jordan Sample")
        .equals("consent.picker.recent.0.birthDate", "1958-03-12")
        .equals("consent.picker.recent.0.sex", "female")
        .equals("consent.picker.recent.0.identifier.last", "118")
        .equals("step.name", "patient")
        .equals("step.search", serde_json::Value::Null);
    let text = drawn.text();
    assert!(
        !text.contains(IDENTIFIER),
        "the identifier reached the page in full"
    );
    assert!(!text.contains(PATIENT), "the patient's id reached the page");
}

#[tokio::test]
async fn a_consent_that_needs_nothing_draws_no_picker() {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, consent(None)).await;
    console
        .app
        .get(page())
        .await
        .assert_inertia()
        .equals("consent.picker", serde_json::Value::Null)
        .equals("step.name", "allow")
        .equals("step.patient", serde_json::Value::Null);
}

#[tokio::test]
async fn a_search_passes_its_name_and_purpose_and_answers_the_page_with_the_patients_masked() {
    let console = picking_console().await;
    Mock::given(method("GET"))
        .and(path(patients_route()))
        .and(query_param("name", "Sample"))
        .and(query_param("purpose", "TREAT"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "patients": [patient()] })),
        )
        .expect(1)
        .mount(&console.smart)
        .await;
    let answer = post(
        &console,
        &[
            ("step", "search"),
            ("name", " Sample "),
            ("purpose", "TREAT"),
        ],
    )
    .await;
    answer.assert_ok();
    answer.assert_header("cache-control", "no-store");
    answer
        .assert_inertia()
        .component("Auth/Consent")
        .url(&page())
        .equals("step.name", "patient")
        .equals("step.purpose", "TREAT")
        .equals("step.search.name", "Sample")
        .equals("step.search.found.0.name", "Jordan Sample")
        .equals("step.search.found.0.identifier.last", "118")
        .equals("step.problem", serde_json::Value::Null);
    let text = answer.text();
    assert!(
        !text.contains(IDENTIFIER),
        "the identifier reached the browser in full"
    );
    assert!(!text.contains(PATIENT), "the patient's id reached the page");
}

#[tokio::test]
async fn a_search_before_the_purpose_or_of_nothing_asks_again_without_searching() {
    let console = picking_console().await;
    Mock::given(method("GET"))
        .and(path(patients_route()))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&console.smart)
        .await;
    let cases: [(&[(&str, &str)], &str); 3] = [
        (&[("step", "search"), ("name", "Sample")], "purposeFirst"),
        (
            &[
                ("step", "search"),
                ("name", "Sample"),
                ("purpose", "UNLISTED"),
            ],
            "purposeFirst",
        ),
        (
            &[("step", "search"), ("name", "  "), ("purpose", "TREAT")],
            "emptySearch",
        ),
    ];
    for (fields, problem) in cases {
        post(&console, fields)
            .await
            .assert_inertia()
            .equals("step.name", "patient")
            .equals("step.problem", problem)
            .equals("step.search.found", serde_json::Value::Null);
    }
}

#[tokio::test]
async fn a_refused_search_asks_again_a_lapsed_one_ends_and_a_failed_one_says_so() {
    for (status, error, problem) in [
        (400, "invalid_request", Some("refused")),
        (404, "not_found", None),
        (502, "server_error", Some("unavailable")),
    ] {
        let console = picking_console().await;
        Mock::given(method("GET"))
            .and(path(patients_route()))
            .respond_with(
                ResponseTemplate::new(status).set_body_json(serde_json::json!({ "error": error })),
            )
            .mount(&console.smart)
            .await;
        let answer = post(
            &console,
            &[("step", "search"), ("name", "Sample"), ("purpose", "TREAT")],
        )
        .await;
        match problem {
            Some(problem) => {
                answer
                    .assert_inertia()
                    .equals("step.name", "patient")
                    .equals("step.problem", problem)
                    .equals("step.search.found", serde_json::Value::Null);
            }
            None => {
                answer.assert_inertia().component("Auth/Ended");
            }
        }
    }
}

#[tokio::test]
async fn choosing_a_patient_answers_the_encounter_step_with_their_encounters() {
    let console = picking_console().await;
    encounters(&console).await;
    let (patient, _) = sealed(&console).await;
    let answer = post(
        &console,
        &[
            ("step", "patient"),
            ("patient", &patient),
            ("purpose", "TREAT"),
        ],
    )
    .await;
    answer
        .assert_inertia()
        .url(&page())
        .equals("step.name", "encounter")
        .equals("step.purpose", "TREAT")
        .equals("step.patient.name", "Jordan Sample")
        .equals("step.encounters.0.id", "enc-synthetic-1")
        .equals("step.encounters.0.kind", "Inpatient")
        .equals("step.problem", serde_json::Value::Null);
    assert!(
        !answer.text().contains(PATIENT),
        "the patient's id reached the page"
    );
}

#[tokio::test]
async fn continue_without_a_patient_or_with_a_forged_one_asks_for_a_patient() {
    let console = picking_console().await;
    let cases: [&[(&str, &str)]; 3] = [
        &[("step", "patient"), ("purpose", "TREAT")],
        &[
            ("step", "patient"),
            ("patient", "not-a-seal"),
            ("purpose", "TREAT"),
        ],
        &[
            ("step", "patient"),
            ("patient", PATIENT),
            ("purpose", "TREAT"),
        ],
    ];
    for fields in cases {
        post(&console, fields)
            .await
            .assert_inertia()
            .equals("step.name", "patient")
            .equals("step.problem", "choosePatient");
    }
}

#[tokio::test]
async fn a_patient_sealed_for_another_challenge_is_not_chosen() {
    let console = picking_console().await;
    let (patient, _) = sealed(&console).await;
    let mut document = picking();
    document["patients"] = serde_json::Value::Null;
    Mock::given(method("GET"))
        .and(path(format!("/interaction/challenges/{ANOTHER}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(document))
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post(format!("/interaction?challenge={ANOTHER}"))
        .header("sec-fetch-site", "same-origin")
        .form(BTreeMap::from([
            ("challenge", ANOTHER),
            ("step", "patient"),
            ("patient", patient.as_str()),
            ("purpose", "TREAT"),
        ]))
        .await;
    answer
        .assert_inertia()
        .equals("step.name", "patient")
        .equals("step.problem", "choosePatient");
    assert!(
        !answer.text().contains("Jordan Sample"),
        "a patient sealed for another challenge was drawn"
    );
}

#[tokio::test]
async fn a_patient_chosen_before_the_purpose_asks_for_the_purpose() {
    let console = picking_console().await;
    let (patient, _) = sealed(&console).await;
    post(&console, &[("step", "patient"), ("patient", &patient)])
        .await
        .assert_inertia()
        .equals("step.name", "patient")
        .equals("step.problem", "purposeFirst");
}

#[tokio::test]
async fn an_encounter_list_the_request_does_not_allow_says_so() {
    let console = picking_console().await;
    Mock::given(method("GET"))
        .and(path(encounters_route()))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_json(serde_json::json!({ "error": "invalid_request" })),
        )
        .mount(&console.smart)
        .await;
    let (patient, _) = sealed(&console).await;
    post(
        &console,
        &[
            ("step", "patient"),
            ("patient", &patient),
            ("purpose", "TREAT"),
        ],
    )
    .await
    .assert_inertia()
    .equals("step.name", "encounter")
    .equals("step.problem", "refused")
    .has_count("step.encounters", 0);
}

#[tokio::test]
async fn choosing_an_encounter_answers_the_decision_with_every_choice() {
    let console = picking_console().await;
    let (patient, _) = sealed(&console).await;
    post(
        &console,
        &[
            ("step", "encounter"),
            ("patient", &patient),
            ("purpose", "TREAT"),
            ("encounter", "enc-synthetic-1"),
        ],
    )
    .await
    .assert_inertia()
    .equals("step.name", "allow")
    .equals("step.patient.name", "Jordan Sample")
    .equals("step.encounter", "enc-synthetic-1")
    .equals("step.purpose", "TREAT");
}

#[tokio::test]
async fn going_on_without_an_encounter_answers_the_decision_with_none() {
    let console = picking_console().await;
    let (patient, _) = sealed(&console).await;
    post(
        &console,
        &[
            ("step", "noEncounter"),
            ("patient", &patient),
            ("purpose", "TREAT"),
            ("encounter", "enc-synthetic-1"),
        ],
    )
    .await
    .assert_inertia()
    .equals("step.name", "allow")
    .equals("step.encounter", serde_json::Value::Null)
    .equals("step.patient.name", "Jordan Sample");
}

#[tokio::test]
async fn continue_without_an_encounter_chosen_asks_for_one() {
    let console = picking_console().await;
    encounters(&console).await;
    let (patient, _) = sealed(&console).await;
    post(
        &console,
        &[
            ("step", "encounter"),
            ("patient", &patient),
            ("purpose", "TREAT"),
        ],
    )
    .await
    .assert_inertia()
    .equals("step.name", "encounter")
    .equals("step.problem", "chooseEncounter")
    .equals("step.encounters.0.id", "enc-synthetic-1");
}

#[tokio::test]
async fn the_encounter_of_the_patient_in_context_is_the_first_step() {
    let console = Console::start().await.expect("the console starts");
    let mut document = consent(None);
    document["needs"] = serde_json::json!(["encounter"]);
    document["patient"] = serde_json::json!(PATIENT);
    console.challenge(200, document).await;
    encounters(&console).await;
    console
        .app
        .get(page())
        .await
        .assert_inertia()
        .equals("step.name", "encounter")
        .equals("step.patient", serde_json::Value::Null)
        .equals("step.purpose", serde_json::Value::Null)
        .equals("step.encounters.0.id", "enc-synthetic-1");
}

#[tokio::test]
async fn a_step_on_a_lapsed_challenge_draws_the_ended_page() {
    let console = Console::start().await.expect("the console starts");
    console
        .challenge(404, serde_json::json!({ "error": "not_found" }))
        .await;
    post(&console, &[("step", "search"), ("name", "Sample")])
        .await
        .assert_inertia()
        .component("Auth/Ended");
}

#[tokio::test]
async fn a_reveal_opens_the_identifier_for_its_own_challenge() {
    let console = picking_console().await;
    let (_, identifier) = sealed(&console).await;
    let answer = console
        .app
        .post("/interaction/reveal")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({ "challenge": CHALLENGE, "sealed": identifier }))
        .await;
    answer.assert_ok();
    answer.assert_json_path("value", IDENTIFIER);
}

#[tokio::test]
async fn a_reveal_under_another_challenge_of_a_forged_seal_or_of_a_patient_is_refused() {
    let console = picking_console().await;
    let (patient, identifier) = sealed(&console).await;
    for (challenge, seal) in [
        (ANOTHER, identifier.as_str()),
        (CHALLENGE, "not-a-seal"),
        (CHALLENGE, patient.as_str()),
    ] {
        let answer = console
            .app
            .post("/interaction/reveal")
            .header("sec-fetch-site", "same-origin")
            .json(serde_json::json!({ "challenge": challenge, "sealed": seal }))
            .await;
        answer.assert_status(400);
        answer.assert_json_path("error", "refused");
        let text = answer.text();
        assert!(!text.contains(IDENTIFIER), "a refused reveal showed it");
        assert!(
            !text.contains(PATIENT),
            "a refused reveal showed the patient"
        );
    }
}

#[tokio::test]
async fn allow_carries_the_sealed_patient_the_encounter_and_the_purpose() {
    let console = picking_console().await;
    let (patient, _) = sealed(&console).await;
    Mock::given(method("POST"))
        .and(path(format!("/interaction/challenges/{CHALLENGE}/accept")))
        .and(body_json(serde_json::json!({
            "patient": PATIENT,
            "encounter": "enc-synthetic-1",
            "purpose": "TREAT",
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "redirect_to": BACK })),
        )
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/interaction/consent")
        .header("sec-fetch-site", "same-origin")
        .header("x-inertia", "true")
        .form(BTreeMap::from([
            ("challenge", CHALLENGE),
            ("decision", "accept"),
            ("patient", patient.as_str()),
            ("encounter", "enc-synthetic-1"),
            ("purpose", "TREAT"),
        ]))
        .await;
    answer.assert_header("x-inertia-location", BACK);
}

#[tokio::test]
async fn an_allow_with_a_patient_whose_seal_does_not_open_goes_back_unsent() {
    let console = Console::start().await.expect("the console starts");
    Mock::given(method("POST"))
        .and(path(format!("/interaction/challenges/{CHALLENGE}/accept")))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/interaction/consent")
        .header("sec-fetch-site", "same-origin")
        .form(BTreeMap::from([
            ("challenge", CHALLENGE),
            ("decision", "accept"),
            ("patient", PATIENT),
        ]))
        .await;
    answer.assert_redirect_to(page());
    answer.assert_session_has("notice", "patientRefused");
}

#[tokio::test]
async fn a_patient_the_person_may_not_choose_goes_back_to_the_live_picker() {
    let console = picking_console().await;
    let (patient, _) = sealed(&console).await;
    console
        .decision(
            "accept",
            403,
            serde_json::json!({ "error": "access_denied" }),
        )
        .await;
    let answer = console
        .app
        .post("/interaction/consent")
        .header("sec-fetch-site", "same-origin")
        .form(BTreeMap::from([
            ("challenge", CHALLENGE),
            ("decision", "accept"),
            ("patient", patient.as_str()),
        ]))
        .await;
    answer.assert_redirect_to(page());
    answer.assert_session_has("notice", "patientRefused");
}

#[tokio::test]
async fn an_accept_without_a_needed_patient_goes_back_with_a_notice() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision(
            "accept",
            400,
            serde_json::json!({ "error": "invalid_request" }),
        )
        .await;
    let answer = console
        .app
        .post("/interaction/consent")
        .header("sec-fetch-site", "same-origin")
        .form(BTreeMap::from([
            ("challenge", CHALLENGE),
            ("decision", "accept"),
        ]))
        .await;
    answer.assert_redirect_to(page());
    answer.assert_session_has("notice", "consentRefused");
}

#[tokio::test]
async fn a_403_that_refuses_the_consoles_own_token_draws_the_unavailable_page() {
    let console = picking_console().await;
    let (patient, _) = sealed(&console).await;
    console
        .decision(
            "accept",
            403,
            serde_json::json!({ "error": "insufficient_scope" }),
        )
        .await;
    let answer = console
        .app
        .post("/interaction/consent")
        .header("sec-fetch-site", "same-origin")
        .form(BTreeMap::from([
            ("challenge", CHALLENGE),
            ("decision", "accept"),
            ("patient", patient.as_str()),
        ]))
        .await;
    answer.assert_inertia().component("Auth/Unavailable");
}
