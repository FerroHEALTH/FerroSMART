// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The launch picker of a `consent` challenge that needs a patient, an
//! encounter or a purpose (`docs/architecture.md` 13.34, The patient,
//! encounter and purpose): the page, the searches, the reveal and the
//! accept that carries the choices. Every patient here is invented.

use std::collections::BTreeMap;

use laravel::testing::MakesHttpRequests as _;
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, ResponseTemplate};

use crate::support::{CHALLENGE, Console, consent};

const BACK: &str = "https://smart.example.org/interaction/return?verifier=synthetic";

/// An invented identifier, which no page or JSON answer may carry in full.
const IDENTIFIER: &str = "SYNTHETIC-400-118";

fn patient() -> serde_json::Value {
    serde_json::json!({
        "id": "pat-synthetic-1",
        "name": "Jordan Sample",
        "birth_date": "1958-03-12",
        "gender": "female",
        "identifier": IDENTIFIER,
        "active": true,
        "merged": false,
        "merged_into": null,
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
    document["patients"] = serde_json::json!({ "recent": [patient()], "assigned": [patient()], "assigned_more": true });
    document["search_by"] = serde_json::json!(["name", "identifier"]);
    document["basis"] = serde_json::json!("first-party");
    document
}

fn patients_route() -> String {
    format!("/interaction/challenges/{CHALLENGE}/patients")
}

async fn search(console: &Console) -> laravel::testing::TestResponse {
    console
        .app
        .post("/interaction/patients")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "challenge": CHALLENGE,
            "name": "Sample",
            "purpose": "TREAT",
        }))
        .await
}

#[tokio::test]
async fn a_consent_that_needs_context_draws_the_picker_with_the_identifier_masked() {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, picking()).await;
    let page = console
        .app
        .get(format!("/interaction?challenge={CHALLENGE}"))
        .await;
    page.assert_inertia()
        .component("Auth/Consent")
        .equals("consent.asksConsent", false)
        .equals("consent.basis", "firstParty")
        .equals("consent.picker.needsPatient", true)
        .equals("consent.picker.needsEncounter", true)
        .equals("consent.picker.purposes.1.code", "ETREAT")
        .equals("consent.picker.purpose", serde_json::Value::Null)
        .equals("consent.picker.searchBy.0", "name")
        .equals("consent.picker.recent.0.name", "Jordan Sample")
        .equals("consent.picker.recent.0.birthDate", "1958-03-12")
        .equals("consent.picker.recent.0.sex", "female")
        .equals("consent.picker.recent.0.identifier.last", "118")
        .equals("consent.picker.assignedMore", true);
    assert!(
        !page.text().contains(IDENTIFIER),
        "the identifier reached the page in full"
    );
}

#[tokio::test]
async fn a_consent_that_needs_nothing_draws_no_picker() {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, consent(None)).await;
    let page = console
        .app
        .get(format!("/interaction?challenge={CHALLENGE}"))
        .await;
    page.assert_inertia()
        .equals("consent.picker", serde_json::Value::Null);
}

#[tokio::test]
async fn a_search_passes_its_name_and_purpose_and_answers_the_patients_masked() {
    let console = Console::start().await.expect("the console starts");
    Mock::given(method("GET"))
        .and(path(patients_route()))
        .and(query_param("name", "Sample"))
        .and(query_param("purpose", "TREAT"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "patients": [patient()], "more": true })),
        )
        .mount(&console.smart)
        .await;
    let answer = search(&console).await;
    answer.assert_ok();
    answer.assert_header("cache-control", "no-store");
    answer
        .assert_json_path("patients.0.id", "pat-synthetic-1")
        .assert_json_path("patients.0.identifier.last", "118")
        .assert_json_path("more", true);
    assert!(
        !answer.text().contains(IDENTIFIER),
        "the identifier reached the browser in full"
    );
}

#[tokio::test]
async fn a_refused_search_answers_refused_and_a_lapsed_one_ended() {
    for (status, error, want, word) in [
        (400, "invalid_request", 400, "refused"),
        (403, "access_denied", 403, "denied"),
        (403, "reason_required", 403, "reason"),
        (403, "insufficient_scope", 502, "unavailable"),
        (429, "too_many_lookups", 429, "limited"),
        (404, "not_found", 404, "ended"),
        (502, "server_error", 502, "unavailable"),
    ] {
        let console = Console::start().await.expect("the console starts");
        Mock::given(method("GET"))
            .and(path(patients_route()))
            .respond_with(
                ResponseTemplate::new(status).set_body_json(serde_json::json!({ "error": error })),
            )
            .mount(&console.smart)
            .await;
        let answer = search(&console).await;
        answer.assert_status(want);
        answer.assert_json_path("error", word);
    }
}

#[tokio::test]
async fn the_encounters_of_the_chosen_patient_are_listed() {
    let console = Console::start().await.expect("the console starts");
    Mock::given(method("GET"))
        .and(path(format!("{}/pat-synthetic-1/encounters", patients_route())))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "encounters": [
                { "id": "enc-synthetic-1", "kind": "Inpatient", "start": "2026-12-18T08:00:00Z", "status": "in-progress" },
            ],
            "more": true,
        })))
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/interaction/encounters")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({ "challenge": CHALLENGE, "patient": "pat-synthetic-1" }))
        .await;
    answer.assert_ok();
    answer
        .assert_json_path("encounters.0.id", "enc-synthetic-1")
        .assert_json_path("encounters.0.kind", "Inpatient")
        .assert_json_path("more", true);
}

#[tokio::test]
async fn an_encounter_search_the_request_does_not_ask_is_refused() {
    let console = Console::start().await.expect("the console starts");
    Mock::given(method("GET"))
        .and(path(format!(
            "{}/pat-synthetic-1/encounters",
            patients_route()
        )))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_json(serde_json::json!({ "error": "invalid_request" })),
        )
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/interaction/encounters")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({ "challenge": CHALLENGE, "patient": "pat-synthetic-1" }))
        .await;
    answer.assert_status(400);
    answer.assert_json_path("error", "refused");
}

/// The sealed identifier of the patient a search found.
async fn sealed(console: &Console) -> String {
    Mock::given(method("GET"))
        .and(path(patients_route()))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "patients": [patient()], "more": false })),
        )
        .mount(&console.smart)
        .await;
    let answer = search(console).await;
    let body: serde_json::Value = serde_json::from_str(&answer.text()).expect("a JSON answer");
    body["patients"][0]["identifier"]["sealed"]
        .as_str()
        .expect("a sealed identifier")
        .to_owned()
}

#[tokio::test]
async fn a_reveal_opens_the_identifier_for_its_own_challenge() {
    let console = Console::start().await.expect("the console starts");
    let sealed = sealed(&console).await;
    let answer = console
        .app
        .post("/interaction/reveal")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({ "challenge": CHALLENGE, "sealed": sealed }))
        .await;
    answer.assert_ok();
    answer.assert_json_path("value", IDENTIFIER);
}

#[tokio::test]
async fn a_reveal_under_another_challenge_or_of_a_forged_seal_is_refused() {
    let console = Console::start().await.expect("the console starts");
    let sealed = sealed(&console).await;
    for (challenge, seal) in [
        ("another-synthetic-challenge-0123456789", sealed.as_str()),
        (CHALLENGE, "not-a-seal"),
    ] {
        let answer = console
            .app
            .post("/interaction/reveal")
            .header("sec-fetch-site", "same-origin")
            .json(serde_json::json!({ "challenge": challenge, "sealed": seal }))
            .await;
        answer.assert_status(400);
        assert!(
            !answer.text().contains(IDENTIFIER),
            "a refused reveal showed it"
        );
    }
}

#[tokio::test]
async fn allow_carries_the_patient_encounter_and_purpose_and_no_consent_decision() {
    let console = Console::start().await.expect("the console starts");
    Mock::given(method("POST"))
        .and(path(format!("/interaction/challenges/{CHALLENGE}/accept")))
        .and(body_json(serde_json::json!({
            "patient": "pat-synthetic-1",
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
            ("patient", "pat-synthetic-1"),
            ("encounter", "enc-synthetic-1"),
            ("purpose", "TREAT"),
        ]))
        .await;
    answer.assert_header("x-inertia-location", BACK);
}

#[tokio::test]
async fn a_patient_the_person_may_not_choose_goes_back_to_the_live_picker() {
    let console = Console::start().await.expect("the console starts");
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
            ("patient", "pat-synthetic-2"),
        ]))
        .await;
    answer.assert_redirect_to(format!("/interaction?challenge={CHALLENGE}"));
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
    answer.assert_redirect_to(format!("/interaction?challenge={CHALLENGE}"));
    answer.assert_session_has("notice", "consentRefused");
}

#[tokio::test]
async fn a_403_that_refuses_the_consoles_own_token_draws_the_unavailable_page() {
    let console = Console::start().await.expect("the console starts");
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
            ("patient", "pat-synthetic-1"),
        ]))
        .await;
    answer.assert_inertia().component("Auth/Unavailable");
}

#[tokio::test]
async fn a_patient_in_context_is_named_or_said_to_be_unread() {
    for (details, name) in [
        (
            serde_json::json!({ "id": "pat-1", "name": "Jordan Sample", "birth_date": null, "gender": null, "identifier": null, "active": true, "merged": false, "merged_into": null }),
            serde_json::json!("Jordan Sample"),
        ),
        (serde_json::Value::Null, serde_json::Value::Null),
    ] {
        let console = Console::start().await.expect("the console starts");
        let mut document = consent(None);
        document["patient"] = serde_json::json!("pat-1");
        document["patient_details"] = details.clone();
        console.challenge(200, document).await;
        let page = console
            .app
            .get(format!("/interaction?challenge={CHALLENGE}"))
            .await;
        let shown = page.assert_inertia();
        if details.is_null() {
            shown.equals("consent.inContext.patient", name);
        } else {
            shown.equals("consent.inContext.patient.name", name);
        }
    }
}

#[tokio::test]
async fn a_merged_record_names_the_one_in_use_with_its_identifier_masked() {
    let console = Console::start().await.expect("the console starts");
    let mut merged = patient();
    merged["id"] = serde_json::json!("pat-synthetic-0");
    merged["merged"] = serde_json::json!(true);
    merged["merged_into"] = patient();
    let mut unseen = merged.clone();
    unseen["merged_into"] = serde_json::Value::Null;
    unseen["active"] = serde_json::json!(false);
    Mock::given(method("GET"))
        .and(path(patients_route()))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "patients": [merged, unseen], "more": false })),
        )
        .mount(&console.smart)
        .await;
    let answer = search(&console).await;
    answer.assert_ok();
    answer
        .assert_json_path("patients.0.merged", true)
        .assert_json_path("patients.0.inactive", false)
        .assert_json_path("patients.0.mergedInto.id", "pat-synthetic-1")
        .assert_json_path("patients.0.mergedInto.identifier.last", "118")
        .assert_json_path("patients.1.merged", true)
        .assert_json_path("patients.1.inactive", true)
        .assert_json_path("patients.1.mergedInto", serde_json::Value::Null);
    assert!(
        !answer.text().contains(IDENTIFIER),
        "the identifier reached the page in full"
    );
}

/// The reason a person states, and the same as its header carries it.
const REASON: (&str, &str) = (
    "Bewusteloos, één arts",
    "Bewusteloos%2C%20%C3%A9%C3%A9n%20arts",
);

#[tokio::test]
async fn a_search_passes_its_reason_in_a_header_and_in_no_url() {
    let console = Console::start().await.expect("the console starts");
    Mock::given(method("GET"))
        .and(path(patients_route()))
        .and(header("x-access-reason", REASON.1))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "patients": [patient()], "more": false })),
        )
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/interaction/patients")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "challenge": CHALLENGE,
            "identifier": "ins01",
            "purpose": "TREAT",
            "reason": REASON.0,
        }))
        .await;
    answer.assert_ok();
    answer.assert_json_path("patients.0.id", "pat-synthetic-1");
    assert!(
        !answer.text().contains("Bewusteloos"),
        "the reason came back"
    );
    let asked = console.smart.received_requests().await.expect("kept");
    for request in &asked {
        let url = request.url.as_str();
        assert!(!url.contains("Bewusteloos"), "the reason is in {url}");
    }
}

#[tokio::test]
async fn a_search_without_a_reason_sends_no_such_header() {
    let console = Console::start().await.expect("the console starts");
    Mock::given(method("GET"))
        .and(path(patients_route()))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "patients": [], "more": false })),
        )
        .mount(&console.smart)
        .await;
    search(&console).await.assert_ok();
    let asked = console.smart.received_requests().await.expect("kept");
    assert!(
        asked
            .iter()
            .all(|request| !request.headers.contains_key("x-access-reason")),
        "a reason nobody stated was sent"
    );
}

#[tokio::test]
async fn an_allow_that_needs_a_reason_goes_back_to_ask_it_and_then_carries_it() {
    let console = Console::start().await.expect("the console starts");
    let accept = format!("/interaction/challenges/{CHALLENGE}/accept");
    Mock::given(method("POST"))
        .and(path(accept.clone()))
        .and(body_json(serde_json::json!({
            "patient": "pat-synthetic-1",
            "reason": REASON.0,
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "redirect_to": BACK })),
        )
        .mount(&console.smart)
        .await;
    Mock::given(method("POST"))
        .and(path(accept))
        .and(body_json(
            serde_json::json!({ "patient": "pat-synthetic-1" }),
        ))
        .respond_with(
            ResponseTemplate::new(403)
                .set_body_json(serde_json::json!({ "error": "reason_required" })),
        )
        .mount(&console.smart)
        .await;
    let chosen = BTreeMap::from([
        ("challenge", CHALLENGE),
        ("decision", "accept"),
        ("patient", "pat-synthetic-1"),
    ]);
    let asked = console
        .app
        .post("/interaction/consent")
        .header("sec-fetch-site", "same-origin")
        .form(chosen.clone())
        .await;
    asked.assert_redirect_to(format!("/interaction?challenge={CHALLENGE}"));
    asked.assert_session_has("notice", "reasonRequired");
    let mut reasoned = chosen;
    reasoned.insert("reason", REASON.0);
    let answer = console
        .app
        .post("/interaction/consent")
        .header("sec-fetch-site", "same-origin")
        .header("x-inertia", "true")
        .form(reasoned)
        .await;
    answer.assert_header("x-inertia-location", BACK);
}
