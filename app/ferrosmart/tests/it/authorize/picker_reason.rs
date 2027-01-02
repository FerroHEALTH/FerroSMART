// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! Why a professional opens a patient's record, which an openEHR server such
//! as FerroEHR asks for in its refusal of a look-up (`docs/architecture.md`
//! §13.6 item 4, #1571): the picker asks, the look-up and the look-up-again
//! state the answer in the server's header, and FerroSMART keeps none of it.
//! No specification governs it: our own design.

use super::ehr_picker::SUBJECT;
use super::failed_lookup::Log;
use super::picker_purpose::{Listing, TWO, at_picker, choose, listing_codes, paired_listing};
use super::*;
use crate::interface::{route, send};

/// The reason the person states.
const REASON: &str = "Bewusteloos, één arts";
/// The same as its header carries it.
const ENCODED: &str = "Bewusteloos%2C%20%C3%A9%C3%A9n%20arts";

/// An openEHR server that refuses each look-up without a reason, and keeps
/// what the reason's header carried; with one it is the server behind.
#[derive(Clone, Default)]
struct Asking {
    /// The header's values, `None` where it was absent.
    stated: Arc<std::sync::Mutex<Vec<Option<String>>>>,
}

impl Asking {
    /// What the look-ups stated so far.
    fn stated(&self) -> Vec<Option<String>> {
        self.stated.lock().expect("held").clone()
    }
}

/// The refusal that asks for a reason (RFC 9457, FerroEHR's `refusal`).
fn asks_why() -> ResponseTemplate {
    problem(r#"{"status":403,"title":"Forbidden","refusal":"refused-reason-missing"}"#)
}

/// A `403` problem whose body is `body`.
fn problem(body: &str) -> ResponseTemplate {
    ResponseTemplate::new(403).set_body_raw(body, "application/problem+json")
}

/// Matches a look-up without a reason and keeps what each one stated.
impl wiremock::Match for Asking {
    fn matches(&self, request: &wiremock::Request) -> bool {
        let stated = request
            .headers
            .get("x-access-reason")
            .map(|value| value.to_str().expect("text").to_owned());
        let absent = stated.is_none();
        self.stated.lock().expect("held").push(stated);
        absent
    }
}

/// Makes the openEHR server of `listing` ask each look-up for a reason.
async fn asking(listing: &Listing) -> Asking {
    let asking = Asking::default();
    Mock::given(asking.clone())
        .respond_with(asks_why())
        .with_priority(1)
        .mount(&listing.openehr)
        .await;
    asking
}

/// Searches the patient of `challenge` under `TREAT`, sending `reason` as
/// the header's values, and returns the status and the answer.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn sought(smart: &Smart, challenge: &str, reason: &[&str]) -> (StatusCode, Value) {
    sought_by(
        smart,
        challenge,
        &format!("purpose=TREAT&identifier={SUBJECT}"),
        reason,
    )
    .await
}

/// Searches `challenge` with `query` as [`sought`] does.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn sought_by(
    smart: &Smart,
    challenge: &str,
    query: &str,
    reason: &[&str],
) -> (StatusCode, Value) {
    let ui = smart.token("ui", "system/interaction").await;
    let mut request = Request::get(route(challenge, &format!("/patients?{query}")))
        .header(header::AUTHORIZATION, format!("Bearer {ui}"));
    for reason in reason {
        request = request.header("x-access-reason", *reason);
    }
    let request = request.body(Body::empty()).expect("a request");
    let (status, _, text) = send(&smart.app, request).await;
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// The choice of the patient with what `more` adds.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn choice(more: &Value) -> Value {
    let mut choice = json!({ "patient": SUBJECT, "scope": "patient/composition-*.r" });
    if let (Some(choice), Some(more)) = (choice.as_object_mut(), more.as_object()) {
        choice.extend(more.clone());
    }
    choice
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_look_up_the_server_asks_a_reason_for_runs_again_with_it() {
    let (log, _guard) = Log::start();
    let listing = listing_codes(&TWO).await;
    let asking = asking(&listing).await;
    let smart = &listing.smart;
    let (_, challenge) = at_picker(&listing).await;
    let (status, asked) = sought(smart, &challenge, &[]).await;
    assert_eq!(StatusCode::FORBIDDEN, status, "{asked}");
    assert_eq!(json!("reason_required"), asked["error"], "{asked}");
    let (status, found) = sought(smart, &challenge, &[ENCODED]).await;
    assert_eq!(StatusCode::OK, status, "{found}");
    assert_eq!(vec![SUBJECT], ids(&found["patients"]), "{found}");

    let (status, asked) = choose(smart, &challenge, &choice(&json!({}))).await;
    assert_eq!(StatusCode::FORBIDDEN, status, "{asked}");
    assert_eq!(json!("reason_required"), asked["error"], "{asked}");
    let shown = smart.shown(&challenge).await;
    assert_eq!(Value::Null, shown["patient"], "the challenge stays live");
    let reasoned = choice(&json!({ "reason": REASON }));
    let (status, answer) = choose(smart, &challenge, &reasoned).await;
    assert_eq!(StatusCode::OK, status, "{answer}");
    assert_eq!(
        vec![
            None,
            Some(ENCODED.to_owned()),
            None,
            Some(ENCODED.to_owned())
        ],
        asking.stated(),
        "the look-up and the look-up-again state it as percent-encoded UTF-8"
    );

    let kept = serde_json::to_string(&records(&smart.store).await).expect("JSON");
    let urls = listing.openehr.received_requests().await.expect("kept");
    let urls: String = urls.iter().map(|one| one.url.to_string()).collect();
    for (place, text) in [
        ("a record", &kept),
        ("a log line", &log.text()),
        ("a URL", &urls),
    ] {
        assert!(!text.contains("Bewusteloos"), "the reason is in {place}");
    }
    listing.smart.stop().await;
}

#[tokio::test]
async fn a_look_up_refused_with_any_other_body_stays_a_refusal() {
    let listing = listing_codes(&TWO).await;
    let smart = &listing.smart;
    let (_, challenge) = at_picker(&listing).await;
    let code = r#"{"refusal":"refused-reason-missing"}"#;
    for answer in [
        ResponseTemplate::new(403),
        ResponseTemplate::new(403).set_body_raw(code, "application/json"),
        problem(r#"{"refusal":"refused-no-care-relationship"}"#),
        problem(r#"{"refusal":"Refused-Reason-Missing"}"#),
        problem(r#"{"refusal":"refused-reason-missing "}"#),
        problem(r#"{"refusal":["refused-reason-missing"]}"#),
        problem(r#"{"detail":"refused-reason-missing"}"#),
        problem("refused-reason-missing"),
    ] {
        let shown = format!("{answer:?}");
        Mock::given(matchers::method("GET"))
            .respond_with(answer)
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&listing.openehr)
            .await;
        let (status, refused) = sought(smart, &challenge, &[]).await;
        assert_eq!(StatusCode::FORBIDDEN, status, "{shown}: {refused}");
        assert_eq!(json!("access_denied"), refused["error"], "{shown}");
    }
    listing.smart.stop().await;
}

#[tokio::test]
async fn a_server_that_still_refuses_with_a_reason_refuses_the_person() {
    let listing = listing_codes(&TWO).await;
    Mock::given(matchers::method("GET"))
        .respond_with(asks_why())
        .with_priority(1)
        .mount(&listing.openehr)
        .await;
    let smart = &listing.smart;
    let (_, challenge) = at_picker(&listing).await;
    let (status, refused) = sought(smart, &challenge, &[ENCODED]).await;
    assert_eq!(StatusCode::FORBIDDEN, status, "{refused}");
    assert_eq!(json!("access_denied"), refused["error"], "{refused}");
    listing.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn what_is_no_reason_is_refused_before_the_server_is_asked() {
    let listing = listing_codes(&TWO).await;
    let asking = asking(&listing).await;
    let smart = &listing.smart;
    let (_, challenge) = at_picker(&listing).await;
    let long = "a".repeat(1001);
    for sent in [
        &["%20%20"][..],
        &[""],
        &[long.as_str()],
        &["two words"],
        &["one%0Atwo"],
        &["%FF"],
        &["100%"],
        &["one", "two"],
    ] {
        let (status, refused) = sought(smart, &challenge, sent).await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{sent:?}: {refused}");
        assert_eq!(json!("invalid_request"), refused["error"], "{sent:?}");
    }
    for reason in [" ", long.as_str(), "one\ntwo"] {
        let sent = choice(&json!({ "purpose": "TREAT", "reason": reason }));
        let (status, refused) = choose(smart, &challenge, &sent).await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{reason:?}: {refused}");
        assert_eq!(json!("invalid_request"), refused["error"], "{reason:?}");
        assert!(!refused.to_string().contains("aaa"), "it is not echoed");
    }
    assert!(asking.stated().is_empty(), "nothing was asked");
    let (status, _) = sought(smart, &challenge, &["a".repeat(1000).as_str()]).await;
    assert_eq!(StatusCode::OK, status, "1000 characters are a reason");
    listing.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn at_a_server_that_asks_no_reason_nothing_changes() {
    let listing = listing_codes(&TWO).await;
    let smart = &listing.smart;
    let (_, challenge) = at_picker(&listing).await;
    let (status, found) = sought(smart, &challenge, &[]).await;
    assert_eq!(StatusCode::OK, status, "{found}");
    assert_eq!(vec![SUBJECT], ids(&found["patients"]), "{found}");
    let (status, answer) = choose(smart, &challenge, &choice(&json!({}))).await;
    assert_eq!(StatusCode::OK, status, "{answer}");
    let asked = listing.openehr.received_requests().await.expect("kept");
    assert_eq!(2, asked.len(), "the look-up and the look-up-again");
    for request in &asked {
        assert!(
            !request.headers.contains_key("x-access-reason"),
            "no reason is stated"
        );
    }
    listing.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_server_that_lists_no_purpose_takes_no_reason() {
    let listing = listing_codes(&[]).await;
    let asking = asking(&listing).await;
    let smart = &listing.smart;
    let (_, challenge) = at_picker(&listing).await;
    let query = format!("identifier={SUBJECT}");
    let (status, refused) = sought_by(smart, &challenge, &query, &[ENCODED]).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    let sent = choice(&json!({ "reason": REASON }));
    let (status, refused) = choose(smart, &challenge, &sent).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert!(asking.stated().is_empty(), "nothing was asked");
    let (status, refused) = sought_by(smart, &challenge, &query, &[]).await;
    assert_eq!(StatusCode::FORBIDDEN, status, "{refused}");
    assert_eq!(json!("access_denied"), refused["error"], "{refused}");
    listing.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn at_a_paired_base_the_choice_asks_for_the_reason() {
    let (listing, _fhir) = paired_listing().await;
    let asking = asking(&listing).await;
    let smart = &listing.smart;
    let (_, challenge) = at_picker(&listing).await;
    let query = "purpose=ETREAT&name=Synthetic";
    let (status, refused) = sought_by(smart, &challenge, query, &[ENCODED]).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "a FHIR search: {refused}");
    let (status, found) = sought_by(smart, &challenge, query, &[]).await;
    assert_eq!(StatusCode::OK, status, "{found}");
    let chosen = json!({ "patient": "p-1", "scope": "patient/composition-*.r" });
    let (status, asked) = choose(smart, &challenge, &chosen).await;
    assert_eq!(StatusCode::FORBIDDEN, status, "{asked}");
    assert_eq!(json!("reason_required"), asked["error"], "{asked}");
    let mut reasoned = chosen;
    reasoned["reason"] = json!(REASON);
    let (status, answer) = choose(smart, &challenge, &reasoned).await;
    assert_eq!(StatusCode::OK, status, "{answer}");
    assert_eq!(vec![None, Some(ENCODED.to_owned())], asking.stated());
    listing.smart.stop().await;
}

#[tokio::test]
async fn a_recent_patient_the_server_asks_a_reason_for_is_left_out() {
    let listing = listing_codes(&[("TREAT", "Treatment")]).await;
    let asking = asking(&listing).await;
    let smart = &listing.smart;
    let (cookie, challenge) = at_picker(&listing).await;
    let pending = smart.store.pending(&cookie).await.expect("reads");
    let subject = pending
        .and_then(|pending| pending.subject)
        .expect("someone");
    smart
        .store
        .remember_patient(&subject, &listing.base, SUBJECT)
        .await
        .expect("remembers");
    let shown = smart.shown(&challenge).await;
    assert!(ids(&shown["patients"]["recent"]).is_empty(), "{shown}");
    assert_eq!(vec![None], asking.stated(), "it was looked up once");
    listing.smart.stop().await;
}
