// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The roles and the purpose of use of a professional's patient picker
//! lookup at an openEHR resource server (`docs/architecture.md` §13.6 item
//! 4, #716): the token carries the person's `roles`, the lookup and the
//! look-up-again declare the purpose the person chose in the server's
//! header, and a patient's own lookup declares none. No specification
//! governs a picker's purpose: our own design.

use super::ehr_picker::{EHR_ID, NAMESPACE, OpenEhr, lookups};
use super::*;
use crate::interface::route;

/// The scope the app asks for at the openEHR server.
const SCOPE: &str = "openid fhirUser launch/patient patient/composition-*.r";
/// The subject id of the EHR the openEHR server holds.
const SUBJECT: &str = "ins01";
/// The code system of the purposes.
const SYSTEM: &str = "http://terminology.hl7.org/CodeSystem/v3-ActReason";

/// An openEHR server that answers as [`OpenEhr`] and keeps the value of
/// the purpose header of every request.
pub(super) struct Declaring {
    /// The server behind.
    pub(super) inner: OpenEhr,
    /// The header read.
    pub(super) header: &'static str,
    /// The values it carried, `None` where it was absent.
    pub(super) purposes: Arc<std::sync::Mutex<Vec<Option<String>>>>,
}

impl wiremock::Respond for Declaring {
    fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
        let purpose = request
            .headers
            .get(self.header)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        self.purposes.lock().expect("held").push(purpose);
        self.inner.respond(request)
    }
}

/// FerroSMART over an openEHR server that lists purposes, with what the
/// server saw.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) struct Listing {
    /// FerroSMART.
    pub(super) smart: Smart,
    /// The openEHR base.
    pub(super) base: String,
    /// The claims of the tokens the server was shown.
    seen: Arc<std::sync::Mutex<Vec<Value>>>,
    /// The purpose header of each request.
    purposes: Arc<std::sync::Mutex<Vec<Option<String>>>>,
    /// The server, kept for the case's length.
    pub(super) openehr: MockServer,
}

/// Returns the `[[ferrosmart.resource.purpose]]` tables of `codes`.
pub(super) fn tables(codes: &[(&str, &str)]) -> String {
    codes
        .iter()
        .map(|(code, display)| {
            format!(
                "[[ferrosmart.resource.purpose]]\ncode = {code:?}\nsystem = {SYSTEM:?}\n\
                 display = {display:?}\n"
            )
        })
        .collect::<Vec<_>>()
        .concat()
}

/// Starts an openEHR server holding the EHR of `subject`, and FerroSMART
/// over it with the resource tables `resource` makes of its base, whose
/// purposes go in `header`.
async fn listing(
    (subject, header): (&'static str, &'static str),
    resource: impl Fn(&str) -> String,
) -> Listing {
    let openehr = MockServer::start().await;
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let purposes = Arc::new(std::sync::Mutex::new(Vec::new()));
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/openehr/v1/ehr"))
        .respond_with(Declaring {
            inner: OpenEhr {
                subject,
                seen: Arc::clone(&seen),
            },
            header,
            purposes: Arc::clone(&purposes),
        })
        .mount(&openehr)
        .await;
    let base = format!("{}/openehr/v1", openehr.uri());
    let resource = resource(&base);
    let smart = Smart::serving(Over {
        ceiling: "[\"openid\", \"fhirUser\", \"launch/patient\", \"patient/composition-*.r\"]",
        role: "[\"patient/composition-*.r\"]",
        resource: &resource,
        aud: &base,
        ..Over::default()
    })
    .await;
    Listing {
        smart,
        base,
        seen,
        purposes,
        openehr,
    }
}

/// Starts FerroSMART over an openEHR base that lists `codes` in the
/// default header.
pub(super) async fn listing_codes(codes: &[(&str, &str)]) -> Listing {
    let purposes = tables(codes);
    listing((SUBJECT, "x-purpose-of-use"), move |base| {
        format!(
            "[[ferrosmart.resource]]\nbase = {base:?}\nkind = \"openehr\"\n\
             subject_namespace = {NAMESPACE:?}\n{purposes}"
        )
    })
    .await
}

/// The two purposes of most cases.
pub(super) const TWO: [(&str, &str); 2] =
    [("TREAT", "Treatment"), ("ETREAT", "Emergency treatment")];

/// Runs the launch to the picker as the clinician and returns the cookie
/// and the challenge.
pub(super) async fn at_picker(listing: &Listing) -> (String, String) {
    to_picker_asking(
        &listing.smart,
        &listing.base,
        SCOPE,
        "synthetic-person",
        "Practitioner/synthetic-1",
    )
    .await
}

/// Accepts the choice `choice` on the picker `challenge` as the UI and
/// returns the status and the answer.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) async fn choose(smart: &Smart, challenge: &str, choice: &Value) -> (StatusCode, Value) {
    let ui = smart.token("ui", "system/interaction").await;
    let (status, _, answer) = smart
        .api(&route(challenge, "/accept"), Some(&ui), Some(choice))
        .await;
    (status, answer)
}

/// Returns the purpose codes the access records of the EHR lookups in
/// `stored` name in `purposeOfEvent`, with their systems.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn purposes_of_event(stored: &[Value]) -> Vec<Vec<(String, String)>> {
    lookups(stored)
        .into_iter()
        .map(|record| {
            record
                .get("purposeOfEvent")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|concept| concept.get("coding").and_then(Value::as_array))
                .flatten()
                .map(|coding| {
                    let text = |name: &str| {
                        coding
                            .get(name)
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned()
                    };
                    (text("system"), text("code"))
                })
                .collect()
        })
        .collect()
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_professionals_lookup_carries_their_roles_and_the_purpose_they_chose() {
    let listing = listing_codes(&TWO).await;
    let smart = &listing.smart;
    let (cookie, challenge) = at_picker(&listing).await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(
        json!([
            { "code": "TREAT", "display": "Treatment" },
            { "code": "ETREAT", "display": "Emergency treatment" }
        ]),
        shown["purposes"],
        "{shown}"
    );
    assert_eq!(Value::Null, shown["purpose"], "none chosen for the person");
    let (status, found) = search(
        smart,
        &challenge,
        &format!("purpose=TREAT&identifier={SUBJECT}"),
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{found}");
    assert_eq!(vec![SUBJECT], ids(&found["patients"]), "{found}");
    let shown = smart.shown(&challenge).await;
    assert_eq!(json!("TREAT"), shown["purpose"], "the purpose is kept");
    let pending = smart
        .store
        .pending(&cookie)
        .await
        .expect("read")
        .expect("pending");
    assert_eq!(Some("TREAT"), pending.purpose_of_use.as_deref());
    let (status, answer) = choose(
        smart,
        &challenge,
        &json!({ "patient": SUBJECT, "scope": "patient/composition-*.r" }),
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{answer}");

    assert_eq!(
        vec![Some(String::from("TREAT")); 2],
        *listing.purposes.lock().expect("held"),
        "the lookup and the look-up-again declare the chosen purpose"
    );
    let shown = listing.seen.lock().expect("held").clone();
    assert_eq!(2, shown.len());
    for claims in &shown {
        assert_eq!(json!(["clinician"]), claims["roles"], "{claims}");
        assert!(claims.get("purpose_of_use").is_none(), "no claim: {claims}");
    }
    // NOTE: Regulation (EU) 2025/327 Annex II 3.2 and BALP purposeOfEvent, each
    // lookup's access record names the purpose with its system.
    let stored = records(&smart.store).await;
    assert_eq!(
        vec![vec![(String::from(SYSTEM), String::from("TREAT"))]; 2],
        purposes_of_event(&stored),
        "{stored:?}"
    );
    assert!(
        serde_json::to_string(&stored)
            .expect("JSON")
            .contains(EHR_ID),
        "the EHR reached"
    );
    listing.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_purpose_cannot_change_between_the_lookup_and_the_look_up_again() {
    let listing = listing_codes(&TWO).await;
    let smart = &listing.smart;
    let (cookie, challenge) = at_picker(&listing).await;
    let (status, found) = search(
        smart,
        &challenge,
        &format!("purpose=TREAT&identifier={SUBJECT}"),
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{found}");
    let (status, answer) = choose(
        smart,
        &challenge,
        &json!({ "patient": SUBJECT, "purpose": "ETREAT", "scope": "patient/composition-*.r" }),
    )
    .await;
    assert_eq!(
        StatusCode::BAD_REQUEST,
        status,
        "another purpose is refused: {answer}"
    );
    let (status, found) = search(
        smart,
        &challenge,
        &format!("purpose=ETREAT&identifier={SUBJECT}"),
    )
    .await;
    assert_eq!(
        StatusCode::BAD_REQUEST,
        status,
        "and so is a search under it: {found}"
    );
    assert_eq!(
        vec![Some(String::from("TREAT"))],
        *listing.purposes.lock().expect("held"),
        "nothing was asked under another purpose"
    );
    let pending = smart
        .store
        .pending(&cookie)
        .await
        .expect("read")
        .expect("pending");
    assert_eq!(Some("TREAT"), pending.purpose_of_use.as_deref());
    assert!(pending.launch_context.is_none(), "no EHR entered");
    listing.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_lookup_without_a_listed_purpose_is_refused_when_several_are_listed() {
    let listing = listing_codes(&TWO).await;
    let smart = &listing.smart;
    let (cookie, challenge) = at_picker(&listing).await;
    for query in [
        format!("identifier={SUBJECT}"),
        format!("purpose=HMARKT&identifier={SUBJECT}"),
    ] {
        let (status, found) = search(smart, &challenge, &query).await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{query}: {found}");
    }
    let (status, answer) = choose(
        smart,
        &challenge,
        &json!({ "patient": SUBJECT, "scope": "patient/composition-*.r" }),
    )
    .await;
    assert_eq!(
        StatusCode::BAD_REQUEST,
        status,
        "a choice with no purpose: {answer}"
    );
    assert!(
        listing.purposes.lock().expect("held").is_empty(),
        "nothing was asked"
    );
    let pending = smart
        .store
        .pending(&cookie)
        .await
        .expect("read")
        .expect("pending");
    assert_eq!(None, pending.purpose_of_use, "nothing kept");
    listing.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn one_listed_purpose_is_chosen_for_the_person_in_the_header_the_base_names() {
    let purposes = tables(&[("TREAT", "Treatment")]);
    let listing = listing((SUBJECT, "x-pou"), move |base| {
        format!(
            "[[ferrosmart.resource]]\nbase = {base:?}\nkind = \"openehr\"\n\
             subject_namespace = {NAMESPACE:?}\npurpose_header = \"X-PoU\"\n{purposes}"
        )
    })
    .await;
    let smart = &listing.smart;
    let (_, challenge) = at_picker(&listing).await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(
        json!([{ "code": "TREAT", "display": "Treatment" }]),
        shown["purposes"],
        "{shown}"
    );
    let (status, found) = search(smart, &challenge, &format!("identifier={SUBJECT}")).await;
    assert_eq!(StatusCode::OK, status, "{found}");
    assert_eq!(
        vec![Some(String::from("TREAT"))],
        *listing.purposes.lock().expect("held")
    );
    listing.smart.stop().await;
}

#[tokio::test]
async fn a_base_without_purposes_declares_none() {
    let listing = listing_codes(&[]).await;
    let smart = &listing.smart;
    let (_, challenge) = at_picker(&listing).await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(json!([]), shown["purposes"], "{shown}");
    let (status, found) = search(
        smart,
        &challenge,
        &format!("purpose=TREAT&identifier={SUBJECT}"),
    )
    .await;
    assert_eq!(
        StatusCode::BAD_REQUEST,
        status,
        "a purpose the server does not list: {found}"
    );
    let (status, found) = search(smart, &challenge, &format!("identifier={SUBJECT}")).await;
    assert_eq!(StatusCode::OK, status, "{found}");
    assert_eq!(vec![None], *listing.purposes.lock().expect("held"));
    let stored = records(&smart.store).await;
    assert_eq!(
        vec![Vec::<(String, String)>::new()],
        purposes_of_event(&stored)
    );
    listing.smart.stop().await;
}

/// Starts a platform whose openEHR base, paired with its FHIR server, lists
/// [`TWO`]; returns it with the FHIR server.
pub(super) async fn paired_listing() -> (Listing, MockServer) {
    let fhir = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .respond_with(Fhir {
            seen: Arc::new(std::sync::Mutex::new(Vec::new())),
        })
        .mount(&fhir)
        .await;
    let fhir_base = format!("{}/fhir", fhir.uri());
    let purposes = tables(&TWO);
    let listing = listing(("MRN-1", "x-purpose-of-use"), move |base| {
        format!(
            "[[ferrosmart.resource]]\nbase = {fhir_base:?}\n\
             [[ferrosmart.resource]]\nbase = {base:?}\nkind = \"openehr\"\n\
             subject_namespace = {NAMESPACE:?}\nfhir_base = {fhir_base:?}\n\
             subject_system = \"urn:example:mrn\"\n{purposes}"
        )
    })
    .await;
    (listing, fhir)
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn at_a_paired_base_the_professional_chooses_the_purpose_with_the_patient() {
    let (listing, _fhir) = paired_listing().await;
    let smart = &listing.smart;
    let (_, challenge) = at_picker(&listing).await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(
        json!("ETREAT"),
        shown["purposes"][1]["code"],
        "the purposes are listed: {shown}"
    );
    let (status, answer) = choose(
        smart,
        &challenge,
        &json!({ "patient": "p-1", "scope": "patient/composition-*.r" }),
    )
    .await;
    assert_eq!(
        StatusCode::BAD_REQUEST,
        status,
        "no purpose chosen: {answer}"
    );
    // NOTE: docs/architecture.md §13.34, at a base that lists several purposes the
    // search declares the one chosen, and a search without one is refused.
    let (status, found) = search(smart, &challenge, "name=Synthetic").await;
    assert_eq!(
        StatusCode::BAD_REQUEST,
        status,
        "no purpose chosen: {found}"
    );
    let (status, found) = search(smart, &challenge, "purpose=ETREAT&name=Synthetic").await;
    assert_eq!(StatusCode::OK, status, "{found}");
    let (status, answer) = choose(
        smart,
        &challenge,
        &json!({ "patient": "p-1", "purpose": "ETREAT", "scope": "patient/composition-*.r" }),
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{answer}");
    assert_eq!(
        vec![Some(String::from("ETREAT"))],
        *listing.purposes.lock().expect("held"),
        "the lookup declares it"
    );
    listing.smart.stop().await;
}

// NOTE: docs/architecture.md §13.6 item 4 (#673, #716), a patient's lookup of their
// own record is no professional's, so it declares no purpose.
#[tokio::test]
async fn a_patients_own_lookup_declares_no_purpose() {
    let (listing, _fhir) = paired_listing().await;
    let smart = &listing.smart;
    let (cookie, (status, headers, body)) =
        as_patient(smart, &listing.base, SCOPE, "Patient/p-1").await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{body}");
    assert_eq!("/consent", location(&headers).path(), "no picker");
    assert_eq!(
        vec![None],
        *listing.purposes.lock().expect("held"),
        "the own lookup declares none"
    );
    let pending = smart
        .store
        .pending(&cookie)
        .await
        .expect("read")
        .expect("pending");
    assert_eq!(None, pending.purpose_of_use);
    let stored = records(&smart.store).await;
    assert_eq!(
        vec![Vec::<(String, String)>::new()],
        purposes_of_event(&stored)
    );
    listing.smart.stop().await;
}
