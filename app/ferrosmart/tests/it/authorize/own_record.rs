// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A patient whose account names a record that was merged into another
//! (`docs/architecture.md` §13.6 item 4, #1484): FHIR R4 `Patient.link` of type
//! `replaced-by` is followed to the record in use when that one is theirs, and
//! they keep the old one, and are told, when it is not. Every patient here is
//! invented.

use super::ehr_picker::{EHR_ID, NAMESPACE, OpenEhr};
use super::*;

/// The scope the app asks for at the FHIR server.
const LAUNCH: &str = "openid fhirUser launch/patient patient/Observation.rs";

/// The scope the app asks for at the openEHR server.
const EHR_LAUNCH: &str = "openid fhirUser launch/patient patient/composition-*.r";

/// The system the records are identified in.
const SYSTEM: &str = "urn:example:mrn";

/// A FHIR server that reads the records of [`record`] one by one.
struct Records;

/// Returns the record `id`: its number in [`SYSTEM`] and the record it was
/// merged into. `p-1` is in use; the others were merged into it, into another
/// person's, into one nobody reads, or in a circle.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn record(id: &str) -> Option<Value> {
    let (number, into) = match id {
        "p-1" => ("MRN-1", None),
        "old" => ("MRN-1", Some("between")),
        "between" => ("MRN-5", Some("p-1")),
        "of-another" => ("MRN-7", Some("p-1")),
        "stray" => ("MRN-1", Some("gone")),
        "circle" => ("MRN-1", Some("circle-2")),
        "circle-2" => ("MRN-1", Some("circle")),
        _ => return None,
    };
    let link: Vec<Value> = into
        .map(|into| {
            json!({ "type": "replaced-by", "other": { "reference": format!("Patient/{into}") } })
        })
        .into_iter()
        .collect();
    Some(json!({
        "resourceType": "Patient", "id": id, "birthDate": "1970-01-01",
        "name": [{ "text": "Synthetic Patient" }],
        "identifier": [{ "system": SYSTEM, "value": number }],
        "link": link
    }))
}

impl wiremock::Respond for Records {
    fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
        let id = request.url.path().strip_prefix("/fhir/Patient/");
        id.and_then(record).map_or_else(
            || ResponseTemplate::new(404),
            |record| ResponseTemplate::new(200).set_body_json(record),
        )
    }
}

/// Starts a FHIR server of [`Records`].
async fn fhir() -> MockServer {
    let fhir = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .respond_with(Records)
        .mount(&fhir)
        .await;
    fhir
}

/// Runs the launch at `base` asking `scope` as the patient whose account
/// names `fhir_user`, allows `kept`, and returns what the consent showed and
/// the token response.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn launched(
    smart: &Smart,
    base: &str,
    (scope, kept): (&str, &str),
    fhir_user: &str,
) -> (Value, Value) {
    let (cookie, (status, headers, page)) = as_patient(smart, base, scope, fhir_user).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{page}");
    let back = location(&headers);
    assert_eq!("/consent", back.path(), "never refused: {fhir_user}");
    let challenge = smart.challenged(&cookie, &back).await;
    let shown = smart.shown(&challenge).await;
    let accepted = json!({ "scope": kept });
    let back = smart.accept((&cookie, &challenge), &accepted).await;
    (shown, smart.redeem(&back).await)
}

/// Returns the `fhirUser` of the access token in `body`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn fhir_user_of(body: &Value) -> Option<String> {
    let claims = jwt_claims(body, "access_token");
    let fhir_user = claims.get("fhirUser").and_then(Value::as_str);
    fhir_user.map(str::to_owned)
}

#[tokio::test]
async fn a_merged_record_is_followed_only_to_the_same_person_s_and_else_kept_and_told() {
    let fhir = fhir().await;
    let base = format!("{}/fhir", fhir.uri());
    let smart = over_fhir(&base).await;
    let absolute = format!("{base}/Patient/old");
    let in_use = format!("{base}/Patient/p-1");
    for (named, patient, fhir_user, told) in [
        ("Patient/p-1", "p-1", "Patient/p-1", false),
        ("Patient/old", "p-1", "Patient/p-1", false),
        (absolute.as_str(), "p-1", in_use.as_str(), false),
        (
            "Patient/of-another",
            "of-another",
            "Patient/of-another",
            true,
        ),
        ("Patient/stray", "stray", "Patient/stray", true),
        ("Patient/circle", "circle", "Patient/circle", true),
    ] {
        let asked = (LAUNCH, "patient/Observation.rs");
        let (shown, body) = launched(&smart, &base, asked, named).await;
        assert_eq!(json!(told), shown["own_record_merged"], "{named}: {shown}");
        assert_eq!(json!(patient), body["patient"], "{named}");
        assert_eq!(Some(fhir_user.to_owned()), fhir_user_of(&body), "{named}");
    }
    smart.stop().await;
}

#[tokio::test]
async fn at_a_paired_base_the_record_in_use_comes_with_its_ehr() {
    let fhir = fhir().await;
    let openehr = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/openehr/v1/ehr"))
        .respond_with(OpenEhr {
            subject: "MRN-1",
            seen: Arc::new(std::sync::Mutex::new(Vec::new())),
        })
        .mount(&openehr)
        .await;
    let fhir_base = format!("{}/fhir", fhir.uri());
    let base = format!("{}/openehr/v1", openehr.uri());
    let resource = format!(
        "[[ferrosmart.resource]]\nbase = {fhir_base:?}\n\
         [[ferrosmart.resource]]\nbase = {base:?}\nkind = \"openehr\"\n\
         subject_namespace = {NAMESPACE:?}\nfhir_base = {fhir_base:?}\n\
         subject_system = {SYSTEM:?}\n"
    );
    let smart = Smart::serving(Over {
        ceiling: "[\"openid\", \"fhirUser\", \"launch/patient\", \"patient/composition-*.r\"]",
        role: "[\"patient/composition-*.r\"]",
        resource: &resource,
        aud: &base,
        ..Over::default()
    })
    .await;
    let asked = (EHR_LAUNCH, "patient/composition-*.r");
    let (shown, body) = launched(&smart, &base, asked, "Patient/old").await;
    assert_eq!(json!(false), shown["own_record_merged"], "{shown}");
    assert_eq!(json!("p-1"), body["patient"]);
    assert_eq!(json!(EHR_ID), body["ehrId"]);
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_record_that_cannot_be_read_again_leaves_the_consent_open() {
    let fhir = fhir().await;
    let base = format!("{}/fhir", fhir.uri());
    let smart = over_fhir(&base).await;
    let (cookie, (status, headers, page)) = as_patient(&smart, &base, LAUNCH, "Patient/p-1").await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{page}");
    let challenge = smart.challenged(&cookie, &location(&headers)).await;
    fhir.reset().await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(json!(null), shown["own_record_merged"], "{shown}");
    let accepted = json!({ "scope": "patient/Observation.rs" });
    let back = smart.accept((&cookie, &challenge), &accepted).await;
    assert_eq!(json!("p-1"), smart.redeem(&back).await["patient"]);
    smart.stop().await;
}
