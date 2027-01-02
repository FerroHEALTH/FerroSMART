// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The patient picker at an openEHR resource server paired with the
//! platform's FHIR server: the patient picked at the FHIR server and their
//! EHR looked up at the openEHR server, both as the signed-in person, with
//! `patient` and `ehrId` in the launch context (SMART on openEHR draft,
//! Context Selection and Service Discovery).

use super::ehr_picker::{EHR_ID, NAMESPACE, OpenEhr, lookups};
use super::*;
use crate::interface::route;

/// The scope the app asks for at the openEHR server.
const SCOPE: &str = "openid fhirUser launch/patient patient/composition-*.r";
/// The system of the identifier that names an EHR's subject.
pub(super) const SYSTEM: &str = "urn:example:mrn";
/// The identifier of the FHIR stub's one patient in [`SYSTEM`].
pub(super) const RECORD: &str = "MRN-1";

/// A platform: its FHIR server, its openEHR server, and the claims each
/// was shown.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) struct Platform {
    /// FerroSMART over both.
    pub(super) smart: Smart,
    /// The FHIR base.
    fhir_base: String,
    /// The openEHR base, the audience of the launch.
    pub(super) openehr_base: String,
    /// The claims of the tokens the FHIR server was shown.
    fhir_seen: Arc<std::sync::Mutex<Vec<Value>>>,
    /// The claims of the tokens the openEHR server was shown.
    openehr_seen: Arc<std::sync::Mutex<Vec<Value>>>,
    /// The FHIR server, kept for the case's length.
    _fhir: MockServer,
    /// The openEHR server, kept for the case's length.
    _openehr: MockServer,
}

/// Starts a platform whose FHIR patient `p-1` carries [`RECORD`] in
/// [`SYSTEM`], whose openEHR server answers as `openehr`, and whose openEHR
/// base reads a patient's subject from `system`.
pub(super) async fn platform(openehr: impl wiremock::Respond + 'static, system: &str) -> Platform {
    let fhir_server = MockServer::start().await;
    let fhir_seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    Mock::given(matchers::method("GET"))
        .respond_with(Fhir {
            seen: Arc::clone(&fhir_seen),
        })
        .mount(&fhir_server)
        .await;
    let openehr_server = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/openehr/v1/ehr"))
        .respond_with(openehr)
        .mount(&openehr_server)
        .await;
    let fhir_base = format!("{}/fhir", fhir_server.uri());
    let openehr_base = format!("{}/openehr/v1", openehr_server.uri());
    let resource = format!(
        "[[ferrosmart.resource]]\nbase = {fhir_base:?}\n\
         [[ferrosmart.resource]]\nbase = {openehr_base:?}\nkind = \"openehr\"\n\
         subject_namespace = {NAMESPACE:?}\nfhir_base = {fhir_base:?}\n\
         subject_system = {system:?}\n"
    );
    let smart = Smart::serving(Over {
        ceiling: "[\"openid\", \"fhirUser\", \"launch/patient\", \"patient/composition-*.r\"]",
        role: "[\"patient/composition-*.r\"]",
        resource: &resource,
        aud: &openehr_base,
        ..Over::default()
    })
    .await;
    Platform {
        smart,
        fhir_base,
        openehr_base,
        fhir_seen,
        openehr_seen: Arc::new(std::sync::Mutex::new(Vec::new())),
        _fhir: fhir_server,
        _openehr: openehr_server,
    }
}

/// Starts a platform whose openEHR server holds the EHR of `subject`.
async fn platform_holding(subject: &'static str, system: &str) -> Platform {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut platform = platform(
        OpenEhr {
            subject,
            seen: Arc::clone(&seen),
        },
        system,
    )
    .await;
    platform.openehr_seen = seen;
    platform
}

/// Runs the launch to the picker as the clinician, searches, and accepts
/// the choice of patient `p-1` as the UI; returns the cookie and the
/// challenge with the accept's status and answer.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn choose(platform: &Platform) -> ((String, String), StatusCode, Value) {
    let smart = &platform.smart;
    let (cookie, challenge) = to_picker_asking(
        smart,
        &platform.openehr_base,
        SCOPE,
        "synthetic-person",
        "Practitioner/synthetic-1",
    )
    .await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(
        Some(&json!(["name", "identifier"])),
        shown.get("search_by"),
        "the FHIR search: {shown}"
    );
    let (status, found) = search(smart, &challenge, "name=Synthetic").await;
    assert_eq!(StatusCode::OK, status, "{found}");
    assert_eq!(
        vec!["p-1"],
        ids(found.get("patients").unwrap_or(&Value::Null)),
        "{found}"
    );
    let ui = smart.token("ui", "system/interaction").await;
    let (status, _, answer) = smart
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "patient": "p-1", "scope": "patient/composition-*.r" })),
        )
        .await;
    ((cookie, challenge), status, answer)
}

/// Asserts that the accept answered `status` and `error`, and that no
/// context entered the request `picker` holds.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn refused(
    smart: &Smart,
    (cookie, challenge): (&str, &str),
    (status, answer): (StatusCode, &Value),
    error: (StatusCode, &str),
) {
    assert_eq!(error.0, status, "{answer}");
    assert_eq!(json!(error.1), answer["error"], "{answer}");
    let pending = smart
        .store
        .pending(cookie)
        .await
        .expect("read")
        .expect("pending");
    assert!(pending.launch_context.is_none(), "no context entered");
    let shown = smart.shown(challenge).await;
    assert_eq!(
        Some(&json!(["patient"])),
        shown.get("needs"),
        "the person searches again"
    );
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_standalone_launch_at_a_paired_openehr_base_picks_the_patient_and_their_ehr() {
    let platform = platform_holding(RECORD, SYSTEM).await;
    let smart = &platform.smart;
    let ((cookie, _), status, answer) = choose(&platform).await;
    assert_eq!(StatusCode::OK, status, "{answer}");
    let redirect_to = answer.get("redirect_to").expect("a redirect_to");
    let (status, headers) = smart.back(redirect_to, Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "back to the app");
    let back = location(&headers);
    let body = smart.redeem(&back).await;
    // NOTE: SMART on openEHR draft, Context Selection, `launch/patient` asks for
    // "both FHIR Patient resource and corresponding openEHR EHR instance".
    assert_eq!(json!("p-1"), body["patient"]);
    assert_eq!(json!(EHR_ID), body["ehrId"]);
    let access: Value = jsonwebtoken::dangerous::insecure_decode_claims(
        body["access_token"].as_str().expect("a token"),
    )
    .expect("claims");
    assert_eq!(json!("p-1"), access["patient"], "the token carries it too");
    assert_eq!(json!(EHR_ID), access["ehrId"], "the token carries it too");
    assert_eq!(json!(platform.openehr_base), access["aud"]);

    // Each server was asked as the person, with a token for that server and
    // that request alone, revoked once it was answered.
    let fhir = platform.fhir_seen.lock().expect("held").clone();
    let openehr = platform.openehr_seen.lock().expect("held").clone();
    assert_eq!(2, fhir.len(), "the search and the read again");
    assert_eq!(1, openehr.len(), "the EHR lookup");
    let asked = fhir
        .iter()
        .map(|claims| (claims, &platform.fhir_base, "user/Patient.rs"))
        .chain(
            openehr
                .iter()
                .map(|claims| (claims, &platform.openehr_base, "user/composition-*.r")),
        );
    for (claims, base, scope) in asked {
        assert_eq!(access["sub"], claims["sub"], "the person, never a system");
        assert_eq!(json!(base), claims["aud"], "a token for the one server");
        assert_eq!(json!(scope), claims["scope"]);
        let lifetime = claims["exp"].as_i64().expect("exp") - claims["iat"].as_i64().expect("iat");
        assert!(lifetime <= 30, "a minimal lifetime: {lifetime}");
        let jti = claims["jti"].as_str().expect("a jti");
        assert!(
            smart.store.revoked(jti).await.expect("read"),
            "revoked after use"
        );
    }
    // NOTE: Regulation (EU) 2025/327 Annex II 3.2, every search, read and lookup
    // is an access record that names the server it reached.
    let stored = records(&smart.store).await;
    let found = lookups(&stored);
    assert_eq!(1, found.len(), "{stored:?}");
    let text = serde_json::to_string(&found).expect("JSON");
    assert!(text.contains(EHR_ID), "the EHR reached: {text}");
    assert!(text.contains(RECORD), "the patient named: {text}");
    let text = serde_json::to_string(&stored).expect("JSON");
    assert!(
        text.contains(&platform.fhir_base),
        "the FHIR server reached: {text}"
    );
    platform.smart.stop().await;
}

#[tokio::test]
async fn a_patient_without_an_ehr_is_told_so_and_enters_no_context() {
    // The openEHR server holds no EHR of the patient's identifier.
    let platform = platform_holding("another-subject", SYSTEM).await;
    let ((cookie, challenge), status, answer) = choose(&platform).await;
    refused(
        &platform.smart,
        (&cookie, &challenge),
        (status, &answer),
        (StatusCode::FORBIDDEN, "access_denied"),
    )
    .await;
    let stored = records(&platform.smart.store).await;
    assert_eq!(1, lookups(&stored).len(), "the lookup is recorded");
    platform.smart.stop().await;
}

#[tokio::test]
async fn a_patient_without_the_subject_identifier_has_no_ehr_to_look_up() {
    let platform = platform_holding(RECORD, "urn:example:national-id").await;
    let ((cookie, challenge), status, answer) = choose(&platform).await;
    refused(
        &platform.smart,
        (&cookie, &challenge),
        (status, &answer),
        (StatusCode::FORBIDDEN, "access_denied"),
    )
    .await;
    assert!(
        platform.openehr_seen.lock().expect("held").is_empty(),
        "no subject to look up"
    );
    platform.smart.stop().await;
}

#[tokio::test]
async fn a_refused_ehr_lookup_at_a_paired_base_refuses_the_choice() {
    let platform = platform(ResponseTemplate::new(403), SYSTEM).await;
    let ((cookie, challenge), status, answer) = choose(&platform).await;
    refused(
        &platform.smart,
        (&cookie, &challenge),
        (status, &answer),
        (StatusCode::FORBIDDEN, "access_denied"),
    )
    .await;
    platform.smart.stop().await;
}

#[tokio::test]
async fn a_failed_ehr_lookup_at_a_paired_base_is_an_error_and_an_access_record() {
    let platform = platform(ResponseTemplate::new(500), SYSTEM).await;
    let ((cookie, challenge), status, answer) = choose(&platform).await;
    refused(
        &platform.smart,
        (&cookie, &challenge),
        (status, &answer),
        (StatusCode::BAD_GATEWAY, "server_error"),
    )
    .await;
    let stored = records(&platform.smart.store).await;
    assert_eq!(1, lookups(&stored).len(), "the failed lookup is recorded");
    platform.smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_patient_the_person_may_not_see_is_never_looked_up() {
    let platform = platform_holding(RECORD, SYSTEM).await;
    let smart = &platform.smart;
    let (_cookie, challenge) = to_picker_asking(
        smart,
        &platform.openehr_base,
        SCOPE,
        "other-person",
        "Practitioner/synthetic-2",
    )
    .await;
    let ui = smart.token("ui", "system/interaction").await;
    let (status, _, refused) = smart
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "patient": "p-1", "scope": "patient/composition-*.r" })),
        )
        .await;
    assert_eq!(
        StatusCode::FORBIDDEN,
        status,
        "a forged choice is refused: {refused}"
    );
    assert!(
        platform.openehr_seen.lock().expect("held").is_empty(),
        "no EHR is looked up for a patient the person may not read"
    );
    platform.smart.stop().await;
}

// NOTE: SMART on openEHR draft, Context Selection; a patient's own record and
// their EHR are the context with no picker (owner, 2026-11-19, #673).
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_patient_at_a_paired_base_gets_their_own_record_and_ehr_with_no_picker() {
    let platform = platform_holding(RECORD, SYSTEM).await;
    let smart = &platform.smart;
    let (cookie, (status, headers, body)) =
        as_patient(smart, &platform.openehr_base, SCOPE, "Patient/p-1").await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{body}");
    let back = location(&headers);
    assert_eq!("/consent", back.path(), "no picker");
    let challenge = smart.challenged(&cookie, &back).await;
    let shown = smart.shown(&challenge).await;
    assert!(
        offered(&shown).contains(&"patient/composition-*.r"),
        "{shown}"
    );
    let back = smart
        .accept(
            (&cookie, &challenge),
            &json!({ "scope": "patient/composition-*.r" }),
        )
        .await;
    let body = smart.redeem(&back).await;
    assert_eq!(json!("p-1"), body["patient"]);
    assert_eq!(json!(EHR_ID), body["ehrId"]);
    // NOTE: docs/architecture.md §13.6 item 4, the consent reads the record again to
    // say whether it was merged into another (#1484).
    assert_eq!(
        2,
        platform.fhir_seen.lock().expect("held").len(),
        "the record read at the login and for the consent, no search"
    );
    platform.smart.stop().await;
}
