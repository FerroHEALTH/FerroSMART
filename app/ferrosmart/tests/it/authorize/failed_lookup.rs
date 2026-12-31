// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A failed lookup is logged without its address, at each place that writes
//! one, for an openEHR and a FHIR base. The ways a lookup can fail are the
//! unit cases of `picker::unaddressed`.

use std::sync::{Mutex, PoisonError};

use super::ehr_picker::{SCOPE, SUBJECT, ehr_launch};
use super::paired_picker::{RECORD, SYSTEM};
use super::representative::{
    self, DECIDES, NOBODY, PARENT, RECORDS, Registry, at_the_page, from_the_ehr, opened,
};
use super::token_exchange::{FHIR_SCOPE, exchange, token_at_fhir};
use super::*;

/// The log of one case, line after line.
#[derive(Clone, Default)]
pub(super) struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    /// Starts the log of this thread, which ends with the guard.
    pub(super) fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        let log = Self::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .finish();
        (log, tracing::subscriber::set_default(subscriber))
    }

    /// Returns the log so far.
    pub(super) fn text(&self) -> String {
        let log = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&log).into_owned()
    }

    /// Asserts that the log holds the failure `line` with its cause, and
    /// none of `address`, the parts of the lookup's address.
    fn tells(&self, line: &str, address: &[&str]) {
        let log = self.text();
        assert!(log.contains(line), "the failure is logged: {log}");
        assert!(
            log.contains("error decoding response body"),
            "with its cause: {log}"
        );
        self.withholds(address);
    }

    /// Asserts that the log holds none of `address`, the parts of a lookup's
    /// address.
    fn withholds(&self, address: &[&str]) {
        let log = self.text();
        for part in address {
            assert!(!log.contains(part), "{part} of the address: {log}");
        }
    }
}

/// An answer no lookup can read.
fn no_json() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_string("no JSON")
}

/// Answers every request to `server` with [`no_json`] from now on.
async fn garble(server: &MockServer) {
    server.reset().await;
    Mock::given(matchers::method("GET"))
        .respond_with(no_json())
        .mount(server)
        .await;
}

#[tokio::test]
async fn a_failed_search_at_an_openehr_base_is_logged_without_its_address() {
    let (smart, base, _, openehr) = ehr_launch().await;
    let person = ("synthetic-person", "Practitioner/synthetic-1");
    let (_, challenge) = to_picker_asking(&smart, &base, SCOPE, person.0, person.1).await;
    garble(&openehr).await;
    let (log, _guard) = Log::start();
    let (status, found) = search(&smart, &challenge, &format!("identifier={SUBJECT}")).await;
    assert_eq!(StatusCode::BAD_GATEWAY, status, "{found}");
    log.tells("an interaction request failed", &[SUBJECT, "subject_id"]);
    smart.stop().await;
}

#[tokio::test]
async fn a_failed_search_at_a_fhir_base_is_logged_without_its_address() {
    let (smart, fhir, _) = picker_launch().await;
    let base = format!("{}/fhir", fhir.uri());
    let person = ("synthetic-person", "Practitioner/synthetic-1");
    let (_, challenge) = to_picker(&smart, &base, person.0, person.1).await;
    garble(&fhir).await;
    let (log, _guard) = Log::start();
    for (query, typed) in [("name=Invented", "Invented"), ("identifier=MRN-1", "MRN-1")] {
        let (status, found) = search(&smart, &challenge, query).await;
        assert_eq!(StatusCode::BAD_GATEWAY, status, "{found}");
        log.tells("an interaction request failed", &[typed, "/Patient"]);
    }
    smart.stop().await;
}

#[tokio::test]
async fn a_failed_lookup_at_sign_in_at_an_openehr_base_is_logged_without_its_address() {
    let platform = paired_picker::platform(no_json(), SYSTEM).await;
    let (log, _guard) = Log::start();
    let base = &platform.openehr_base;
    let (_, (status, _, body)) = as_patient(&platform.smart, base, SCOPE, "Patient/p-1").await;
    assert_ne!(StatusCode::OK, status, "{body}");
    log.tells("a page failed", &[RECORD, "subject_id"]);
    platform.smart.stop().await;
}

#[tokio::test]
async fn a_failed_lookup_at_sign_in_at_a_fhir_base_is_logged_without_its_address() {
    let (smart, fhir, _) = picker_launch().await;
    garble(&fhir).await;
    let base = format!("{}/fhir", fhir.uri());
    let (log, _guard) = Log::start();
    let (_, (status, _, body)) = as_patient(&smart, &base, FHIR_SCOPE, "Patient/p-1").await;
    assert_ne!(StatusCode::OK, status, "{body}");
    log.tells("a page failed", &["p-1", "/Patient"]);
    smart.stop().await;
}

#[tokio::test]
async fn a_failed_lookup_of_a_token_exchange_is_logged_without_its_address() {
    let platform = token_exchange::platform().await;
    let subject = token_at_fhir(&platform, FHIR_SCOPE, "Patient/p-1").await;
    let token = subject["access_token"].as_str().expect("a token");
    // The openEHR base fails first, then the FHIR base that is read before it.
    for (server, address) in [
        (&platform.openehr, ["MRN-1", "subject_id"]),
        (&platform.fhir, ["p-1", "/Patient"]),
    ] {
        garble(server).await;
        let (log, _guard) = Log::start();
        let (status, body) = exchange(&platform.smart, token, &[]).await;
        assert_eq!(json!("server_error"), body["error"], "{status}: {body}");
        log.tells("the patient's EHR could not be looked up", &address);
    }
    platform.smart.stop().await;
}

#[tokio::test]
async fn a_representative_s_failed_lookups_are_logged_without_the_number_or_the_record() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    let (number, ehr_id) = RECORDS[0];
    let address = [number, ehr_id, "subject_id", "/ehr"];
    let (smart, base, openehr) = representative::before(&registry, DECIDES).await;
    let given = opened(&smart, &base, PARENT, number).await;
    let token = given["refresh_token"].as_str().expect("one");
    let (_, challenge) = at_the_page(&smart, &base, PARENT, &[]).await;
    let (log, guard) = Log::start();
    for refused in [NOBODY, RECORDS[1].0] {
        let (status, _) = search(&smart, &challenge, &format!("identifier={refused}")).await;
        assert_eq!(StatusCode::OK, status);
        log.withholds(&[refused, "subject_id"]);
    }
    drop(guard);

    garble(&openehr).await;
    let (log, guard) = Log::start();
    let (status, found) = search(&smart, &challenge, &format!("identifier={number}")).await;
    assert_eq!(StatusCode::BAD_GATEWAY, status, "{found}");
    log.tells("an interaction request failed", &address);
    drop(guard);

    let (log, guard) = Log::start();
    let (status, body) = refresh(&smart, token).await;
    assert_eq!(json!("server_error"), body["error"], "{status}: {body}");
    log.tells("the record server gave no usable answer", &address);
    drop(guard);

    let (log, _guard) = Log::start();
    from_the_ehr(&smart, &base, PARENT, ehr_id).await;
    log.tells("a page failed", &address);
    smart.stop().await;
}
