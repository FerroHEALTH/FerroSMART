// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A wallet's administrative number names a person only together with the
//! country that issued it (Implementing Regulation (EU) 2024/2977 Annex, as
//! amended by 2026/1731, §4.2 Table 8), so without a patient index the
//! `fhirUser` lookup searches it in that country's system alone
//! (`docs/architecture.md` §13.32).

use super::*;

/// The system the cases name for Belgian numbers.
const BELGIAN: &str = "urn:example:be";

/// Starts FerroSMART with the wallet table's `systems` and the FHIR base's
/// `lookups` beside the lookup in the Dutch system.
async fn start(systems: &str, lookups: &str) -> Wallet {
    let systems = systems.to_owned();
    Wallet::start_at(
        move |pki, dir| {
            format!(
                "issuer_anchor_files = [{}]\n{systems}",
                written(dir, "pid-root.pem", &pki.pid_root.pem)
            )
        },
        lookups,
    )
    .await
}

/// Logs in with the PID of `country` and returns the browser's cookie and
/// where it is sent.
async fn log_in(wallet: &Wallet, country: &str) -> (String, Url) {
    let begun = wallet.begin().await;
    let presentation = wallet.presentation(&Credential::pid_of(country), &begun);
    let (status, body) = wallet.answer(&begun, &presentation).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let (status, headers, page) = wallet.come_back(&body, Some(&begun.cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{page}");
    (begun.cookie, location(&headers))
}

/// Returns how many searches the FHIR server received.
async fn searches(wallet: &Wallet) -> usize {
    let received = wallet.fhir.received_requests().await.expect("recorded");
    received.len()
}

/// Checks that the PID of `country` refuses the launch with no search made.
async fn refused(wallet: Wallet, country: &str) {
    let (_, back) = log_in(&wallet, country).await;
    assert!(back.as_str().starts_with(REDIRECT), "{back}");
    assert_eq!(
        Some("access_denied".to_owned()),
        param(&back, "error"),
        "{back}"
    );
    assert_eq!(None, param(&back, "code"), "no code: {back}");
    assert_eq!(0, searches(&wallet).await, "the record is never searched");
    let recorded = logins(&wallet.smart.store).await;
    let login = recorded.last().expect("the refusal is recorded");
    assert!(login.contains("issuing country"), "{login}");
    assert!(!login.contains("999990019"), "{login}");
    wallet.stop().await;
}

#[tokio::test]
async fn a_number_of_a_country_with_no_system_opens_nobody_s_record() {
    Box::pin(refused(start("", "").await, "BE")).await;
}

#[tokio::test]
async fn a_number_of_a_country_no_lookup_searches_opens_nobody_s_record() {
    let systems = format!("identifier_systems = {{ NL = {BSN:?}, BE = {BELGIAN:?} }}\n");
    Box::pin(refused(start(&systems, "").await, "BE")).await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn one_number_of_two_countries_is_searched_in_the_issuing_country_s_system() {
    let systems = format!("identifier_systems = {{ NL = {BSN:?}, BE = {BELGIAN:?} }}\n");
    let lookup = format!(
        "[[ferrosmart.resource.fhir_user_lookup]]\nresource_type = \"Patient\"\n\
         claim = \"personal_administrative_number\"\nsystem = {BELGIAN:?}\n"
    );
    let wallet = Box::pin(start(&systems, &lookup)).await;
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/fhir/Patient"))
        .and(matchers::query_param(
            "identifier",
            format!("{BELGIAN}|999990019"),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resourceType": "Bundle",
            "type": "searchset",
            "entry": [{"resource": {"resourceType": "Patient", "id": "p-2"}}],
        })))
        .mount(&wallet.fhir)
        .await;
    for (country, patient) in [("NL", "Patient/p-1"), ("BE", "Patient/p-2")] {
        let before = searches(&wallet).await;
        let (cookie, to) = log_in(&wallet, country).await;
        assert_eq!("/consent", to.path());
        let pending = wallet.smart.store.pending(&cookie).await.expect("reads");
        assert_eq!(
            Some(patient),
            pending.expect("the request").fhir_user.as_deref(),
            "{country}"
        );
        assert_eq!(before + 1, searches(&wallet).await, "one search: {country}");
    }
    wallet.stop().await;
}

#[test]
fn a_lookup_of_a_wallet_names_a_system_the_wallet_names() {
    let keys = Keys::new();
    let resolved = |systems: &str| {
        config(
            &format!(
                "[ferrosmart]\nissuer = {ISSUER:?}\n[ferrosmart.database]\nurl = {:?}\n\
                 [[ferrosmart.resource]]\nbase = \"https://fhir.example.org\"\n\
                 [[ferrosmart.resource.fhir_user_lookup]]\nresource_type = \"Patient\"\n\
                 claim = \"personal_administrative_number\"\nsystem = {BSN:?}\n\
                 [[ferrosmart.upstream]]\nname = \"wallet\"\n\
                 [ferrosmart.upstream.openid4vp]\n{systems}",
                crate::support::UNREACHED_DATABASE
            ),
            &keys,
        )
        .resolve()
        .expect_err("refused")
        .to_string()
    };
    for systems in [
        String::new(),
        format!("identifier_systems = {{ BE = {BELGIAN:?} }}\n"),
    ] {
        let refused = resolved(&systems);
        assert!(refused.contains("identifier_systems"), "{refused}");
    }
    let named = resolved(&format!("identifier_systems = {{ NL = {BSN:?} }}\n"));
    assert!(
        !named.contains("fhir_user_lookup"),
        "refused for its missing files alone: {named}"
    );
}

// NOTE: Implementing Regulation (EU) 2024/2977 Annex, as amended by 2026/1731, §4.2 Table
// 8: a number names a person only together with the issuing country.
#[test]
fn two_countries_never_share_one_identifier_system() {
    let keys = Keys::new();
    let text = format!(
        "[ferrosmart]\nissuer = {ISSUER:?}\n[ferrosmart.database]\nurl = {:?}\n\
         [[ferrosmart.upstream]]\nname = \"wallet\"\n[ferrosmart.upstream.openid4vp]\n\
         identifier_systems = {{ NL = {BSN:?}, BE = {BSN:?} }}\n",
        crate::support::UNREACHED_DATABASE
    );
    let refused = config(&text, &keys).resolve().expect_err("refused");
    let said = ferrohealth_server::run::chain(&refused);
    assert!(said.contains("one country alone"), "{said}");
}
