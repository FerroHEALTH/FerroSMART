// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! What a person and their app meet after the upgrade of a database
//! (`docs/architecture.md` §13.9). From FerroSMART 0.25.0 the access they had
//! is over, and the consent they remembered answers for them; from 0.27.1 the
//! access they had stays.

use super::*;
use crate::support::{LAST_OF_0_25_0, LAST_OF_0_27_1};

impl Smart {
    /// Returns the server on the database the release whose last migration is
    /// `last` would have left it, upgraded, with no client applied again.
    pub(super) async fn upgraded(mut self, last: i64) -> Self {
        let old = self.database.as_left_at(last).await;
        let store = Store::connect(&old.url, 2).await.expect("connects");
        store.migrate().await.expect("the upgrade runs");
        let providers = crate::support::providers(&self.settings).await;
        let audit = audit(&self.settings);
        let state =
            AppState::new(self.settings.clone(), store.clone(), audit).with_login(providers);
        self.app = router(Arc::new(state));
        let first = std::mem::replace(&mut self.database, old);
        first
            .drop_schema(std::mem::replace(&mut self.store, store))
            .await;
        self
    }
}

/// The scope of these launches.
const LASTING: &str = "openid fhirUser user/Observation.rs offline_access";

/// Starts FerroSMART with an app that may ask for lasting access.
async fn serving() -> Smart {
    Smart::serving(Over {
        grants: "[\"authorization_code\", \"refresh_token\"]",
        ceiling: "[\"openid\", \"fhirUser\", \"user/Observation.rs\", \"offline_access\"]",
        scope: LASTING,
        ..Over::default()
    })
    .await
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_app_starts_anew_and_the_person_is_not_asked_about_consent_again() {
    let smart = serving().await;
    let (cookie, challenge) = smart.to_challenge(&[]).await;
    let allowed = json!({ "scope": "user/Observation.rs", "remember": true });
    let back = smart.accept((&cookie, &challenge), &allowed).await;
    let before = smart.redeem(&back).await;
    let held = roles_again::token_of(&before);

    let smart = smart.upgraded(LAST_OF_0_25_0).await;

    let (status, refused) = refresh(&smart, held).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(
        Some(&json!("invalid_grant")),
        refused.get("error"),
        "{refused}"
    );
    let (_, back) = smart.login(&[]).await;
    assert!(back.as_str().starts_with(REDIRECT), "no question: {back}");
    let after = smart.redeem(&back).await;
    let (status, body) = refresh(&smart, roles_again::token_of(&after)).await;
    assert_eq!(StatusCode::OK, status, "the new access lasts: {body}");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_code_that_waited_gives_nothing() {
    let smart = serving().await;
    let (cookie, challenge) = smart.to_challenge(&[]).await;
    let allowed = json!({ "scope": "user/Observation.rs" });
    let back = smart.accept((&cookie, &challenge), &allowed).await;
    let code = param(&back, "code").expect("a code");

    let smart = smart.upgraded(LAST_OF_0_25_0).await;

    let exchange = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
        ("client_id", "app"),
    ];
    let (status, _, body) = smart.post("/token", &exchange, None).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{body}");
    let refused: Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(
        Some(&json!("invalid_grant")),
        refused.get("error"),
        "{refused}"
    );
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_consent_that_waited_for_its_answer_is_over() {
    let smart = serving().await;
    let (_, challenge) = smart.to_challenge(&[]).await;

    let smart = smart.upgraded(LAST_OF_0_25_0).await;

    let ui = smart.token("ui", "system/interaction").await;
    let allowed = json!({ "scope": "user/Observation.rs" });
    let (status, _, answer) = smart
        .api(&route(&challenge, "/accept"), Some(&ui), Some(&allowed))
        .await;
    assert_eq!(StatusCode::NOT_FOUND, status, "{answer}");
    smart.stop().await;
}

// NOTE: `docs/architecture.md` §13.6 item 7, an online access lasts as long as its login,
// which the upgrade does not end.
#[tokio::test]
async fn a_person_signed_in_under_0_27_1_stays_signed_in() {
    for access in ["online_access", "offline_access"] {
        let (smart, body) = launch_with(access).await;
        let token = body["refresh_token"].as_str().expect("a refresh token");
        let smart = smart.upgraded(LAST_OF_0_27_1).await;
        let (status, renewed) = refresh(&smart, token).await;
        assert_eq!(StatusCode::OK, status, "{access}: {renewed}");
        smart.stop().await;
    }
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_access_of_0_27_1_stays_and_rests_on_no_record_server() {
    let smart = serving().await;
    let (cookie, challenge) = smart.to_challenge(&[]).await;
    let allowed = json!({ "scope": "user/Observation.rs" });
    let back = smart.accept((&cookie, &challenge), &allowed).await;
    let before = smart.redeem(&back).await;
    let held = roles_again::token_of(&before);

    let smart = smart.upgraded(LAST_OF_0_27_1).await;

    let hash = ferrosmart::authorize::sha256(held);
    let record = smart.store.refresh_token(&hash).await.expect("reads");
    let grant = record.expect("the access is there").grant;
    assert!(!grant.asks_record, "no server is asked at its refresh");
    let jti = jwt_claims(&before, "access_token")["jti"].clone();
    let token = smart
        .store
        .access_token(jti.as_str().expect("a jti"))
        .await
        .expect("reads")
        .expect("the token is there");
    assert!(token.active, "a running token stays");
    let (status, body) = refresh(&smart, held).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    smart.stop().await;
}
