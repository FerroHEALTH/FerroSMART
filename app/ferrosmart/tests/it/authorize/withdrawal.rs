// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A code whose access is withdrawn before the app redeems it
//! (`docs/architecture.md` §13.6 item 6).

use http::StatusCode;
use serde_json::{Value, json};
use sqlx::Connection as _;
use url::Url;

use super::{Over, PERSON, REDIRECT, Smart, VERIFIER, commit, param};

/// Runs a launch that asks for lasting access up to its code, and returns
/// where the browser goes back to the app with it.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn launched() -> (Smart, Url) {
    let smart = Smart::serving(Over {
        grants: "[\"authorization_code\", \"refresh_token\"]",
        ceiling: "[\"openid\", \"fhirUser\", \"user/Observation.rs\", \"offline_access\"]",
        ..Over::default()
    })
    .await;
    let scope = "openid fhirUser user/Observation.rs offline_access";
    let (cookie, back) = smart
        .login_holding(
            &[("scope", scope)],
            &["clinician"],
            ("synthetic-person", PERSON),
        )
        .await;
    let challenge = smart.challenged(&cookie, &back).await;
    let back = smart
        .accept(
            (&cookie, &challenge),
            &json!({ "scope": "user/Observation.rs" }),
        )
        .await;
    (smart, back)
}

/// Opens a connection of its own to the database of `smart`.
async fn connected(smart: &Smart) -> sqlx::PgConnection {
    sqlx::PgConnection::connect(secrecy::ExposeSecret::expose_secret(&smart.database.url))
        .await
        .expect("connects")
}

/// Redeems the code of `back` and returns the status and the JSON body.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn redeemed(smart: &Smart, back: &Url) -> (StatusCode, Value) {
    let code = param(back, "code").expect("a code");
    let exchange = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
        ("client_id", "app"),
    ];
    let (status, _, body) = smart.post("/token", &exchange, None).await;
    (status, serde_json::from_str(&body).expect("JSON"))
}

/// Returns how many grants the database of `smart` holds.
async fn grants(smart: &Smart) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM authorization_grant")
        .fetch_one(&mut connected(smart).await)
        .await
        .expect("counted")
}

#[tokio::test]
async fn an_app_disconnected_before_it_redeems_its_code_gets_no_grant() {
    let (smart, back) = launched().await;
    let subject: String = sqlx::query_scalar("SELECT subject FROM authorization_code")
        .fetch_one(&mut connected(&smart).await)
        .await
        .expect("the code names its person");
    let mut tx = smart.store.begin().await.expect("begins");
    tx.revoke_consent(&subject, "app").await.expect("withdrawn");
    commit(tx).await;

    let (status, refused) = redeemed(&smart, &back).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(json!("invalid_grant"), refused["error"]);
    assert_eq!(0, grants(&smart).await, "no grant outlives the withdrawal");
    smart.stop().await;
}

#[tokio::test]
async fn a_disconnect_leaves_another_app_s_code_alone() {
    let (smart, back) = launched().await;
    let subject: String = sqlx::query_scalar("SELECT subject FROM authorization_code")
        .fetch_one(&mut connected(&smart).await)
        .await
        .expect("the code names its person");
    let mut tx = smart.store.begin().await.expect("begins");
    tx.revoke_consent(&subject, "another-app")
        .await
        .expect("withdrawn");
    commit(tx).await;

    let (status, body) = redeemed(&smart, &back).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    assert_eq!(1, grants(&smart).await);
    smart.stop().await;
}

#[tokio::test]
async fn a_code_on_a_remembered_consent_needs_that_consent_when_it_is_redeemed() {
    let (smart, back) = launched().await;
    let (subject, audience): (String, String) = sqlx::query_as(
        "UPDATE authorization_code SET basis = 'remembered' RETURNING subject, audience",
    )
    .fetch_one(&mut connected(&smart).await)
    .await
    .expect("the code rests on a remembered consent");

    let (status, refused) = redeemed(&smart, &back).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(json!("invalid_grant"), refused["error"]);
    assert_eq!(0, grants(&smart).await);

    let mut tx = smart.store.begin().await.expect("begins");
    tx.remember(&subject, "app", &audience, "user/Observation.rs")
        .await
        .expect("remembered");
    commit(tx).await;
    let (status, body) = redeemed(&smart, &back).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    assert_eq!(1, grants(&smart).await);
    smart.stop().await;
}

// NOTE: RFC 6749 §4.1.2, a second use of a code revokes "all tokens previously issued
// based on that authorization code", the refresh token among them.
#[tokio::test]
async fn a_code_used_twice_ends_the_refresh_token_it_gave() {
    let (smart, back) = launched().await;
    let (status, body) = redeemed(&smart, &back).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let (status, _) = redeemed(&smart, &back).await;
    assert_eq!(StatusCode::BAD_REQUEST, status);
    let token = body["refresh_token"].as_str().expect("a refresh token");
    let (status, refused) = super::refresh(&smart, token).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(json!("invalid_grant"), refused["error"]);
    smart.stop().await;
}
