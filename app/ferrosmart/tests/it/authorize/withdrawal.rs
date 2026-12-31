// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A code whose access is withdrawn before the app redeems it
//! (`docs/architecture.md` §13.6 item 6).

use ferrosmart::store::{IssuedToken, StoreError};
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

// A revocation between the redemption and the record of its access token, put there by the
// database at the commit of the redemption.
#[tokio::test]
async fn a_grant_revoked_before_its_first_token_is_recorded_gives_none() {
    let (smart, back) = launched().await;
    let mut connection = connected(&smart).await;
    for statement in [
        "CREATE FUNCTION withdraw() RETURNS trigger LANGUAGE plpgsql AS \
         'BEGIN UPDATE authorization_grant SET revoked_at = now() WHERE id = NEW.id; RETURN NULL; END'",
        "CREATE CONSTRAINT TRIGGER withdraw AFTER INSERT ON authorization_grant \
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION withdraw()",
    ] {
        sqlx::query(statement)
            .execute(&mut connection)
            .await
            .expect("runs");
    }
    let (status, refused) = redeemed(&smart, &back).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(json!("invalid_grant"), refused["error"]);
    let tokens: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_token t JOIN authorization_grant g ON g.id = t.grant_id",
    )
    .fetch_one(&mut connection)
    .await
    .expect("counted");
    assert_eq!(0, tokens, "no token is recorded under a revoked grant");
    smart.stop().await;
}

#[tokio::test]
async fn the_store_records_no_token_under_a_revoked_grant() {
    let (smart, back) = launched().await;
    let (status, body) = redeemed(&smart, &back).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let grant: String =
        sqlx::query_scalar("UPDATE authorization_grant SET revoked_at = now() RETURNING id")
            .fetch_one(&mut connected(&smart).await)
            .await
            .expect("revoked");
    let mut tx = smart.store.begin().await.expect("begins");
    let refused = tx
        .insert_token(&IssuedToken {
            jti: "synthetic-jti",
            client_id: "app",
            subject: "synthetic-subject",
            audience: "https://fhir.example.org",
            scope: "user/Observation.rs",
            issued_at: 0,
            expires_at: 1,
            grant_id: Some(&grant),
            code_hash: None,
            actor: None,
            roles: None,
        })
        .await;
    assert!(
        matches!(refused, Err(StoreError::GrantEnded)),
        "{refused:?}"
    );
    drop(tx);
    smart.stop().await;
}

/// Waits until a statement waits for a lock the backend `holder` holds.
async fn somebody_waits(connection: &mut sqlx::PgConnection, holder: i32) {
    let waiting = async {
        loop {
            let waits: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))",
            )
            .bind(holder)
            .fetch_one(&mut *connection)
            .await
            .expect("read");
            if waits {
                return;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), waiting)
        .await
        .expect("the disabling waits for the redemption");
}

#[tokio::test]
async fn disabling_a_client_ends_the_grant_of_a_code_being_redeemed() {
    let (smart, _) = launched().await;
    let mut redeeming = connected(&smart).await;
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut redeeming)
        .await
        .expect("read");
    let mut redemption = redeeming.begin().await.expect("begins");
    for statement in [
        "UPDATE authorization_code SET redeemed_at = now()",
        "INSERT INTO authorization_grant (id, client_id, subject, audience, scope, access, \
         own_patient) SELECT 'synthetic-grant', client_id, subject, audience, scope, 'offline', \
         own_patient FROM authorization_code",
    ] {
        sqlx::query(statement)
            .execute(&mut *redemption)
            .await
            .expect("runs");
    }
    let disabling = async {
        let mut tx = smart.store.begin().await.expect("begins");
        let ended = tx.disable_client("app").await.expect("disabled");
        commit(tx).await;
        ended
    };
    let mut watching = connected(&smart).await;
    let redeeming = async {
        somebody_waits(&mut watching, holder).await;
        redemption.commit().await.expect("committed");
    };
    let (ended, ()) = tokio::join!(disabling, redeeming);
    assert_eq!(1, ended.grants, "the grant it opened ends with the client");
    smart.stop().await;
}
