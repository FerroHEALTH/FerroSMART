// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! An authorization request is stored, a code is redeemed and a token is
//! recorded only for an enabled client, and disabling it ends all that was
//! stored before (`docs/architecture.md` §13.27). No specification governs
//! the order of the two: our own design.

use ferrosmart::store::Transaction;

use super::logout_codes::{HELD_ENDINGS, HELD_GRANTS, in_order, waiting_for};
use super::withdrawal::{connected, launched, redeemed};
use super::*;

/// Holds every authorization request at its storing until the case's lock is
/// free.
const HELD_REQUESTS: [&str; 2] = [
    "CREATE FUNCTION hold_request() RETURNS trigger LANGUAGE plpgsql AS \
     'BEGIN PERFORM pg_advisory_xact_lock(current_schema()::regnamespace::oid::bigint); \
      RETURN NULL; END'",
    "CREATE TRIGGER hold_request AFTER INSERT ON pending_authorization \
     FOR EACH ROW EXECUTE FUNCTION hold_request()",
];

/// Disables `client` as an administrator does.
async fn disable(smart: &Smart, client: &str) {
    let mut tx = smart.store.begin().await.expect("begins");
    tx.disable_client(client).await.expect("disabled");
    commit(tx).await;
}

/// Returns the number `statement` counts.
async fn counted(smart: &Smart, statement: &'static str) -> i64 {
    sqlx::query_scalar(statement)
        .fetch_one(&mut connected(smart).await)
        .await
        .expect("counted")
}

/// Returns how many authorization requests are stored.
async fn requests(smart: &Smart) -> i64 {
    counted(smart, "SELECT count(*) FROM pending_authorization").await
}

/// Returns how many grants are live.
async fn live_grants(smart: &Smart) -> i64 {
    let live = "SELECT count(*) FROM authorization_grant WHERE revoked_at IS NULL";
    counted(smart, live).await
}

/// Sends the app's authorization request and returns the status.
async fn asked(smart: &Smart) -> StatusCode {
    let path = authorize_path(&[("scope", "openid user/Observation.rs")]);
    smart.get(&path, None).await.0
}

/// Runs `ending` in a transaction beside a refresh token held while its
/// provider is asked, and asserts that it waits for nobody, that the grant
/// ends, and that what the provider said is not kept.
async fn ends_beside_a_held_token(ending: impl AsyncFnOnce(&mut Transaction)) {
    let (smart, back) = launched().await;
    let (status, body) = redeemed(&smart, &back).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let token = body
        .get("refresh_token")
        .and_then(|it| it.as_str())
        .expect("a refresh token");
    let held = smart
        .store
        .hold_refresh(&ferrosmart::authorize::sha256(token))
        .await
        .expect("read")
        .expect("a live token");
    let mut watching = connected(&smart).await;
    sqlx::query("UPDATE authorization_grant SET basis = 'first-party'")
        .execute(&mut watching)
        .await
        .expect("marked");
    let holder: i32 = sqlx::query_scalar(
        "SELECT pid FROM pg_locks WHERE locktype = 'relation' \
         AND relation = 'refresh_token'::regclass AND mode = 'RowShareLock'",
    )
    .fetch_one(&mut watching)
    .await
    .expect("the backend that holds the token");
    let ended = async {
        let mut tx = smart.store.begin().await.expect("begins");
        ending(&mut tx).await;
        commit(tx).await;
    };
    let waited = tokio::select! {
        () = ended => false,
        _ = waiting_for(&mut watching, holder) => true,
    };
    assert!(!waited, "nobody waits for the provider");
    held.keep("sealed").await.expect("let go");
    assert_eq!(0, live_grants(&smart).await, "the grant has ended");
    let kept = "SELECT count(*) FROM authorization_grant WHERE upstream_login IS NOT NULL";
    assert_eq!(0, counted(&smart, kept).await, "no login is kept");
    smart.stop().await;
}

#[tokio::test]
async fn a_request_beside_the_disabling_of_its_client_is_refused() {
    let (smart, _) = launched().await;
    let disabling = disable(&smart, "app");
    let request = async {
        let beside = asked(&smart).await;
        assert_eq!(0, requests(&smart).await, "no request is stored");
        assert_eq!(asked(&smart).await, beside, "as a request after it");
    };
    Box::pin(in_order(&smart, &HELD_ENDINGS, disabling, request)).await;
    smart.stop().await;
}

#[tokio::test]
async fn disabling_a_client_drops_a_request_that_is_being_stored() {
    let (smart, _) = launched().await;
    let request = asked(&smart);
    let disabling = disable(&smart, "app");
    let status = in_order(&smart, &HELD_REQUESTS, request, disabling).await;
    assert!(status.is_redirection(), "the request was stored: {status}");
    assert_eq!(0, requests(&smart).await, "it is dropped");
    smart.stop().await;
}

#[tokio::test]
async fn a_redemption_beside_the_disabling_of_its_client_opens_no_grant() {
    let (smart, back) = launched().await;
    let disabling = disable(&smart, "app");
    let redemption = async {
        let (status, body) = redeemed(&smart, &back).await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{body}");
        assert_eq!("invalid_grant", body["error"], "{body}");
    };
    in_order(&smart, &HELD_ENDINGS, disabling, redemption).await;
    let grants = counted(&smart, "SELECT count(*) FROM authorization_grant").await;
    assert_eq!(0, grants, "no grant is stored");
    smart.stop().await;
}

#[tokio::test]
async fn disabling_a_client_ends_the_grant_that_is_being_stored() {
    let (smart, back) = launched().await;
    let redemption = redeemed(&smart, &back);
    let disabling = disable(&smart, "app");
    in_order(&smart, &HELD_GRANTS, redemption, disabling).await;
    assert_eq!(0, live_grants(&smart).await, "the grant has ended");
    smart.stop().await;
}

// NOTE: RFC 6749 §5.2, invalid_client, 400 where no Authorization header carried the credential.
#[tokio::test]
async fn a_client_disabled_while_its_own_token_is_made_gets_none() {
    let (smart, _) = launched().await;
    let disabling = disable(&smart, "ui");
    let request = async {
        let (status, body) = smart
            .ui
            .ui
            .token_answer(&smart.app, "ui", "system/interaction")
            .await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{body}");
        assert!(body.contains("invalid_client"), "{body}");
    };
    in_order(&smart, &HELD_ENDINGS, disabling, request).await;
    let live = "SELECT count(*) FROM access_token WHERE client_id = 'ui' AND revoked_at IS NULL";
    assert_eq!(0, counted(&smart, live).await, "no token is live");
    smart.stop().await;
}

#[tokio::test]
async fn disabling_a_client_waits_for_no_provider() {
    Box::pin(ends_beside_a_held_token(async |tx| {
        tx.disable_client("app").await.expect("disabled");
    }))
    .await;
}

#[tokio::test]
async fn clearing_the_first_party_mark_waits_for_no_provider() {
    Box::pin(ends_beside_a_held_token(async |tx| {
        let revoked = tx.revoke_first_party("app").await.expect("revoked");
        assert_eq!(1, revoked);
    }))
    .await;
}
