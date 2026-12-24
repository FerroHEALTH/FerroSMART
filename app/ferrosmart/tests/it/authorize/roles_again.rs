// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! Lasting access that rests on a role follows the role
//! (`docs/architecture.md` §13.6 item 15): a refresh asks the provider who
//! the person is now (RFC 6749 §6; OpenID Connect Core 1.0 §12), and a
//! provider that cannot be asked leaves it twelve hours.

use super::*;

/// The refresh token the provider issues with the login.
const UPSTREAM: &str = "synthetic-upstream-refresh-1";

/// The second role of these cases and what it gives.
const PHARMACIST: &str =
    "[[ferrosmart.role]]\nname = \"pharmacist\"\nscopes = [\"user/Patient.rs\"]\n";

/// The scope each launch of these cases is granted.
const GRANTED: &str = "openid fhirUser user/Observation.rs user/Patient.rs offline_access";

/// Launches an app with `offline_access` for a person holding `roles`, at a
/// provider that issues `upstream` with the login.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn launched(upstream: Option<&'static str>, roles: &[&str]) -> (Smart, Value) {
    let mut provider = Provider::start().await;
    provider.refresh_token = upstream;
    let over = Over {
        grants: "[\"authorization_code\", \"refresh_token\"]",
        ceiling: "[\"openid\", \"fhirUser\", \"user/Observation.rs\", \"user/Patient.rs\", \"offline_access\"]",
        resource: PHARMACIST,
        ..Over::default()
    };
    let smart = Smart::serving_at(provider, over).await;
    let (cookie, back) = smart
        .login_holding(&[("scope", GRANTED)], roles, ("synthetic-person", PERSON))
        .await;
    let challenge = smart.challenged(&cookie, &back).await;
    let accepted = if roles.is_empty() {
        json!({ "scope": "" })
    } else {
        json!({ "scope": "user/Observation.rs user/Patient.rs" })
    };
    let back = smart.accept((&cookie, &challenge), &accepted).await;
    let body = smart.redeem(&back).await;
    (smart, body)
}

/// Mounts the provider's one answer to a refresh with `sent`: an ID Token of
/// the person holding `roles`, and the rotated token `next`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn holds_now(smart: &Smart, sent: &str, roles: &[&str], next: &str) {
    let id_token = smart
        .provider
        .id_token(&json!({ "sub": "synthetic-person", "roles": roles }));
    let answer = json!({
        "access_token": "synthetic-upstream-token", "token_type": "Bearer",
        "expires_in": 300, "id_token": id_token, "refresh_token": next
    });
    answers(
        smart,
        sent,
        ResponseTemplate::new(200).set_body_json(answer),
    )
    .await;
}

/// Mounts the provider's one answer `answer` to a refresh with `sent`.
async fn answers(smart: &Smart, sent: &str, answer: ResponseTemplate) {
    Mock::given(matchers::method("POST"))
        .and(matchers::path("/token"))
        .and(matchers::body_string_contains("grant_type=refresh_token"))
        .and(matchers::body_string_contains(format!(
            "refresh_token={sent}&"
        )))
        .respond_with(answer)
        .up_to_n_times(1)
        .expect(1)
        .mount(&smart.provider.server)
        .await;
}

/// Returns the refresh token of `body`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn token_of(body: &Value) -> &str {
    body["refresh_token"].as_str().expect("a refresh token")
}

/// Returns the claims of the access token of `body`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn access_of(body: &Value) -> Value {
    let token = body["access_token"].as_str().expect("a token");
    jsonwebtoken::dangerous::insecure_decode_claims(token).expect("claims")
}

/// Checks that a refresh with the token of `body` ends the grant, with every
/// token under it.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn ends(smart: &Smart, body: &Value) {
    let (status, refused) = refresh(smart, token_of(body)).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(json!("invalid_grant"), refused["error"], "{refused}");
    let claims = access_of(body);
    let jti = claims["jti"].as_str().expect("a jti");
    let revoked = smart.store.revoked(jti).await.expect("read");
    assert!(revoked, "the access token ends with the grant");
    let happened = crate::support::events(&records(&smart.store).await);
    assert!(
        happened.contains(&String::from("refresh-ended")),
        "{happened:?}"
    );
}

/// Runs `statement` on the database of `smart` and returns how many rows it
/// changed.
async fn run(smart: &Smart, statement: &'static str) -> u64 {
    use sqlx::Connection as _;
    let url = secrecy::ExposeSecret::expose_secret(&smart.database.url);
    let mut connection = sqlx::PgConnection::connect(url).await.expect("connects");
    sqlx::query(statement)
        .execute(&mut connection)
        .await
        .expect("runs")
        .rows_affected()
}

/// Moves the grant of `smart` thirteen hours back, past the twelve a grant
/// nobody can be asked about lasts.
async fn made_long_ago(smart: &Smart) {
    let moved = "UPDATE authorization_grant SET created_at = created_at - interval '13 hours' \
                 WHERE access = 'offline'";
    assert_eq!(1, run(smart, moved).await, "the grant moves");
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_lost_role_takes_its_scopes_and_never_comes_back_by_a_refresh() {
    let (smart, body) = launched(Some(UPSTREAM), &["clinician", "pharmacist"]).await;
    assert_eq!(json!(GRANTED), body["scope"]);
    holds_now(
        &smart,
        UPSTREAM,
        &["clinician"],
        "synthetic-upstream-refresh-2",
    )
    .await;
    let (status, less) = refresh(&smart, token_of(&body)).await;
    assert_eq!(StatusCode::OK, status, "{less}");
    let left = json!("openid fhirUser user/Observation.rs offline_access");
    assert_eq!(left, less["scope"]);
    assert_eq!(json!(["clinician"]), access_of(&less)["roles"]);
    // NOTE: OAuth 2.1 draft §4.3.1, a refresh gives no scope not granted before.
    holds_now(
        &smart,
        "synthetic-upstream-refresh-2",
        &["clinician", "pharmacist"],
        "synthetic-upstream-refresh-3",
    )
    .await;
    let (status, same) = refresh(&smart, token_of(&less)).await;
    assert_eq!(StatusCode::OK, status, "{same}");
    assert_eq!(left, same["scope"]);
    assert_eq!(json!(["clinician"]), access_of(&same)["roles"]);
    smart.stop().await;
}

#[tokio::test]
async fn the_last_role_lost_ends_the_grant() {
    let (smart, body) = launched(Some(UPSTREAM), &["clinician", "pharmacist"]).await;
    holds_now(
        &smart,
        UPSTREAM,
        &["reception"],
        "synthetic-upstream-refresh-2",
    )
    .await;
    ends(&smart, &body).await;
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_login_that_ended_at_the_provider_ends_the_grant() {
    let (smart, body) = launched(Some(UPSTREAM), &["clinician", "pharmacist"]).await;
    // NOTE: RFC 6749 §5.2, invalid_grant: the refresh token is invalid, expired or revoked.
    let gone = ResponseTemplate::new(400).set_body_json(json!({ "error": "invalid_grant" }));
    answers(&smart, UPSTREAM, gone).await;
    ends(&smart, &body).await;
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_provider_that_fails_gives_no_token_and_leaves_the_refresh_token_unused() {
    let (smart, body) = launched(Some(UPSTREAM), &["clinician", "pharmacist"]).await;
    answers(&smart, UPSTREAM, ResponseTemplate::new(503)).await;
    let (status, failed) = refresh(&smart, token_of(&body)).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{failed}");
    assert_eq!(json!("server_error"), failed["error"]);
    holds_now(
        &smart,
        UPSTREAM,
        &["clinician", "pharmacist"],
        "synthetic-upstream-refresh-2",
    )
    .await;
    let (status, renewed) = refresh(&smart, token_of(&body)).await;
    assert_eq!(StatusCode::OK, status, "{renewed}");
    assert_eq!(json!(GRANTED), renewed["scope"]);
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_answer_that_names_no_roles_leaves_the_grant_twelve_hours() {
    let (smart, body) = launched(Some(UPSTREAM), &["clinician", "pharmacist"]).await;
    // NOTE: OpenID Connect Core 1.0 §12.2, the answer might not contain an id_token.
    let silent = |next: &str| {
        ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "synthetic-upstream-token", "token_type": "Bearer",
            "refresh_token": next
        }))
    };
    answers(&smart, UPSTREAM, silent("synthetic-upstream-refresh-2")).await;
    let (status, renewed) = refresh(&smart, token_of(&body)).await;
    assert_eq!(StatusCode::OK, status, "{renewed}");
    assert_eq!(json!(GRANTED), renewed["scope"]);
    made_long_ago(&smart).await;
    let last = silent("synthetic-upstream-refresh-3");
    answers(&smart, "synthetic-upstream-refresh-2", last).await;
    ends(&smart, &renewed).await;
    smart.stop().await;
}

#[tokio::test]
async fn a_provider_that_cannot_be_asked_leaves_a_role_twelve_hours_and_no_role_its_own_life() {
    let (smart, body) = launched(None, &["clinician", "pharmacist"]).await;
    let (status, renewed) = refresh(&smart, token_of(&body)).await;
    assert_eq!(StatusCode::OK, status, "{renewed}");
    let within = "UPDATE refresh_token SET expires_at = expires_at \
                  WHERE expires_at <= now() + interval '12 hours'";
    assert_eq!(
        2,
        run(&smart, within).await,
        "both lapse within twelve hours"
    );
    made_long_ago(&smart).await;
    ends(&smart, &renewed).await;
    smart.stop().await;

    let (smart, body) = launched(None, &[]).await;
    made_long_ago(&smart).await;
    let (status, renewed) = refresh(&smart, token_of(&body)).await;
    assert_eq!(StatusCode::OK, status, "no role, no limit: {renewed}");
    let beyond = "UPDATE refresh_token SET expires_at = expires_at \
                  WHERE expires_at > now() + interval '29 days'";
    assert_eq!(2, run(&smart, beyond).await, "thirty days unused");
    smart.stop().await;
}

#[tokio::test]
async fn the_store_keeps_no_upstream_token_it_could_use() {
    let (smart, _) = launched(Some(UPSTREAM), &["clinician", "pharmacist"]).await;
    let sealed = "UPDATE authorization_grant SET upstream_login = upstream_login \
                  WHERE access = 'offline' AND upstream_login IS NOT NULL \
                  AND upstream_login NOT LIKE '%synthetic%'";
    assert_eq!(1, run(&smart, sealed).await);
    let left = "UPDATE pending_authorization SET upstream_login = upstream_login \
                WHERE upstream_login IS NOT NULL";
    assert_eq!(0, run(&smart, left).await, "gone with the request");
    smart.stop().await;
    let (smart, _) = launched(Some(UPSTREAM), &[]).await;
    let kept = "UPDATE authorization_grant SET upstream_login = upstream_login \
                WHERE upstream_login IS NOT NULL";
    assert_eq!(0, run(&smart, kept).await, "no role, nothing kept");
    smart.stop().await;
}
