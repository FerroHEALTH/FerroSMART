// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! Lasting access that rests on a role follows the role
//! (`docs/architecture.md` §13.6 item 15): a refresh asks the provider who
//! the person is now (RFC 6749 §6; OpenID Connect Core 1.0 §12), and a
//! provider that cannot be asked leaves it twelve hours.

use super::*;

/// The refresh token the provider issues with the login.
pub(super) const UPSTREAM: &str = "synthetic-upstream-refresh-1";

/// The second role of these cases and what it gives.
const PHARMACIST: &str =
    "[[ferrosmart.role]]\nname = \"pharmacist\"\nscopes = [\"user/Patient.rs\"]\n";

/// The scope each launch of these cases is granted.
pub(super) const GRANTED: &str =
    "openid fhirUser user/Observation.rs user/Patient.rs offline_access";

/// Launches an app with `offline_access` for a person holding `roles`, at a
/// provider that issues `upstream` with the login.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) async fn launched(upstream: Option<&'static str>, roles: &[&str]) -> (Smart, Value) {
    launched_at(Provider::start().await, upstream, roles).await
}

/// Launches an app as [`launched`] does, at `provider`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) async fn launched_at(
    mut provider: Provider,
    upstream: Option<&'static str>,
    roles: &[&str],
) -> (Smart, Value) {
    provider.refresh_token = upstream;
    let over = Over {
        grants: "[\"authorization_code\", \"refresh_token\"]",
        ceiling: "[\"openid\", \"fhirUser\", \"user/Observation.rs\", \"user/Patient.rs\", \"patient/Observation.rs\", \"offline_access\"]",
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
pub(super) async fn holds_now(smart: &Smart, sent: &str, roles: &[&str], next: &str) {
    let person = json!({ "sub": "synthetic-person", "roles": roles });
    answers(smart, sent, renewed_as(smart, &person, next)).await;
}

/// Returns the provider's answer to a refresh: an ID Token with the claims
/// `person`, and the rotated token `next`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) fn renewed_as(smart: &Smart, person: &Value, next: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "access_token": "synthetic-upstream-token", "token_type": "Bearer",
        "expires_in": 300, "id_token": smart.provider.id_token(person), "refresh_token": next
    }))
}

/// Mounts the provider's one answer `answer` to a refresh with `sent`.
pub(super) async fn answers(smart: &Smart, sent: &str, answer: ResponseTemplate) {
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
pub(super) fn token_of(body: &Value) -> &str {
    body.get("refresh_token")
        .and_then(Value::as_str)
        .expect("a refresh token")
}

/// Returns the claims of the access token of `body`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) fn access_of(body: &Value) -> Value {
    let token = body
        .get("access_token")
        .and_then(Value::as_str)
        .expect("a token");
    jsonwebtoken::dangerous::insecure_decode_claims(token).expect("claims")
}

/// Checks that a refresh with the token of `body` ends the grant, with every
/// token under it.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) async fn ends(smart: &Smart, body: &Value) {
    let (status, refused) = refresh(smart, token_of(body)).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(
        Some(&json!("invalid_grant")),
        refused.get("error"),
        "{refused}"
    );
    let claims = access_of(body);
    let jti = claims.get("jti").and_then(Value::as_str).expect("a jti");
    let revoked = smart.store.revoked(jti).await.expect("read");
    assert!(revoked, "the access token ends with the grant");
    let happened = events(&records(&smart.store).await);
    assert!(
        happened.contains(&String::from("refresh-ended")),
        "{happened:?}"
    );
}

/// Runs `statement` on the database of `smart` and returns how many rows it
/// changed.
pub(super) async fn run(smart: &Smart, statement: &'static str) -> u64 {
    use sqlx::Connection as _;
    let url = secrecy::ExposeSecret::expose_secret(&smart.database.url);
    let mut connection = sqlx::PgConnection::connect(url).await.expect("connects");
    sqlx::query(statement)
        .execute(&mut connection)
        .await
        .expect("runs")
        .rows_affected()
}

/// Moves the login of the grant of `smart` thirteen hours back, past the twelve a grant
/// nobody can be asked about lasts.
pub(super) async fn made_long_ago(smart: &Smart) {
    let moved = "UPDATE authorization_grant SET confirmed_at = confirmed_at - interval '13 hours' \
                 WHERE access = 'offline'";
    assert_eq!(1, run(smart, moved).await, "the grant moves");
}

#[tokio::test]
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
async fn a_provider_that_refuses_ferrosmart_gives_no_token_and_leaves_the_refresh_token_unused() {
    let (smart, body) = launched(Some(UPSTREAM), &["clinician", "pharmacist"]).await;
    // NOTE: RFC 6749 §5.2, invalid_client: about FerroSMART, and nothing about the person.
    let refusal = ResponseTemplate::new(401).set_body_json(json!({ "error": "invalid_client" }));
    answers(&smart, UPSTREAM, refusal).await;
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

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_id_token_with_no_role_claim_says_the_person_holds_none() {
    let (smart, body) = launched(Some(UPSTREAM), &["clinician", "pharmacist"]).await;
    let person = json!({ "sub": "synthetic-person" });
    let answer = renewed_as(&smart, &person, "synthetic-upstream-refresh-2");
    answers(&smart, UPSTREAM, answer).await;
    ends(&smart, &body).await;
    smart.stop().await;
}

// NOTE: OAuth 2.1 draft §4.3.1, a provider may spend a refresh token at its use, so the
// next one is kept before the UserInfo Endpoint is asked.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_userinfo_fault_after_the_provider_rotated_leaves_the_access() {
    let provider = Provider::start_naming(&json!({ "userinfo_endpoint": "/userinfo" })).await;
    let person = ResponseTemplate::new(200).set_body_json(json!({ "sub": "synthetic-person" }));
    for (answer, times) in [
        (person.clone(), 1),
        (ResponseTemplate::new(503), 1),
        (person, 9),
    ] {
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/userinfo"))
            .respond_with(answer)
            .up_to_n_times(times)
            .mount(&provider.server)
            .await;
    }
    let (smart, body) = launched_at(provider, Some(UPSTREAM), &["clinician", "pharmacist"]).await;
    let both = ["clinician", "pharmacist"];
    holds_now(&smart, UPSTREAM, &both, "synthetic-upstream-refresh-2").await;
    let (status, confirmed) = refresh(&smart, token_of(&body)).await;
    assert_eq!(StatusCode::OK, status, "the ID Token says it: {confirmed}");
    let happened = events(&records(&smart.store).await);
    let unanswered = String::from("refresh-unanswered");
    assert!(!happened.contains(&unanswered), "{happened:?}");
    holds_now(
        &smart,
        "synthetic-upstream-refresh-2",
        &both,
        "synthetic-upstream-refresh-3",
    )
    .await;
    let (status, renewed) = refresh(&smart, token_of(&confirmed)).await;
    assert_eq!(StatusCode::OK, status, "{renewed}");
    assert_eq!(json!(GRANTED), renewed["scope"]);
    smart.stop().await;
}

/// Waits until the provider of `smart` was asked with the refresh token
/// `sent`.
pub(super) async fn asked_with(smart: &Smart, sent: &str) {
    let sent = format!("refresh_token={sent}&");
    loop {
        let requests = smart.provider.server.received_requests().await;
        let asked = requests
            .expect("recorded")
            .iter()
            .any(|request| String::from_utf8_lossy(&request.body).contains(&sent));
        if asked {
            return;
        }
        tokio::task::yield_now().await;
    }
}

/// Returns `answer` after a second, while which a refresh is under way.
pub(super) fn slowly(answer: ResponseTemplate) -> ResponseTemplate {
    answer.set_delay(std::time::Duration::from_secs(1))
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_app_that_hangs_up_while_the_provider_answers_keeps_its_access() {
    let (smart, body) = launched(Some(UPSTREAM), &["clinician", "pharmacist"]).await;
    let person = json!({ "sub": "synthetic-person", "roles": ["clinician", "pharmacist"] });
    let answer = slowly(renewed_as(&smart, &person, "synthetic-upstream-refresh-2"));
    answers(&smart, UPSTREAM, answer).await;
    tokio::select! {
        answered = refresh(&smart, token_of(&body)) => panic!("answered: {answered:?}"),
        () = asked_with(&smart, UPSTREAM) => {}
    }
    holds_now(
        &smart,
        "synthetic-upstream-refresh-2",
        &["clinician", "pharmacist"],
        "synthetic-upstream-refresh-3",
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
async fn two_refreshes_at_once_both_lose_the_lost_role() {
    let (smart, body) = launched(Some(UPSTREAM), &["clinician", "pharmacist"]).await;
    let person = json!({ "sub": "synthetic-person", "roles": ["clinician"] });
    let first = slowly(renewed_as(&smart, &person, "synthetic-upstream-refresh-2"));
    answers(&smart, UPSTREAM, first).await;
    // Whether the second one still asks depends on which of the two goes on first.
    Mock::given(matchers::path("/token"))
        .and(matchers::body_string_contains(
            "refresh_token=synthetic-upstream-refresh-2&",
        ))
        .respond_with(renewed_as(&smart, &person, "synthetic-upstream-refresh-3"))
        .up_to_n_times(1)
        .mount(&smart.provider.server)
        .await;
    let token = token_of(&body);
    let (one, other) = tokio::join!(refresh(&smart, token), refresh(&smart, token));
    for (status, answer) in [&one, &other] {
        assert_eq!(StatusCode::OK, *status, "{answer}");
        assert_eq!(
            json!("openid fhirUser user/Observation.rs offline_access"),
            answer["scope"]
        );
        assert_eq!(json!(["clinician"]), access_of(answer)["roles"]);
    }
    assert_eq!(token_of(&one.1), token_of(&other.1), "one successor");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_revocation_while_the_provider_answers_ends_the_grant() {
    let (smart, body) = launched(Some(UPSTREAM), &["clinician", "pharmacist"]).await;
    let person = json!({ "sub": "synthetic-person", "roles": ["clinician", "pharmacist"] });
    // Well within PostgreSQL's `deadlock_timeout` of a second, so of the two that wait for
    // each other the revocation, which waited first, would be the one that fails.
    let answer = renewed_as(&smart, &person, "synthetic-upstream-refresh-2")
        .set_delay(std::time::Duration::from_millis(200));
    answers(&smart, UPSTREAM, answer).await;
    let presented = smart
        .store
        .refresh_token(&ferrosmart::authorize::sha256(token_of(&body)))
        .await
        .expect("reads")
        .expect("recorded");
    let revoking = async {
        asked_with(&smart, UPSTREAM).await;
        let mut tx = smart.store.begin().await.expect("begins");
        let live = tx.revoke_grant(&presented.grant.id).await;
        assert!(live.expect("the revocation is never the one that fails"));
        commit(tx).await;
    };
    let ((_, answered), ()) = tokio::join!(refresh(&smart, token_of(&body)), revoking);
    let left = answered.get("refresh_token").and_then(Value::as_str);
    let (status, refused) = refresh(&smart, left.unwrap_or(token_of(&body))).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(json!("invalid_grant"), refused["error"]);
    let kept = "UPDATE authorization_grant SET upstream_login = upstream_login \
                WHERE upstream_login IS NOT NULL";
    assert_eq!(
        0,
        run(&smart, kept).await,
        "nothing of the provider is kept"
    );
    smart.stop().await;
}

#[tokio::test]
async fn a_refresh_for_a_lost_scope_alone_leaves_the_token_for_the_rest() {
    let (smart, body) = launched(Some(UPSTREAM), &["clinician", "pharmacist"]).await;
    holds_now(
        &smart,
        UPSTREAM,
        &["clinician"],
        "synthetic-upstream-refresh-2",
    )
    .await;
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", token_of(&body)),
        ("client_id", "app"),
        ("scope", "user/Patient.rs"),
    ];
    let (status, _, refused) = smart.post("/token", &form, None).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert!(refused.contains("invalid_scope"), "{refused}");
    holds_now(
        &smart,
        "synthetic-upstream-refresh-2",
        &["clinician"],
        "synthetic-upstream-refresh-3",
    )
    .await;
    let (status, rest) = refresh(&smart, token_of(&body)).await;
    assert_eq!(StatusCode::OK, status, "{rest}");
    assert_eq!(
        json!("openid fhirUser user/Observation.rs offline_access"),
        rest["scope"]
    );
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_patient_scope_no_role_gives_stays_for_the_person_s_own_record_alone() {
    for (own, left) in [
        (
            "UPDATE authorization_grant SET own_patient = false, scope = scope || ' patient/Observation.rs'",
            false,
        ),
        (
            "UPDATE authorization_grant SET own_patient = true, scope = scope || ' patient/Observation.rs'",
            true,
        ),
    ] {
        let (smart, body) = launched(None, &["clinician", "pharmacist"]).await;
        assert_eq!(1, run(&smart, own).await);
        let (status, renewed) = refresh(&smart, token_of(&body)).await;
        assert_eq!(StatusCode::OK, status, "{renewed}");
        let scope = renewed
            .get("scope")
            .and_then(Value::as_str)
            .expect("a scope");
        assert_eq!(left, scope.contains("patient/Observation.rs"), "{scope}");
        smart.stop().await;
    }
}
