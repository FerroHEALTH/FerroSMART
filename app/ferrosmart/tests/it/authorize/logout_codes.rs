// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A logout ends the authorization codes of the person nobody redeemed and
//! the requests they have not answered, with their online access (OpenID
//! Connect RP-Initiated Logout 1.0 §2; `docs/architecture.md` §13.6 item 7).
//! No specification governs the codes and the requests: our own design.

use super::logout::{SID, decide, with_sid};
use super::onward_resource::{code_for, redeemed};
use super::withdrawal::connected;
use super::*;

/// The openEHR base the person signs in at.
const TASK: &str = "https://task.example.org/openehr/v1";
/// What the person grants.
const SCOPE: &str = "openid user/composition-*.r";
/// The person who signs out.
const LEAVES: (&str, &str) = ("synthetic-leaves", "Practitioner/synthetic-1");
/// Another person, who stays.
const STAYS: (&str, &str) = ("synthetic-stays", "Practitioner/synthetic-2");

/// Returns a code of `person` the app has not redeemed.
async fn code_of(smart: &Smart, person: (&str, &str)) -> String {
    code_for(smart, (TASK, SCOPE), &["clinician"], person).await
}

/// Asserts that the app gets no access for `code`.
async fn ended(smart: &Smart, code: &str) {
    let (status, body) = redeemed(smart, code).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{body}");
    assert_eq!(Some(&json!("invalid_grant")), body.get("error"), "{body}");
}

/// Asserts that the app gets access for `code`.
async fn stands(smart: &Smart, code: &str) {
    let (status, body) = redeemed(smart, code).await;
    assert_eq!(StatusCode::OK, status, "{body}");
}

/// Logs `person` in and returns the cookie and the challenge of the consent
/// page, which waits for the answer.
async fn waiting(smart: &Smart, person: (&str, &str)) -> (String, String) {
    let path = authorize_path(&[("aud", TASK), ("scope", SCOPE), ("prompt", "consent")]);
    let (cookie, back) = smart.login_through(&path, &["clinician"], person).await;
    let challenge = smart.challenged(&cookie, &back).await;
    (cookie, challenge)
}

/// Asserts that the consent page of `challenge` takes no answer.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn unanswerable(smart: &Smart, (_, challenge): &(String, String)) {
    let ui = smart.token("ui", "system/interaction").await;
    let path = route(challenge, "/accept");
    let (status, _, body) = smart
        .api(&path, Some(&ui), Some(&json!({ "scope": SCOPE })))
        .await;
    assert_eq!(StatusCode::NOT_FOUND, status, "{body}");
}

/// Asserts that the consent page of `held` takes the answer, which gives the
/// app access.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn answerable(smart: &Smart, held: &(String, String)) {
    let back = smart
        .accept((&held.0, &held.1), &json!({ "scope": SCOPE }))
        .await;
    stands(smart, &param(&back, "code").expect("a code")).await;
}

/// Logs the person `hint` names out at FerroSMART, as they confirm it.
pub(super) async fn log_out(smart: &Smart, hint: &str) {
    let (cookie, challenge) =
        interaction_logout::to_logout_with(smart, &[("id_token_hint", hint)]).await;
    let (status, _) = decide(smart, (&cookie, &challenge), true).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "the logout succeeds");
}

/// Sends the provider's notice that the session [`SID`] ended.
async fn notice(smart: &Smart) {
    let issuer: String =
        url::form_urlencoded::byte_serialize(smart.provider.server.uri().as_bytes()).collect();
    let path = format!("/frontchannel-logout?iss={issuer}&sid={SID}");
    let (status, _, _) = smart.get(&path, None).await;
    assert_eq!(StatusCode::OK, status, "the logout succeeds");
}

#[tokio::test]
async fn a_logout_at_ferrosmart_ends_the_person_s_unanswered_requests() {
    let smart = onward_write::platform().await;
    let (_, signed_in) = redeemed(&smart, &code_of(&smart, LEAVES).await).await;
    let request = waiting(&smart, LEAVES).await;
    let other = waiting(&smart, STAYS).await;
    log_out(&smart, signed_in["id_token"].as_str().expect("an ID Token")).await;
    unanswerable(&smart, &request).await;
    answerable(&smart, &other).await;
    answerable(&smart, &waiting(&smart, LEAVES).await).await;
    smart.stop().await;
}

#[tokio::test]
async fn an_administrator_s_end_of_the_sessions_ends_the_person_s_unanswered_requests() {
    let smart = onward_write::platform().await;
    let (_, signed_in) = redeemed(&smart, &code_of(&smart, LEAVES).await).await;
    let subject = jwt_claims(&signed_in, "access_token")["sub"].clone();
    let request = waiting(&smart, LEAVES).await;
    let other = waiting(&smart, STAYS).await;
    let mut tx = smart.store.begin().await.expect("begins");
    tx.end_sessions(subject.as_str().expect("a sub"))
        .await
        .expect("ends");
    commit(tx).await;
    unanswerable(&smart, &request).await;
    answerable(&smart, &other).await;
    smart.stop().await;
}

#[tokio::test]
async fn a_logout_at_the_provider_ends_the_unanswered_requests_of_its_session() {
    let smart = onward_write::platform().await;
    let request = waiting(&smart, LEAVES).await;
    with_sid(&smart).await;
    let later = waiting(&smart, LEAVES).await;
    notice(&smart).await;
    unanswerable(&smart, &request).await;
    answerable(&smart, &later).await;
    smart.stop().await;
}

#[tokio::test]
async fn a_logout_at_ferrosmart_ends_the_person_s_codes() {
    let smart = onward_write::platform().await;
    let (_, signed_in) = redeemed(&smart, &code_of(&smart, LEAVES).await).await;
    let code = code_of(&smart, LEAVES).await;
    let other = code_of(&smart, STAYS).await;
    log_out(&smart, signed_in["id_token"].as_str().expect("an ID Token")).await;
    ended(&smart, &code).await;
    stands(&smart, &other).await;
    stands(&smart, &code_of(&smart, LEAVES).await).await;
    smart.stop().await;
}

#[tokio::test]
async fn an_administrator_s_end_of_the_sessions_ends_the_person_s_codes() {
    let smart = onward_write::platform().await;
    let (_, signed_in) = redeemed(&smart, &code_of(&smart, LEAVES).await).await;
    let subject = jwt_claims(&signed_in, "access_token")["sub"].clone();
    let code = code_of(&smart, LEAVES).await;
    let other = code_of(&smart, STAYS).await;
    let mut tx = smart.store.begin().await.expect("begins");
    tx.end_sessions(subject.as_str().expect("a sub"))
        .await
        .expect("ends");
    commit(tx).await;
    ended(&smart, &code).await;
    stands(&smart, &other).await;
    smart.stop().await;
}

// NOTE: OpenID Connect Front-Channel Logout 1.0 §2, the notice names one session, whose
// codes end with it; a later login is another session.
#[tokio::test]
async fn a_logout_at_the_provider_ends_the_codes_of_its_session() {
    let smart = onward_write::platform().await;
    let code = code_of(&smart, LEAVES).await;
    with_sid(&smart).await;
    let later = code_of(&smart, LEAVES).await;
    notice(&smart).await;
    ended(&smart, &code).await;
    stands(&smart, &later).await;
    smart.stop().await;
}

/// The advisory lock the triggers wait for. The schema is the case's own, so
/// no other case of the shared database takes it.
const CASE_LOCK: &str = "current_schema()::regnamespace::oid::bigint";

/// Holds every code at its storing until [`CASE_LOCK`] is free.
pub(super) const HELD_CODES: [&str; 2] = [
    "CREATE FUNCTION hold_code() RETURNS trigger LANGUAGE plpgsql AS \
     'BEGIN PERFORM pg_advisory_xact_lock(current_schema()::regnamespace::oid::bigint); \
      RETURN NULL; END'",
    "CREATE TRIGGER hold_code AFTER INSERT ON authorization_code \
     FOR EACH ROW EXECUTE FUNCTION hold_code()",
];

/// Holds every grant before it is stored until [`CASE_LOCK`] is free.
pub(super) const HELD_GRANTS: [&str; 2] = [
    "CREATE FUNCTION hold_grant() RETURNS trigger LANGUAGE plpgsql AS \
     'BEGIN PERFORM pg_advisory_xact_lock(current_schema()::regnamespace::oid::bigint); \
      RETURN NEW; END'",
    "CREATE TRIGGER hold_grant BEFORE INSERT ON authorization_grant \
     FOR EACH ROW EXECUTE FUNCTION hold_grant()",
];

/// Holds what drops the codes, once it dropped the requests, until
/// [`CASE_LOCK`] is free.
pub(super) const HELD_ENDINGS: [&str; 2] = [
    "CREATE FUNCTION hold_ending() RETURNS trigger LANGUAGE plpgsql AS \
     'BEGIN PERFORM pg_advisory_xact_lock(current_schema()::regnamespace::oid::bigint); \
      RETURN NULL; END'",
    "CREATE TRIGGER hold_ending BEFORE DELETE ON authorization_code \
     FOR EACH STATEMENT EXECUTE FUNCTION hold_ending()",
];

/// Refuses to store a code.
const REFUSED_CODES: [&str; 2] = [
    "CREATE FUNCTION refuse_code() RETURNS trigger LANGUAGE plpgsql AS \
     'BEGIN RAISE EXCEPTION ''no code is stored''; END'",
    "CREATE TRIGGER refuse_code BEFORE INSERT ON authorization_code \
     FOR EACH ROW EXECUTE FUNCTION refuse_code()",
];

/// Runs `statements` on `connection`.
async fn run(connection: &mut sqlx::PgConnection, statements: &[&'static str]) {
    for statement in statements {
        sqlx::query(*statement)
            .execute(&mut *connection)
            .await
            .expect("runs");
    }
}

/// Runs `statement` on `connection` and returns the backend it gives.
async fn backend(connection: &mut sqlx::PgConnection, statement: String) -> Option<i32> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(statement))
        .fetch_optional(connection)
        .await
        .expect("read")
}

/// Waits until a statement waits for the backend `holder`, and returns the
/// backend that runs it. A statement that waits for another one does not count.
pub(super) async fn waiting_for(watching: &mut sqlx::PgConnection, holder: i32) -> i32 {
    let statement =
        format!("SELECT pid FROM pg_stat_activity WHERE {holder} = ANY (pg_blocking_pids(pid))");
    let reached = async {
        loop {
            if let Some(waiting) = backend(watching, statement.clone()).await {
                return waiting;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), reached)
        .await
        .expect("a statement waits for the backend")
}

/// Runs `first` until it stands at what the statements `held` hold, then
/// `second` until it waits for `first`, and lets both finish. Returns what
/// `first` gave.
pub(super) async fn in_order<T>(
    smart: &Smart,
    held: &[&'static str],
    first: impl Future<Output = T>,
    second: impl Future<Output = ()>,
) -> T {
    let mut holding = connected(smart).await;
    run(&mut holding, held).await;
    let holder = backend(
        &mut holding,
        format!("SELECT pg_backend_pid() FROM pg_advisory_lock({CASE_LOCK})"),
    )
    .await
    .expect("the lock is taken");
    let mut watching = connected(smart).await;
    let between = async {
        let standing = waiting_for(&mut watching, holder).await;
        let mut second = std::pin::pin!(second);
        let waits = tokio::select! {
            () = &mut second => false,
            _ = waiting_for(&mut watching, standing) => true,
        };
        assert!(waits, "the second waits for the first");
        sqlx::Connection::close(holding).await.expect("closes");
        second.await;
    };
    let (given, ()) = tokio::join!(first, between);
    given
}

/// Answers the consent page of `held` and returns the code the app gets.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn answered(smart: &Smart, held: &(String, String)) -> String {
    let back = smart
        .accept((&held.0, &held.1), &json!({ "scope": SCOPE }))
        .await;
    param(&back, "code").expect("a code")
}

/// Disables the app as an administrator does.
async fn disable(smart: &Smart) {
    let mut tx = smart.store.begin().await.expect("begins");
    tx.disable_client("app").await.expect("disabled");
    commit(tx).await;
}

/// Asserts that the app has no code.
pub(super) async fn no_code(smart: &Smart) {
    let codes: i64 = sqlx::query_scalar("SELECT count(*) FROM authorization_code")
        .fetch_one(&mut connected(smart).await)
        .await
        .expect("counted");
    assert_eq!(0, codes, "the client keeps no code");
}

/// Ends the sessions of `subject` as an administrator does.
async fn end_sessions(smart: &Smart, subject: &str) {
    let mut tx = smart.store.begin().await.expect("begins");
    tx.end_sessions(subject).await.expect("ends");
    commit(tx).await;
}

#[tokio::test]
async fn a_logout_at_ferrosmart_ends_a_code_that_is_being_stored() {
    let smart = onward_write::platform().await;
    let (_, signed_in) = redeemed(&smart, &code_of(&smart, LEAVES).await).await;
    let hint = signed_in["id_token"].as_str().expect("an ID Token");
    let request = waiting(&smart, LEAVES).await;
    let code = in_order(
        &smart,
        &HELD_CODES,
        answered(&smart, &request),
        log_out(&smart, hint),
    )
    .await;
    ended(&smart, &code).await;
    smart.stop().await;
}

#[tokio::test]
async fn an_administrator_s_end_of_the_sessions_ends_a_code_that_is_being_stored() {
    let smart = onward_write::platform().await;
    let (_, signed_in) = redeemed(&smart, &code_of(&smart, LEAVES).await).await;
    let claims = jwt_claims(&signed_in, "access_token");
    let subject = claims["sub"].as_str().expect("a sub");
    let request = waiting(&smart, LEAVES).await;
    let ending = end_sessions(&smart, subject);
    let code = in_order(&smart, &HELD_CODES, answered(&smart, &request), ending).await;
    ended(&smart, &code).await;
    smart.stop().await;
}

#[tokio::test]
async fn a_logout_at_the_provider_ends_a_code_that_is_being_stored() {
    let smart = onward_write::platform().await;
    let request = waiting(&smart, LEAVES).await;
    with_sid(&smart).await;
    let code = in_order(
        &smart,
        &HELD_CODES,
        answered(&smart, &request),
        notice(&smart),
    )
    .await;
    ended(&smart, &code).await;
    smart.stop().await;
}

// NOTE: PostgreSQL 19 §13.3.2, a foreign key takes FOR KEY SHARE, which only FOR UPDATE
// blocks: the logout holds the session and waits for the code, the redemption the reverse.
#[tokio::test]
async fn a_logout_beside_a_redemption_lets_both_finish() {
    let smart = onward_write::platform().await;
    let code = code_of(&smart, LEAVES).await;
    with_sid(&smart).await;
    let redemption = redeemed(&smart, &code);
    let (status, body) = in_order(&smart, &HELD_GRANTS, redemption, notice(&smart)).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let live: i64 =
        sqlx::query_scalar("SELECT count(*) FROM upstream_session WHERE ended_at IS NULL")
            .fetch_one(&mut connected(&smart).await)
            .await
            .expect("counted");
    assert_eq!(0, live, "the session has ended");
    smart.stop().await;
}

// NOTE: docs/architecture.md §13.6 item 6, the administrator's registration answers for a
// professional with no page, so the code follows the login at once.
#[tokio::test]
async fn an_end_of_the_sessions_ends_a_code_that_is_being_stored_with_no_page() {
    let smart = onward_write::platform().await;
    let (_, signed_in) = redeemed(&smart, &code_of(&smart, LEAVES).await).await;
    let claims = jwt_claims(&signed_in, "access_token");
    let subject = claims["sub"].as_str().expect("a sub");
    let path = authorize_path(&[("aud", TASK), ("scope", SCOPE)]);
    let login = smart.login_through(&path, &["clinician"], LEAVES);
    let (_, back) = in_order(&smart, &HELD_CODES, login, end_sessions(&smart, subject)).await;
    ended(&smart, &param(&back, "code").expect("a code with no page")).await;
    smart.stop().await;
}

#[tokio::test]
async fn disabling_a_client_ends_a_code_that_is_being_stored() {
    let smart = onward_write::platform().await;
    let request = waiting(&smart, LEAVES).await;
    let answer = answered(&smart, &request);
    in_order(&smart, &HELD_CODES, answer, disable(&smart)).await;
    no_code(&smart).await;
    smart.stop().await;
}

#[tokio::test]
async fn an_answer_beside_the_disabling_of_its_client_finds_no_request() {
    let smart = onward_write::platform().await;
    let request = waiting(&smart, LEAVES).await;
    let answer = unanswerable(&smart, &request);
    in_order(&smart, &HELD_ENDINGS, disable(&smart), answer).await;
    no_code(&smart).await;
    smart.stop().await;
}

#[tokio::test]
async fn an_answer_beside_the_end_of_the_sessions_finds_no_request() {
    let smart = onward_write::platform().await;
    let (_, signed_in) = redeemed(&smart, &code_of(&smart, LEAVES).await).await;
    let claims = jwt_claims(&signed_in, "access_token");
    let subject = claims["sub"].as_str().expect("a sub");
    let request = waiting(&smart, LEAVES).await;
    let ending = end_sessions(&smart, subject);
    let answer = unanswerable(&smart, &request);
    in_order(&smart, &HELD_ENDINGS, ending, answer).await;
    smart.stop().await;
}

#[tokio::test]
async fn a_code_of_a_session_that_ended_is_refused() {
    let smart = onward_write::platform().await;
    let code = code_of(&smart, LEAVES).await;
    run(
        &mut connected(&smart).await,
        &["UPDATE upstream_session SET ended_at = now()"],
    )
    .await;
    let later = code_of(&smart, LEAVES).await;
    ended(&smart, &code).await;
    stands(&smart, &later).await;
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_request_whose_code_could_not_be_stored_is_over() {
    let smart = onward_write::platform().await;
    let (cookie, challenge) = waiting(&smart, LEAVES).await;
    let mut connection = connected(&smart).await;
    run(&mut connection, &REFUSED_CODES).await;
    let back = smart
        .accept((&cookie, &challenge), &json!({ "scope": SCOPE }))
        .await;
    assert_eq!(Some("server_error"), param(&back, "error").as_deref());
    let requests: i64 = sqlx::query_scalar("SELECT count(*) FROM pending_authorization")
        .fetch_one(&mut connection)
        .await
        .expect("counted");
    assert_eq!(0, requests, "the request is over");
    smart.stop().await;
}
