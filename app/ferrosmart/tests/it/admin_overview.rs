// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The overview's counts through the admin API against a real PostgreSQL
//! (#1294): each count read from a seeded store, the answer held to its
//! OpenAPI schema, and the guard's refusals.

use ferrosmart::store::audit::AuditRow;
use ferrosmart::store::grant::{Access, NewGrant};
use http::{Method, StatusCode};
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};

use crate::introspection::{ISSUER, Server, unique};
use crate::support::RESOURCE;

/// Reads the overview with `token`, held to the OpenAPI document.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn overview(server: &Server, token: &str) -> Value {
    let described = crate::openapi::served(server).await;
    let answer = server
        .call(Method::GET, "/admin/overview", None, Some(token))
        .await;
    assert_eq!(StatusCode::OK, answer.0, "{}", answer.2);
    crate::openapi::holds(
        &described,
        "get",
        "/admin/overview",
        "application/json",
        &answer,
    );
    answer.2
}

/// Stores a record of `kind` with `outcome`, `ago` before now.
async fn recorded(server: &Server, kind: &'static str, outcome: &'static str, ago: SignedDuration) {
    let at = Timestamp::now().checked_sub(ago).expect("a time in range");
    server
        .store
        .record_audit(&AuditRow {
            recorded_at: at.to_string(),
            kind,
            outcome,
            subject: None,
            client_id: None,
            document: String::from("{\"resourceType\":\"AuditEvent\"}"),
        })
        .await
        .expect("stored");
}

/// Records a grant of `app` for `subject` with `access`, holding live
/// access through a refresh token; returns its id.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn granted(server: &Server, subject: &str, access: Access) -> String {
    let id = unique();
    server
        .store
        .create_grant(&NewGrant {
            id: &id,
            client_id: "app",
            subject,
            fhir_user: None,
            audience: RESOURCE,
            scope: "openid launch patient/Observation.rs",
            context: &json!({}),
            auth_time: Some(Timestamp::now().as_second()),
            access: Some(access),
            upstream_session: None,
            basis: Some("page"),
            roles: &[],
            acr: None,
            dpop_jkt: None,
            person_claims: None,
            upstream_login: None,
            upstream_provider: None,
            own_patient: false,
            asks_record: false,
        })
        .await
        .expect("recorded");
    server.refresh(&id, 3600).await;
    id
}

/// Returns the count at `pointer` in `after` less the one in `before`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn grew(before: &Value, after: &Value, pointer: &str) -> i64 {
    let at = |value: &Value| {
        value
            .pointer(pointer)
            .and_then(Value::as_i64)
            .expect("a count at the pointer")
    };
    at(after) - at(before)
}

#[tokio::test]
async fn each_count_is_read_from_the_store() {
    let server = Server::start().await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    let before = overview(&server, &admin).await;

    let hour = SignedDuration::from_hours(1);
    let week_and_half_day = SignedDuration::from_hours(7 * 24 + 12);
    for _ in 0..3 {
        recorded(&server, "login", "0", hour).await;
        recorded(&server, "token", "0", hour).await;
    }
    recorded(&server, "login", "8", hour).await;
    recorded(&server, "login", "0", SignedDuration::from_hours(3 * 24)).await;
    recorded(&server, "login", "0", week_and_half_day).await;
    recorded(&server, "token", "0", week_and_half_day).await;
    recorded(&server, "token", "4", hour).await;
    recorded(&server, "token", "4", hour).await;
    recorded(&server, "token", "4", week_and_half_day).await;
    recorded(&server, "refresh-unanswered", "0", hour).await;
    recorded(&server, "refresh-unanswered", "0", hour).await;
    recorded(&server, "refresh-unanswered", "0", week_and_half_day).await;
    recorded(&server, "launch-registered", "0", hour).await;
    recorded(
        &server,
        "launch-registered",
        "0",
        SignedDuration::from_hours(2 * 24),
    )
    .await;

    let (status, _, body) = server
        .call(
            Method::POST,
            "/admin/clients/app/disable",
            None,
            Some(&admin),
        )
        .await;
    assert!(status.is_success(), "{body}");

    let after = overview(&server, &admin).await;
    assert_eq!(3, grew(&before, &after, "/sign_ins/last_24h"), "{after}");
    assert_eq!(1, grew(&before, &after, "/sign_ins/week_before"), "{after}");
    assert_eq!(3, grew(&before, &after, "/tokens/last_24h"), "{after}");
    assert_eq!(1, grew(&before, &after, "/tokens/week_before"), "{after}");
    assert_eq!(2, grew(&before, &after, "/refused/last_24h"), "{after}");
    assert_eq!(1, grew(&before, &after, "/refused/week_before"), "{after}");
    assert_eq!(2, grew(&before, &after, "/unanswered/last_24h"), "{after}");
    let week_before = grew(&before, &after, "/unanswered/week_before");
    assert_eq!(1, week_before, "{after}");
    assert_eq!(1, grew(&before, &after, "/launches/last_24h"), "{after}");
    assert_eq!(0, grew(&before, &after, "/clients/registered"), "{after}");
    assert_eq!(1, grew(&before, &after, "/clients/disabled"), "{after}");
    server.stop().await;
}

#[tokio::test]
async fn live_grants_and_the_people_holding_them_are_counted() {
    let server = Server::start().await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    let before = overview(&server, &admin).await;
    granted(&server, "alice", Access::Offline).await;
    granted(&server, "alice", Access::Online).await;
    granted(&server, "bob", Access::Offline).await;
    let revoked = granted(&server, "carol", Access::Offline).await;
    let (status, _, body) = server
        .call(
            Method::DELETE,
            &format!("/admin/subjects/carol/grants/{revoked}"),
            None,
            Some(&admin),
        )
        .await;
    assert!(status.is_success(), "{body}");
    let after = overview(&server, &admin).await;
    assert_eq!(3, grew(&before, &after, "/grants/live"), "{after}");
    assert_eq!(2, grew(&before, &after, "/grants/offline"), "{after}");
    assert_eq!(2, grew(&before, &after, "/people"), "{after}");
    server.stop().await;
}

/// Returns the tokens the series at `index` of `answer` counts.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn total(answer: &Value, index: usize) -> i64 {
    answer
        .pointer(&format!("/issued/{index}/counts"))
        .and_then(Value::as_array)
        .expect("counts")
        .iter()
        .filter_map(Value::as_i64)
        .sum()
}

#[tokio::test]
async fn the_issued_series_counts_each_token_in_its_hour() {
    let server = Server::start().await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    let before = overview(&server, &admin).await;
    recorded(&server, "token", "0", SignedDuration::from_hours(3)).await;
    recorded(&server, "token", "4", SignedDuration::from_hours(3)).await;
    recorded(&server, "token", "0", SignedDuration::from_hours(31 * 24)).await;
    let after = overview(&server, &admin).await;
    for (index, period) in ["24h", "7d", "30d"].into_iter().enumerate() {
        assert_eq!(json!(period), after["issued"][index]["period"]);
        assert_eq!(
            1,
            total(&after, index) - total(&before, index),
            "{period}: {after}"
        );
    }
    server.stop().await;
}

#[tokio::test]
async fn the_overview_is_refused_without_the_admin_scope() {
    let server = Server::start().await;
    let (status, _, _) = server
        .call(Method::GET, "/admin/overview", None, None)
        .await;
    assert_eq!(StatusCode::UNAUTHORIZED, status);
    let person = server
        .own_token("portal", "operator-bob", "openid user/Observation.rs", true)
        .await;
    let (status, _, body) = server
        .call(Method::GET, "/admin/overview", None, Some(&person))
        .await;
    assert_eq!(StatusCode::FORBIDDEN, status, "{body}");
    server.stop().await;
}
