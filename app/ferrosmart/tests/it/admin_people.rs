// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The people, grants, tokens and upstream sessions across every person
//! through the admin API (#1387) against a real PostgreSQL: each a page by
//! position with how many match, held to its OpenAPI schema, and never a
//! token, a hash or the provider's own subject.

use ferrosmart::store::grant::Access;
use http::{Method, StatusCode};
use serde_json::{Value, json};

use crate::admin_subjects::{checked, granted};
use crate::introspection::{ISSUER, Server, unique};

/// The five reads, each with the member its rows are under.
const READS: [(&str, &str); 5] = [
    ("/admin/people", "people"),
    ("/admin/grants", "grants"),
    ("/admin/access-tokens", "tokens"),
    ("/admin/refresh-tokens", "chains"),
    ("/admin/sessions", "sessions"),
];

/// The provider's own subject for the person, which no answer may carry.
const UPSTREAM_SUB: &str = "synthetic-upstream-subject-7";

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn each_read_lists_what_a_person_holds_and_never_a_token() {
    let server = Server::start().await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    let session = unique();
    server
        .store
        .begin_session(&session, "https://idp.example.org", UPSTREAM_SUB, None)
        .await
        .expect("recorded");
    let (grant, refresh) = granted(&server, "alice", Access::Online, Some(&session)).await;

    let mut answers = Vec::new();
    for (route, member) in READS {
        let (status, _, body) = checked(&server, Method::GET, route, route, &admin).await;
        assert_eq!(StatusCode::OK, status, "{route}: {body}");
        let rows = body[member].as_array().expect("rows");
        assert!(!rows.is_empty(), "{route} lists the grant's person: {body}");
        let text = body.to_string();
        assert!(!text.contains(&refresh), "{route} carries no refresh token");
        assert!(
            !text.contains(UPSTREAM_SUB),
            "{route} carries no upstream subject"
        );
        assert!(!text.contains(&session), "{route} carries no session id");
        answers.push(body);
    }
    let person = &answers[0]["people"][0];
    assert_eq!(json!("alice"), person["sub"]);
    assert_eq!(json!(1), person["grants"]);
    assert_eq!(json!(0), person["consents"]);
    assert_eq!(json!("https://idp.example.org"), person["upstream"]);
    let row = answers[1]["grants"]
        .as_array()
        .expect("grants")
        .iter()
        .find(|row| row["grant_id"] == json!(grant))
        .expect("the grant is listed");
    assert_eq!(json!("online"), row["access"]);
    assert_eq!(json!(false), row["dpop"]);
    assert!(
        answers[2]["tokens"]
            .as_array()
            .expect("tokens")
            .iter()
            .any(|token| token["grant_id"] == json!(grant)),
        "the grant's access token is listed by its jti"
    );
    assert_eq!(json!(grant), answers[3]["chains"][0]["grant_id"]);
    assert_eq!(json!(0), answers[3]["chains"][0]["uses"]);
    let session_row: &Value = &answers[4]["sessions"][0];
    assert_eq!(
        json!("alice"),
        session_row["sub"],
        "named by the grant's subject"
    );
    assert_eq!(json!(1), session_row["grants"]);
    server.stop().await;
}

#[tokio::test]
async fn the_people_page_by_position_and_count_what_matches() {
    let server = Server::start().await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    granted(&server, "alice", Access::Offline, None).await;
    granted(&server, "bob", Access::Offline, None).await;
    let route = "/admin/people";
    let (status, _, first) = checked(
        &server,
        Method::GET,
        route,
        "/admin/people?_count=1",
        &admin,
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{first}");
    assert_eq!(2, first["total"], "both people match");
    assert_eq!(1, first["people"].as_array().expect("people").len());
    let (_, _, second) = checked(
        &server,
        Method::GET,
        route,
        "/admin/people?_count=1&_offset=1",
        &admin,
    )
    .await;
    assert_eq!(2, second["total"], "the count is the same on every page");
    assert_ne!(
        first["people"][0]["sub"], second["people"][0]["sub"],
        "the pages follow on"
    );
    server.stop().await;
}

#[tokio::test]
async fn a_query_these_reads_do_not_take_is_refused() {
    let server = Server::start().await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    for (route, _) in READS {
        for query in [
            "_count=0",
            "_count=101",
            "_count=many",
            "_offset=-1",
            "_offset=1000001",
            "colour=red",
            "_count=1&_count=2",
        ] {
            let path = format!("{route}?{query}");
            let (status, _, body) = checked(&server, Method::GET, route, &path, &admin).await;
            assert_eq!(StatusCode::BAD_REQUEST, status, "{path}: {body}");
        }
    }
    server.stop().await;
}

#[tokio::test]
async fn the_reads_admit_only_a_token_with_the_admin_scope() {
    let server = Server::start().await;
    let introspector = server.token("rs", "system/introspect", ISSUER).await;
    for (route, _) in READS {
        let (status, _, _) = server.call(Method::GET, route, None, None).await;
        assert_eq!(StatusCode::UNAUTHORIZED, status, "{route}: no token");
        let (status, _, _) = server
            .call(Method::GET, route, None, Some(&introspector))
            .await;
        assert_eq!(StatusCode::FORBIDDEN, status, "{route}: no admin scope");
    }
    server.stop().await;
}
