// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The audit trail through the admin API (#1301) against a real
//! PostgreSQL: the records that match, paged by position with their
//! count, one record with its `AuditEvent`, and each read recorded as DICOM
//! Audit Log Used (DICOM PS3.15 A.5.3.2).

use http::{Method, StatusCode};
use serde_json::{Value, json};

use crate::admin_subjects::checked;
use crate::introspection::{ISSUER, Server};
use crate::support::{events, records};

/// The route of the records.
const TRAIL: &str = "/admin/audit";

/// The route of one record.
const RECORD: &str = "/admin/audit/{id}";

/// Returns the ids of the records `page` lists.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn ids(page: &Value) -> Vec<i64> {
    page["events"]
        .as_array()
        .expect("events")
        .iter()
        .map(|event| event["id"].as_i64().expect("an id"))
        .collect()
}

#[tokio::test]
async fn the_trail_pages_by_position_and_counts_what_matches() {
    let server = Server::start().await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    server.token("admin", "system/admin", ISSUER).await;
    server.token("admin", "system/admin", ISSUER).await;

    let path = |offset: u8| format!("{TRAIL}?client=admin&event=token&_count=2&_offset={offset}");
    let (status, _, first) = checked(&server, Method::GET, TRAIL, &path(0), &admin).await;
    assert_eq!(StatusCode::OK, status, "{first}");
    assert_eq!(json!(3), first["total"], "the three token requests match");
    let first_ids = ids(&first);
    assert_eq!(2, first_ids.len(), "a page holds `_count` records");
    assert!(first_ids[0] > first_ids[1], "the newest record comes first");
    assert_eq!(json!("token"), first["events"][0]["event"]);
    assert_eq!(json!("0"), first["events"][0]["outcome"]);
    assert_eq!(json!("admin"), first["events"][0]["client_id"]);
    assert!(
        first["events"][0]["client_name"].is_string(),
        "a registered client is named: {first}"
    );

    let (status, _, second) = checked(&server, Method::GET, TRAIL, &path(2), &admin).await;
    assert_eq!(StatusCode::OK, status, "{second}");
    assert_eq!(
        json!(3),
        second["total"],
        "the count is the same on every page"
    );
    let second_ids = ids(&second);
    assert_eq!(1, second_ids.len(), "the last page holds the rest");
    assert!(first_ids[1] > second_ids[0], "the pages follow on");
    server.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_trail_reads_a_list_of_events_with_each_record_s_details() {
    let server = Server::start().await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    let (status, _, body) = checked(
        &server,
        Method::GET,
        TRAIL,
        &format!("{TRAIL}?event=token"),
        &admin,
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{body}");

    let (status, _, body) = checked(
        &server,
        Method::GET,
        TRAIL,
        &format!("{TRAIL}?event=token,audit-log-used&client=admin"),
        &admin,
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let listed = body["events"].as_array().expect("events");
    let kinds: Vec<&str> = listed
        .iter()
        .map(|event| event["event"].as_str().expect("an event"))
        .collect();
    assert!(
        kinds
            .iter()
            .all(|kind| ["token", "audit-log-used"].contains(kind)),
        "only the events the list names match: {kinds:?}"
    );
    assert!(
        kinds.contains(&"token") && kinds.contains(&"audit-log-used"),
        "every event the list names matches: {kinds:?}"
    );
    let first_read = listed
        .iter()
        .rev()
        .find(|event| event["event"] == json!("audit-log-used"))
        .expect("the first read is recorded");
    assert!(
        first_read["details"]
            .as_array()
            .expect("the read's details")
            .contains(&json!({ "name": "event", "value": "token" })),
        "the entry carries the details written into its record: {first_read}"
    );
    server.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn every_read_of_the_trail_is_recorded() {
    let server = Server::start().await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    let (status, _, body) = checked(
        &server,
        Method::GET,
        TRAIL,
        &format!("{TRAIL}?event=token"),
        &admin,
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let id = ids(&body)[0];
    let (status, _, body) = checked(
        &server,
        Method::GET,
        RECORD,
        &format!("{TRAIL}/{id}"),
        &admin,
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{body}");

    let kept = records(&server.store).await;
    let used: Vec<&Value> = kept
        .iter()
        .filter(|record| events(std::slice::from_ref(*record)) == ["audit-log-used"])
        .collect();
    assert_eq!(2, used.len(), "the list and the record are each recorded");
    for record in &used {
        assert_eq!(
            json!("110101"),
            record["type"]["code"],
            "DICOM Audit Log Used"
        );
        assert_eq!(json!("R"), record["action"], "a read");
    }
    let details = used[1]["entity"][0]["detail"].to_string();
    assert!(
        details.contains(&id.to_string()),
        "the record's read names the record: {details}"
    );
    server.stop().await;
}

#[tokio::test]
async fn one_record_holds_its_audit_event() {
    let server = Server::start().await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    let (_, _, listed) = checked(
        &server,
        Method::GET,
        TRAIL,
        &format!("{TRAIL}?client=admin&event=token"),
        &admin,
    )
    .await;
    let id = ids(&listed)[0];
    let (status, _, body) = checked(
        &server,
        Method::GET,
        RECORD,
        &format!("{TRAIL}/{id}"),
        &admin,
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{body}");
    assert_eq!(json!(id), body["id"]);
    assert_eq!(json!("token"), body["event"]);
    assert_eq!(json!("AuditEvent"), body["document"]["resourceType"]);
    assert!(
        body.get("delivered_at").is_none() && body.get("refused_at").is_none(),
        "no feed is configured, so no repository took or refused it: {body}"
    );
    server.stop().await;
}

#[tokio::test]
async fn a_record_no_id_names_is_not_found() {
    let server = Server::start().await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    for path in ["/admin/audit/999999999", "/admin/audit/not-an-id"] {
        let (status, _, body) = checked(&server, Method::GET, RECORD, path, &admin).await;
        assert_eq!(StatusCode::NOT_FOUND, status, "{path}: {body}");
    }
    server.stop().await;
}

#[tokio::test]
async fn a_query_the_trail_does_not_read_is_refused() {
    let server = Server::start().await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    for query in [
        "cursor=1.1",
        "_offset=-1",
        "_offset=1000001",
        "_offset=first",
        "_count=0",
        "outcome=1",
        "since=yesterday",
        "colour=red",
        "event=token&event=login",
        "event=token,",
        "event=,token",
        "event=token,,login",
    ] {
        let (status, _, body) = checked(
            &server,
            Method::GET,
            TRAIL,
            &format!("{TRAIL}?{query}"),
            &admin,
        )
        .await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{query}: {body}");
    }
    let kept = records(&server.store).await;
    assert!(
        !events(&kept).iter().any(|event| event == "audit-log-used"),
        "a refused query reads nothing, so nothing is recorded"
    );
    server.stop().await;
}
