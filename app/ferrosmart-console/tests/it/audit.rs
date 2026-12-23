// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The audit trail and one event (`docs/architecture.md` 13.27): read from
//! the admin API with the operator's own token, the filters sent as the
//! admin API's query, and each refusal drawn as its page.

use http::StatusCode;
use laravel::testing::MakesHttpRequests as _;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::operator::{OPERATOR, SESSION_COOKIE, operator_console, signed_in};
use crate::support::{carried, refusal};

/// The test console reads days in UTC, its site's default time zone.
/// The subject the trail names, invented.
const SUBJECT: &str = "synthetic-subject-1";

/// Mounts the apps the App filter offers.
pub(crate) async fn mount_clients(smart: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/admin/clients"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "clients": [
                { "client_id": "ward-board", "client_name": "Ward Board", "jwks_uri": "https://ward.example.org/jwks" },
                { "client_id": "admin", "client_name": "Administrator" },
            ],
        })))
        .mount(smart)
        .await;
}

#[tokio::test]
async fn the_trail_sends_its_filters_and_page_and_shows_what_matches() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_clients(&console.smart).await;
    Mock::given(method("GET"))
        .and(path("/admin/audit"))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .and(query_param("event", "login"))
        .and(query_param("outcome", "4"))
        .and(query_param("client", "ward-board"))
        .and(query_param("_count", "50"))
        .and(query_param("_offset", "50"))
        .and(query_param("since", "2026-12-11T00:00:00Z"))
        .and(query_param("until", "2026-12-19T00:00:00Z"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total": 51,
            "events": [{
                "id": 7, "recorded_at": "2026-12-18T13:59:02Z", "event": "login", "outcome": "4",
                "subject": SUBJECT, "client_id": "ward-board", "client_name": "Ward Board",
            }],
        })))
        .expect(1)
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/audit?from=2026-12-11&to=2026-12-18&event=login&outcome=4&client=ward-board&page=2&size=50")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Audit/Index")
        .equals("trail.total", 51)
        .equals("trail.rows.0.id", 7)
        .equals("trail.rows.0.event", "login")
        .equals("trail.rows.0.subject", SUBJECT)
        .equals("trail.rows.0.clientName", "Ward Board")
        .equals("filters.page", 2)
        .equals("filters.size", 50)
        .equals("filters.from", "2026-12-11")
        .equals("apps.0.clientName", "Administrator")
        .equals("apps.1.clientId", "ward-board");
    let carried = carried(&page);
    assert!(
        !carried.contains(OPERATOR),
        "the token never reaches the browser"
    );
    assert!(
        !carried.contains("ward.example.org"),
        "of the apps the page gets only their ids and names"
    );
    console.smart.verify().await;
}

#[tokio::test]
async fn a_filter_the_trail_does_not_take_is_refused() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    for query in [
        "from=yesterday",
        "from=2026-12-18&to=2026-12-11",
        "outcome=1",
        "page=0",
        "page=first",
        "size=10",
    ] {
        let page = console
            .app
            .get(format!("/audit?{query}"))
            .cookie(SESSION_COOKIE, &session)
            .await;
        page.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    }
}

#[tokio::test]
async fn a_refusal_of_the_trail_draws_the_forbidden_page() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid").await;
    Mock::given(method("GET"))
        .and(path("/admin/audit"))
        .respond_with(refusal(403, "insufficient_scope"))
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/audit")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_status(StatusCode::FORBIDDEN);
    page.assert_inertia().component("Error");
}

#[tokio::test]
async fn an_event_shows_what_happened_where_from_and_where_the_record_went() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("GET"))
        .and(path("/admin/audit/7"))
        .and(header("authorization", format!("Bearer {OPERATOR}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": 7, "recorded_at": "2026-12-18T14:06:11Z", "event": "grant-revoked", "outcome": "0",
            "subject": SUBJECT, "client_id": "admin", "client_name": "Administrator",
            "delivered_at": "2026-12-18T14:06:12Z",
            "document": {
                "resourceType": "AuditEvent",
                "agent": [
                    { "requestor": false, "network": { "address": "https://smart.example.org/admin" } },
                    { "requestor": true, "network": { "address": "192.0.2.10" } },
                ],
                "entity": [{ "detail": [
                    { "type": "grant", "valueString": "G-8172" },
                    { "type": "request", "valueBase64Binary": "c3ludGhldGljLXJlcXVlc3Q=" },
                ] }],
            },
        })))
        .expect(1)
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/audit/7")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Audit/Event")
        .equals("event.id", 7)
        .equals("event.event", "grant-revoked")
        .equals("event.address", "192.0.2.10")
        .equals("event.details.0.name", "grant")
        .equals("event.details.0.value", "G-8172")
        .equals("event.delivery.state", "sent")
        .equals("event.delivery.at", "2026-12-18T14:06:12Z");
    assert!(
        !carried(&page).contains("c3ludGhldGljLXJlcXVlc3Q="),
        "the request itself never reaches the page"
    );
    console.smart.verify().await;
}

#[tokio::test]
async fn an_event_ferrosmart_does_not_hold_is_not_found() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("GET"))
        .and(path("/admin/audit/8"))
        .respond_with(refusal(404, "not_found"))
        .mount(&console.smart)
        .await;
    for address in ["/audit/8", "/audit/not-an-id"] {
        let page = console
            .app
            .get(address)
            .cookie(SESSION_COOKIE, &session)
            .await;
        page.assert_status(StatusCode::NOT_FOUND);
    }
}
