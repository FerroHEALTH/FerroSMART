// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The EHR launches page (`docs/architecture.md` 13.6 and 13.27): the
//! launch records of the audit trail, read from the admin API with the
//! operator's own token, each client named while it is registered.

use http::StatusCode;
use laravel::testing::MakesHttpRequests as _;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, ResponseTemplate};

use crate::audit::mount_clients;
use crate::operator::{OPERATOR, SESSION_COOKIE, operator_console, signed_in};
use crate::support::{carried, refusal};

#[tokio::test]
async fn the_page_reads_the_launch_events_and_names_each_client() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_clients(&console.smart).await;
    Mock::given(method("GET"))
        .and(path("/admin/audit"))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .and(query_param(
            "event",
            "launch-registered,launch-redeemed,launch-refused",
        ))
        .and(query_param("_count", "25"))
        .and(query_param("_offset", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total": 2,
            "events": [
                {
                    "id": 12, "recorded_at": "2026-12-18T14:07:12Z", "event": "launch-redeemed",
                    "outcome": "0", "client_id": "ward-board", "client_name": "Ward Board",
                    "details": [
                        { "name": "ehr", "value": "synthetic-ehr" },
                        { "name": "app", "value": "ward-board" },
                        { "name": "resource", "value": "https://fhir.example.org" },
                        { "name": "form", "value": "registered" },
                    ],
                },
                {
                    "id": 11, "recorded_at": "2026-12-18T14:06:58Z", "event": "launch-refused",
                    "outcome": "4", "client_id": "ward-board", "client_name": "Ward Board",
                    "details": [
                        { "name": "error", "value": "invalid_request" },
                        { "name": "reason", "value": "the launch was used before" },
                        { "name": "app", "value": "ward-board" },
                    ],
                },
            ],
        })))
        .expect(1)
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/launches")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Launches/Index")
        .equals("launches.total", 2)
        .equals("launches.rows.0.id", 12)
        .equals("launches.rows.0.step", "launch-redeemed")
        .equals("launches.rows.0.ehr.clientId", "synthetic-ehr")
        .equals("launches.rows.0.app.name", "Ward Board")
        .equals("launches.rows.0.resource", "https://fhir.example.org")
        .equals("launches.rows.1.step", "launch-refused")
        .equals("launches.rows.1.reason", "the launch was used before")
        .equals("filters.page", 1);
    assert!(
        !carried(&page).contains(OPERATOR),
        "the token never reaches the browser"
    );
    console.smart.verify().await;
}

#[tokio::test]
async fn one_launch_event_and_a_range_of_days_are_sent_as_the_trail_s_filters() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_clients(&console.smart).await;
    Mock::given(method("GET"))
        .and(path("/admin/audit"))
        .and(query_param("event", "launch-refused"))
        .and(query_param("since", "2026-12-18T00:00:00Z"))
        .and(query_param("until", "2026-12-19T00:00:00Z"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "total": 0, "events": [] })),
        )
        .expect(1)
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/launches?from=2026-12-18&to=2026-12-18&event=launch-refused")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Launches/Index")
        .equals("launches.total", 0)
        .equals("filters.event", "launch-refused");
    console.smart.verify().await;
}

#[tokio::test]
async fn an_event_that_is_no_launch_event_or_a_filter_the_page_has_not_is_refused() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    for query in ["event=token", "event=launch-registered,token", "page=0"] {
        let page = console
            .app
            .get(format!("/launches?{query}"))
            .cookie(SESSION_COOKIE, &session)
            .await;
        page.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    }
    for query in ["outcome=4", "client=ward-board"] {
        let page = console
            .app
            .get(format!("/launches?{query}"))
            .cookie(SESSION_COOKIE, &session)
            .await;
        page.assert_status(StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn a_record_of_another_event_is_refused_as_a_failed_read() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("GET"))
        .and(path("/admin/audit"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total": 1,
            "events": [{ "id": 3, "recorded_at": "2026-12-18T14:07:12Z", "event": "token", "outcome": "0" }],
        })))
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/launches")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_status(StatusCode::SERVICE_UNAVAILABLE);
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
        .get("/launches")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_status(StatusCode::FORBIDDEN);
    page.assert_inertia().component("Error");
}
