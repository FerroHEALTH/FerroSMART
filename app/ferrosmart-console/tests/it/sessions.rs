// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The Sessions and tokens page (`docs/architecture.md` 13.27): the
//! grants, access tokens, refresh token chains and provider sessions, one
//! view at a time with how many each holds, read from the admin API with
//! the operator's own token.

use http::StatusCode;
use laravel::testing::MakesHttpRequests as _;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::operator::{OPERATOR, SESSION_COOKIE, operator_console, signed_in};
use crate::support::{carried, refusal};

/// The person the rows name, invented.
const SUBJECT: &str = "synthetic-subject-7";

/// Mounts the four lists, each answering `count` rows for the operator's
/// token: one row and its total when `count` is `1`, the view's page
/// otherwise.
async fn mount_lists(smart: &MockServer, shown: &str, count: &str) {
    let lists = [
        (
            "grants",
            "grants",
            312,
            serde_json::json!({
                "grant_id": "G-81F2", "sub": SUBJECT, "client_id": "ward-board",
                "client_name": "Ward Board", "scope": "openid fhirUser user/Observation.rs",
                "dpop": true, "access": "online", "issued_at": "2026-12-18T13:57:00Z",
            }),
        ),
        (
            "access-tokens",
            "tokens",
            2940,
            serde_json::json!({
                "jti": "AT-9F21", "sub": SUBJECT, "client_id": "ward-board",
                "client_name": "Ward Board", "grant_id": "G-81F2",
                "issued_at": "2026-12-18T14:07:00Z", "expires_at": "2026-12-18T15:07:00Z",
            }),
        ),
        (
            "refresh-tokens",
            "chains",
            371,
            serde_json::json!({
                "grant_id": "G-81E9", "sub": SUBJECT, "client_id": "medication-review",
                "access": "offline", "used_at": "2026-12-18T13:55:00Z",
                "expires_at": "2027-03-15T00:00:00Z", "uses": 41,
            }),
        ),
        (
            "sessions",
            "sessions",
            204,
            serde_json::json!({
                "upstream": "Hospital account", "seen_at": "2026-12-18T14:07:00Z",
                "grants": 3, "sub": SUBJECT, "acr": "substantial",
            }),
        ),
    ];
    for (list, member, total, row) in lists {
        let asked = if list == shown { count } else { "1" };
        Mock::given(method("GET"))
            .and(path(format!("/admin/{list}")))
            .and(header(
                "authorization",
                format!("Bearer {OPERATOR}").as_str(),
            ))
            .and(query_param("_count", asked))
            .and(query_param("_offset", "0"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total": total,
                member: [row],
            })))
            .expect(1)
            .mount(smart)
            .await;
    }
}

#[tokio::test]
async fn the_page_shows_the_grants_and_counts_every_view() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_lists(&console.smart, "grants", "25").await;
    let page = console
        .app
        .get("/sessions")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Sessions/Index")
        .equals("view", "grants")
        .equals("counts.grants", 312)
        .equals("counts.access", 2940)
        .equals("counts.refresh", 371)
        .equals("counts.provider", 204)
        .equals("grants.rows.0.grantId", "G-81F2")
        .equals("grants.rows.0.clientName", "Ward Board")
        .equals("grants.rows.0.dpop", true)
        .equals("tokens", serde_json::Value::Null)
        .equals("chains", serde_json::Value::Null)
        .equals("sessions", serde_json::Value::Null);
    assert!(
        !carried(&page).contains(OPERATOR),
        "the token never reaches the browser"
    );
    console.smart.verify().await;
}

#[tokio::test]
async fn the_access_tokens_view_names_each_token_by_its_jti() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_lists(&console.smart, "access-tokens", "50").await;
    let page = console
        .app
        .get("/sessions?view=access&size=50")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Sessions/Index")
        .equals("view", "access")
        .equals("tokens.total", 2940)
        .equals("tokens.rows.0.jti", "AT-9F21")
        .equals("tokens.rows.0.expiresAt", "2026-12-18T15:07:00Z")
        .equals("grants", serde_json::Value::Null);
    console.smart.verify().await;
}

#[tokio::test]
async fn the_refresh_tokens_view_shows_each_chains_uses() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_lists(&console.smart, "refresh-tokens", "25").await;
    let page = console
        .app
        .get("/sessions?view=refresh")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Sessions/Index")
        .equals("chains.rows.0.grantId", "G-81E9")
        .equals("chains.rows.0.uses", 41)
        .equals("chains.rows.0.clientName", serde_json::Value::Null);
    console.smart.verify().await;
}

#[tokio::test]
async fn the_provider_sessions_view_shows_each_session() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_lists(&console.smart, "sessions", "25").await;
    let page = console
        .app
        .get("/sessions?view=provider")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Sessions/Index")
        .equals("sessions.rows.0.upstream", "Hospital account")
        .equals("sessions.rows.0.seenAt", "2026-12-18T14:07:00Z")
        .equals("sessions.rows.0.endedAt", serde_json::Value::Null);
    console.smart.verify().await;
}

#[tokio::test]
async fn a_view_or_a_filter_the_page_has_not_is_refused() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    for query in ["view=tokens", "page=0", "size=10"] {
        let page = console
            .app
            .get(format!("/sessions?{query}"))
            .cookie(SESSION_COOKIE, &session)
            .await;
        page.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let page = console
        .app
        .get("/sessions?client=ward-board")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_refusal_of_a_list_draws_the_forbidden_page() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid").await;
    for list in ["grants", "access-tokens", "refresh-tokens", "sessions"] {
        Mock::given(method("GET"))
            .and(path(format!("/admin/{list}")))
            .respond_with(refusal(403, "insufficient_scope"))
            .mount(&console.smart)
            .await;
    }
    let page = console
        .app
        .get("/sessions")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_status(StatusCode::FORBIDDEN);
    page.assert_inertia().component("Error");
}
