// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The People page and the person sheet (`docs/architecture.md` 13.8 and
//! 13.27): the people FerroSMART holds, a person's grants and consents, and
//! the operator's revoke, withdraw and end of sessions, each through the
//! admin API with the operator's own token and the person in the body.

use http::StatusCode;
use laravel::testing::MakesHttpRequests as _;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, ResponseTemplate};

use crate::audit::mount_clients;
use crate::operator::{OPERATOR, SESSION_COOKIE, operator_console, signed_in};
use crate::support::{carried, refusal};

/// The person the cases look at, invented.
const SUBJECT: &str = "synthetic-subject-7";

#[tokio::test]
async fn the_page_reads_one_page_of_people_with_the_operators_token() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("GET"))
        .and(path("/admin/people"))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .and(query_param("_count", "50"))
        .and(query_param("_offset", "50"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total": 51,
            "people": [{
                "sub": SUBJECT, "roles": ["ward-nurse"], "grants": 3, "consents": 2,
                "upstream": "Hospital account", "acr": "substantial",
                "authorized_at": "2026-12-18T13:57:00Z",
            }],
        })))
        .expect(1)
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/people?page=2&size=50")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("People/Index")
        .equals("people.total", 51)
        .equals("people.rows.0.sub", SUBJECT)
        .equals("people.rows.0.upstream", "Hospital account")
        .equals("people.rows.0.roles.0", "ward-nurse")
        .equals("people.rows.0.authorizedAt", "2026-12-18T13:57:00Z")
        .equals("paging.page", 2);
    assert!(
        !carried(&page).contains(OPERATOR),
        "the token never reaches the browser"
    );
    console.smart.verify().await;
}

#[tokio::test]
async fn a_page_the_list_does_not_offer_is_refused() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    for query in ["page=0", "size=7"] {
        let page = console
            .app
            .get(format!("/people?{query}"))
            .cookie(SESSION_COOKIE, &session)
            .await;
        page.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    }
}

#[tokio::test]
async fn a_refusal_of_the_people_draws_the_forbidden_page() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid").await;
    Mock::given(method("GET"))
        .and(path("/admin/people"))
        .respond_with(refusal(403, "insufficient_scope"))
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/people")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_status(StatusCode::FORBIDDEN);
    page.assert_inertia().component("Error");
}

#[tokio::test]
async fn the_sheet_reads_a_persons_grants_and_consents_and_names_each_app() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_clients(&console.smart).await;
    Mock::given(method("GET"))
        .and(path(format!("/admin/subjects/{SUBJECT}/grants")))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "subject": SUBJECT,
            "grants": [{
                "grant_id": "G-81F2", "sub": SUBJECT, "client_id": "ward-board",
                "aud": "https://fhir.example.org", "scope": "openid fhirUser user/Observation.rs",
                "issued_at": "2026-12-18T13:57:00Z", "access": "online",
                "last_used_at": "2026-12-18T14:07:00Z",
            }],
            "consents": [{
                "client_id": "medication-review", "aud": "https://fhir.example.org",
                "scope": "openid launch", "granted_at": "2026-12-03T09:00:00Z",
            }],
        })))
        .expect(1)
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/people/person")
        .header("sec-fetch-site", "same-origin")
        .cookie(SESSION_COOKIE, &session)
        .json(serde_json::json!({ "subject": SUBJECT }))
        .await;
    answer.assert_ok();
    answer.assert_json_path("access.0.grantId", "G-81F2");
    answer.assert_json_path("access.0.app.name", "Ward Board");
    answer.assert_json_path("access.0.scopes", 3);
    answer.assert_json_path("access.0.lastUsedAt", "2026-12-18T14:07:00Z");
    answer.assert_json_path("consents.0.app.clientId", "medication-review");
    answer.assert_json_path("consents.0.scopes", 2);
    assert!(
        !carried(&answer).contains(OPERATOR),
        "the token never reaches the browser"
    );
    console.smart.verify().await;
}

#[tokio::test]
async fn a_sheet_without_a_person_is_refused_before_ferrosmart_is_asked() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("GET"))
        .and(path(format!("/admin/subjects/{SUBJECT}/grants")))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/people/person")
        .header("sec-fetch-site", "same-origin")
        .cookie(SESSION_COOKIE, &session)
        .json(serde_json::json!({}))
        .await;
    answer.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    console.smart.verify().await;
}

#[tokio::test]
async fn a_sheet_ferrosmart_refuses_is_answered_as_refused_or_unavailable() {
    for (status, answered, error) in [
        (404, StatusCode::BAD_REQUEST, "refused"),
        (403, StatusCode::BAD_GATEWAY, "unavailable"),
        (500, StatusCode::BAD_GATEWAY, "unavailable"),
    ] {
        let (console, provider) = operator_console().await;
        let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
        mount_clients(&console.smart).await;
        Mock::given(method("GET"))
            .and(path(format!("/admin/subjects/{SUBJECT}/grants")))
            .respond_with(ResponseTemplate::new(status))
            .mount(&console.smart)
            .await;
        let answer = console
            .app
            .post("/people/person")
            .header("sec-fetch-site", "same-origin")
            .cookie(SESSION_COOKIE, &session)
            .json(serde_json::json!({ "subject": SUBJECT }))
            .await;
        answer.assert_status(answered);
        answer.assert_json_path("error", error);
    }
}

#[tokio::test]
async fn revoking_a_grant_deletes_it_at_ferrosmart() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("DELETE"))
        .and(path(format!("/admin/subjects/{SUBJECT}/grants/G-81F2")))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/people/revoke")
        .header("sec-fetch-site", "same-origin")
        .cookie(SESSION_COOKIE, &session)
        .json(serde_json::json!({ "subject": SUBJECT, "grant": "G-81F2" }))
        .await;
    answer.assert_ok();
    answer.assert_json_path("grants", 1);
    console.smart.verify().await;
}

#[tokio::test]
async fn a_revoke_ferrosmart_refuses_is_answered_as_refused_or_unavailable() {
    for (status, answered, error) in [
        (404, StatusCode::BAD_REQUEST, "refused"),
        (401, StatusCode::BAD_GATEWAY, "unavailable"),
        (503, StatusCode::BAD_GATEWAY, "unavailable"),
    ] {
        let (console, provider) = operator_console().await;
        let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
        Mock::given(method("DELETE"))
            .and(path(format!("/admin/subjects/{SUBJECT}/grants/G-81F2")))
            .respond_with(ResponseTemplate::new(status))
            .mount(&console.smart)
            .await;
        let answer = console
            .app
            .post("/people/revoke")
            .header("sec-fetch-site", "same-origin")
            .cookie(SESSION_COOKIE, &session)
            .json(serde_json::json!({ "subject": SUBJECT, "grant": "G-81F2" }))
            .await;
        answer.assert_status(answered);
        answer.assert_json_path("error", error);
    }
}

#[tokio::test]
async fn withdrawing_a_consent_answers_how_many_grants_ended() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("DELETE"))
        .and(path(format!(
            "/admin/subjects/{SUBJECT}/consents/medication-review"
        )))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "remembered": 1, "grants": 2 })),
        )
        .expect(1)
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/people/withdraw")
        .header("sec-fetch-site", "same-origin")
        .cookie(SESSION_COOKIE, &session)
        .json(serde_json::json!({ "subject": SUBJECT, "app": "medication-review" }))
        .await;
    answer.assert_ok();
    answer.assert_json_path("grants", 2);
    console.smart.verify().await;
}

#[tokio::test]
async fn a_withdraw_ferrosmart_refuses_is_answered_as_refused_or_unavailable() {
    for (status, answered, error) in [
        (400, StatusCode::BAD_REQUEST, "refused"),
        (500, StatusCode::BAD_GATEWAY, "unavailable"),
    ] {
        let (console, provider) = operator_console().await;
        let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
        Mock::given(method("DELETE"))
            .and(path(format!(
                "/admin/subjects/{SUBJECT}/consents/medication-review"
            )))
            .respond_with(ResponseTemplate::new(status))
            .mount(&console.smart)
            .await;
        let answer = console
            .app
            .post("/people/withdraw")
            .header("sec-fetch-site", "same-origin")
            .cookie(SESSION_COOKIE, &session)
            .json(serde_json::json!({ "subject": SUBJECT, "app": "medication-review" }))
            .await;
        answer.assert_status(answered);
        answer.assert_json_path("error", error);
    }
}

#[tokio::test]
async fn ending_the_sessions_answers_how_many_sessions_and_grants_ended() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("DELETE"))
        .and(path(format!("/admin/subjects/{SUBJECT}/sessions")))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "sessions": 1, "grants": 2 })),
        )
        .expect(1)
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/people/end-sessions")
        .header("sec-fetch-site", "same-origin")
        .cookie(SESSION_COOKIE, &session)
        .json(serde_json::json!({ "subject": SUBJECT }))
        .await;
    answer.assert_ok();
    answer.assert_json_path("sessions", 1);
    answer.assert_json_path("grants", 2);
    console.smart.verify().await;
}

#[tokio::test]
async fn an_end_of_sessions_ferrosmart_cannot_make_is_answered_as_unavailable() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("DELETE"))
        .and(path(format!("/admin/subjects/{SUBJECT}/sessions")))
        .respond_with(refusal(500, "server_error"))
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/people/end-sessions")
        .header("sec-fetch-site", "same-origin")
        .cookie(SESSION_COOKIE, &session)
        .json(serde_json::json!({ "subject": SUBJECT }))
        .await;
    answer.assert_status(StatusCode::BAD_GATEWAY);
    answer.assert_json_path("error", "unavailable");
}
