// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The Apps list and an app's page (`docs/architecture.md` 13.27): read
//! from the admin API with the operator's own token, an app disabled,
//! enabled and given a new secret through it, and each refusal drawn as
//! its page or its answer.

use http::StatusCode;
use laravel::testing::MakesHttpRequests as _;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::operator::{OPERATOR, SESSION_COOKIE, operator_console, signed_in};
use crate::support::{carried, refusal};

/// The secret FerroSMART answers once, invented.
const SECRET: &str = "synthetic-client-secret-0123456789";

/// Mounts the registry: an EHR, a backend service, a disabled public app
/// that registered itself, and a confidential app with a key set by value.
pub(crate) async fn mount_registry(smart: &MockServer) {
    let times = serde_json::json!({
        "registered_at": "2026-10-03T09:00:00Z", "changed_at": "2026-12-02T09:00:00Z",
        "redirect_uris": [], "post_logout_redirect_uris": [], "upstreams": [], "resources": [],
        "first_party": false, "require_pushed_authorization_requests": false,
        "dpop_bound_access_tokens": false, "tls_client_certificate_bound_access_tokens": false,
        "id_token_signed_response_alg": "RS256",
    });
    let client = |members: serde_json::Value| {
        let mut client = times.clone();
        if let (Some(into), Some(from)) = (client.as_object_mut(), members.as_object()) {
            into.extend(from.clone());
        }
        client
    };
    Mock::given(method("GET"))
        .and(path("/admin/clients"))
        .and(header("authorization", format!("Bearer {OPERATOR}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "clients": [
                client(serde_json::json!({
                    "client_id": "ward-board", "client_name": "Ward Board",
                    "token_endpoint_auth_method": "private_key_jwt",
                    "jwks": { "keys": [{ "kty": "EC", "crv": "P-256", "x": "synthetic-x", "y": "synthetic-y" }] },
                    "redirect_uris": ["https://ward.example.org/callback"],
                    "launch_uri": "https://ward.example.org/launch",
                    "resources": ["https://fhir.example.org"],
                    "upstreams": ["hospital"],
                    "scope": "openid launch user/Observation.rs",
                    "grant_types": ["authorization_code", "refresh_token"],
                    "require_pushed_authorization_requests": true,
                    "dpop_bound_access_tokens": true,
                    "registered_by": "admin", "live_grants": 96,
                })),
                client(serde_json::json!({
                    "client_id": "acme-ehr", "client_name": "Acme EHR",
                    "token_endpoint_auth_method": "private_key_jwt",
                    "jwks_uri": "https://ehr.example.org/jwks",
                    "scope": "system/launch.c", "grant_types": ["client_credentials"],
                    "registered_by": "admin", "live_grants": 0,
                })),
                client(serde_json::json!({
                    "client_id": "quality-batch", "client_name": "Nightly quality report",
                    "token_endpoint_auth_method": "client_secret_basic",
                    "scope": "system/Observation.rs", "grant_types": ["client_credentials"],
                    "registered_by": "admin", "live_grants": 0,
                })),
                client(serde_json::json!({
                    "client_id": "diet-planner", "client_name": "Diet Planner",
                    "token_endpoint_auth_method": "none",
                    "scope": "openid launch/patient patient/Observation.rs",
                    "grant_types": ["authorization_code"],
                    "registered_by": "self", "live_grants": 0,
                    "disabled_at": "2026-11-09T10:00:00Z",
                })),
            ],
        })))
        .mount(smart)
        .await;
    mount_providers(smart).await;
}

/// Mounts the one provider the registration form offers.
pub(crate) async fn mount_providers(smart: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/admin/upstreams"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "upstreams": [{
                "name": "hospital", "label": "Hospital account", "protocol": "oidc",
                "issuer": "https://idp.example.org", "clients": [], "documents": [],
            }]})),
        )
        .mount(smart)
        .await;
}

#[tokio::test]
async fn the_list_shows_every_app_by_name_with_its_kind_and_live_grants() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    let page = console
        .app
        .get("/apps")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Apps/Index")
        .equals("apps.total", 4)
        .equals("apps.rows.0.clientId", "acme-ehr")
        .equals("apps.rows.0.kind", "ehrLauncher")
        .equals("apps.rows.1.clientId", "diet-planner")
        .equals("apps.rows.1.kind", "public")
        .equals("apps.rows.1.registeredBy", "self")
        .equals("apps.rows.1.disabled", true)
        .equals("apps.rows.2.kind", "backendService")
        .equals("apps.rows.3.clientId", "ward-board")
        .equals("apps.rows.3.kind", "confidential")
        .equals("apps.rows.3.liveGrants", 96)
        .equals("paging.page", 1)
        .equals("paging.size", 25);
    let carried = carried(&page);
    assert!(
        !carried.contains(OPERATOR),
        "the token never reaches the browser"
    );
    assert!(!carried.contains("synthetic-x"), "no key reaches the list");
}

#[tokio::test]
async fn the_list_is_searched_and_filtered_over_every_app() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    for (query, found) in [
        ("search=WARD", vec!["ward-board"]),
        ("search=acme-ehr", vec!["acme-ehr"]),
        (
            "search=%20%20",
            vec!["acme-ehr", "diet-planner", "quality-batch", "ward-board"],
        ),
        ("kind=backendService", vec!["quality-batch"]),
        ("status=disabled", vec!["diet-planner"]),
        (
            "status=enabled&by=admin",
            vec!["acme-ehr", "quality-batch", "ward-board"],
        ),
        ("by=self&status=enabled", vec![]),
    ] {
        let page = console
            .app
            .get(format!("/apps?{query}"))
            .cookie(SESSION_COOKIE, &session)
            .await;
        page.assert_ok();
        let shown = page.assert_inertia();
        shown
            .equals("apps.total", found.len())
            .equals("apps.registered", 4);
        for (row, client_id) in found.iter().enumerate() {
            shown.equals(&format!("apps.rows.{row}.clientId"), *client_id);
        }
    }
    for unknown in ["kind=invented", "status=invented", "by=invented"] {
        let page = console
            .app
            .get(format!("/apps?{unknown}"))
            .cookie(SESSION_COOKIE, &session)
            .await;
        page.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    }
}

#[tokio::test]
async fn a_page_the_list_does_not_offer_is_refused() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    for query in ["page=0", "page=first", "size=10"] {
        let page = console
            .app
            .get(format!("/apps?{query}"))
            .cookie(SESSION_COOKIE, &session)
            .await;
        page.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    }
}

#[tokio::test]
async fn a_refusal_of_the_registry_draws_the_forbidden_page() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid").await;
    Mock::given(method("GET"))
        .and(path("/admin/clients"))
        .respond_with(refusal(403, "insufficient_scope"))
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/apps")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_status(StatusCode::FORBIDDEN);
    page.assert_inertia().component("Error");
}

#[tokio::test]
async fn an_app_s_page_shows_its_registration_and_how_many_consents_people_remembered() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    Mock::given(method("GET"))
        .and(path("/admin/clients/ward-board/grants"))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "client_id": "ward-board", "grants": [], "remembered": 212,
        })))
        .expect(1)
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/apps/ward-board")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Apps/Show")
        .equals("app.clientId", "ward-board")
        .equals("app.name", "Ward Board")
        .equals("app.kind", "confidential")
        .equals("app.liveGrants", 96)
        .equals("app.remembered", 212)
        .equals("app.authMethod", "private_key_jwt")
        .equals("app.keySet.at", "registered")
        .equals("app.keySet.keys", 1)
        .equals("app.launchUri", "https://ward.example.org/launch")
        .equals("app.scopes.2", "user/Observation.rs")
        .equals("app.pushed", true)
        .equals("app.dpop", true)
        .equals("app.usesSecret", false)
        .equals("providers.0.name", "hospital")
        .equals("app.registeredAt", "2026-10-03T09:00:00Z");
    assert!(
        !carried(&page).contains("synthetic-x"),
        "the page counts the keys and never carries one"
    );
    console.smart.verify().await;
}

#[tokio::test]
async fn an_app_ferrosmart_does_not_hold_is_not_found() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    Mock::given(method("GET"))
        .and(path("/admin/clients/no-such-app/grants"))
        .respond_with(refusal(404, "not_found"))
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/apps/no-such-app")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_status(StatusCode::NOT_FOUND);
}

/// Mounts FerroSMART's `answer` to `change` of `ward-board`, expected once.
async fn mount_change(smart: &MockServer, change: &str, answer: ResponseTemplate) {
    Mock::given(method("POST"))
        .and(path(format!("/admin/clients/ward-board/{change}")))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .respond_with(answer)
        .expect(1)
        .mount(smart)
        .await;
}

#[tokio::test]
async fn disable_and_enable_go_back_to_the_app_s_page_also_when_made_already() {
    let made = || {
        ResponseTemplate::new(200).set_body_json(serde_json::json!({ "client_id": "ward-board" }))
    };
    for (change, answer) in [
        ("disable", made()),
        ("enable", made()),
        ("disable", refusal(409, "unchanged")),
    ] {
        let (console, provider) = operator_console().await;
        let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
        mount_change(&console.smart, change, answer).await;
        let answer = console
            .app
            .post(format!("/apps/ward-board/{change}"))
            .header("sec-fetch-site", "same-origin")
            .header("referer", "http://localhost/apps/ward-board")
            .cookie(SESSION_COOKIE, &session)
            .await;
        answer.assert_status(StatusCode::SEE_OTHER);
        console.smart.verify().await;
    }
}

#[tokio::test]
async fn a_change_ferrosmart_refuses_draws_its_status() {
    for (refused, answered) in [
        (refusal(404, "not_found"), StatusCode::NOT_FOUND),
        (refusal(403, "insufficient_scope"), StatusCode::FORBIDDEN),
        (
            refusal(500, "server_error"),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        let (console, provider) = operator_console().await;
        let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
        mount_change(&console.smart, "disable", refused).await;
        let answer = console
            .app
            .post("/apps/ward-board/disable")
            .header("sec-fetch-site", "same-origin")
            .cookie(SESSION_COOKIE, &session)
            .await;
        answer.assert_status(answered);
    }
}

#[tokio::test]
async fn a_new_secret_is_answered_once_to_the_page_that_asked() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("POST"))
        .and(path("/admin/clients/quality-batch/secret"))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "client_id": "quality-batch", "client_secret": SECRET, "client_secret_expires_at": 0,
        })))
        .expect(1)
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/apps/quality-batch/secret")
        .header("sec-fetch-site", "same-origin")
        .cookie(SESSION_COOKIE, &session)
        .json(serde_json::json!({}))
        .await;
    answer.assert_ok();
    answer.assert_json_path("secret", SECRET);
    console.smart.verify().await;
}

#[tokio::test]
async fn a_new_secret_ferrosmart_refuses_is_answered_as_refused_or_unavailable() {
    for (status, answered, error) in [
        (400, StatusCode::BAD_REQUEST, "refused"),
        (404, StatusCode::BAD_REQUEST, "refused"),
        (500, StatusCode::BAD_GATEWAY, "unavailable"),
    ] {
        let (console, provider) = operator_console().await;
        let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
        Mock::given(method("POST"))
            .and(path("/admin/clients/ward-board/secret"))
            .respond_with(
                ResponseTemplate::new(status).set_body_json(serde_json::json!({
                    "error": "invalid_request",
                })),
            )
            .mount(&console.smart)
            .await;
        let answer = console
            .app
            .post("/apps/ward-board/secret")
            .header("sec-fetch-site", "same-origin")
            .cookie(SESSION_COOKIE, &session)
            .json(serde_json::json!({}))
            .await;
        answer.assert_status(answered);
        answer.assert_json_path("error", error);
    }
}

/// Mounts `ward-board`'s grants: `count` live grants, newest first, and
/// 212 remembered consents.
async fn mount_grants(smart: &MockServer, count: usize) {
    let grants: Vec<serde_json::Value> = (0..count)
        .map(|index| {
            serde_json::json!({
                "grant_id": format!("G-{index:04}"), "sub": format!("synthetic-subject-{index}"),
                "client_id": "ward-board", "aud": "https://fhir.example.org",
                "scope": "openid launch user/Observation.rs", "access": "online",
                "issued_at": "2026-12-02T09:00:00Z",
            })
        })
        .collect();
    Mock::given(method("GET"))
        .and(path("/admin/clients/ward-board/grants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "client_id": "ward-board", "grants": grants, "remembered": 212,
        })))
        .mount(smart)
        .await;
}

#[tokio::test]
async fn the_keys_view_lists_each_key_ferrosmart_reads_and_never_its_material() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    mount_grants(&console.smart, 0).await;
    Mock::given(method("GET"))
        .and(path("/admin/clients/ward-board/keys"))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "client_id": "ward-board", "source": "jwks",
            "keys": [{ "kid": "wb-2026-10", "kty": "EC", "alg": "ES384", "use": "sig" }],
        })))
        .expect(1)
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/apps/ward-board?view=keys")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Apps/Show")
        .equals("keys.state", "listed")
        .equals("keys.keys.0.kid", "wb-2026-10")
        .equals("keys.keys.0.kty", "EC")
        .equals("keys.keys.0.alg", "ES384")
        .equals("keys.keys.0.use", "sig");
    assert!(!carried(&page).contains("synthetic-x"), "no key material");
    console.smart.verify().await;
}

#[tokio::test]
async fn a_key_set_ferrosmart_cannot_read_is_shown_unreadable_never_empty() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    mount_grants(&console.smart, 0).await;
    Mock::given(method("GET"))
        .and(path("/admin/clients/ward-board/keys"))
        .respond_with(refusal(502, "jwks_unavailable"))
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/apps/ward-board?view=keys")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Apps/Show")
        .equals("keys.state", "unreadable");
}

#[tokio::test]
async fn a_refusal_of_the_key_set_read_draws_its_status() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    mount_grants(&console.smart, 0).await;
    Mock::given(method("GET"))
        .and(path("/admin/clients/ward-board/keys"))
        .respond_with(refusal(403, "insufficient_scope"))
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/apps/ward-board?view=keys")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_status(StatusCode::FORBIDDEN);
    page.assert_inertia().component("Error");
}

#[tokio::test]
async fn an_app_with_no_key_set_reads_no_keys() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    Mock::given(method("GET"))
        .and(path("/admin/clients/quality-batch/grants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "client_id": "quality-batch", "grants": [], "remembered": 0,
        })))
        .mount(&console.smart)
        .await;
    Mock::given(method("GET"))
        .and(path("/admin/clients/quality-batch/keys"))
        .respond_with(refusal(404, "not_found"))
        .expect(0)
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/apps/quality-batch?view=keys")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Apps/Show")
        .equals("app.keySet.at", "none")
        .equals("keys", serde_json::Value::Null);
    console.smart.verify().await;
}

#[tokio::test]
async fn the_grants_view_pages_the_app_s_live_grants() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    mount_grants(&console.smart, 30).await;
    let page = console
        .app
        .get("/apps/ward-board?view=grants&page=2")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Apps/Show")
        .equals("grants.total", 30)
        .equals("grants.rows.0.grantId", "G-0025")
        .equals("grants.rows.0.subject", "synthetic-subject-25")
        .equals("grants.rows.0.access", "online")
        .equals("grants.rows.0.scopes", 3)
        .equals("grants.rows.4.grantId", "G-0029")
        .equals("paging.page", 2);
}

#[tokio::test]
async fn a_grants_page_the_view_does_not_offer_is_refused() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    mount_grants(&console.smart, 0).await;
    let page = console
        .app
        .get("/apps/ward-board?view=grants&page=0")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn the_activity_view_reads_the_trail_of_the_app_alone() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    mount_grants(&console.smart, 0).await;
    Mock::given(method("GET"))
        .and(path("/admin/audit"))
        .and(query_param("client", "ward-board"))
        .and(query_param("_count", "25"))
        .and(query_param("_offset", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total": 1,
            "events": [{
                "id": 5521, "recorded_at": "2026-12-02T09:00:00Z", "event": "token", "outcome": "0",
                "subject": "synthetic-subject-sam", "client_id": "ward-board", "client_name": "Ward Board",
            }],
        })))
        .expect(1)
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/apps/ward-board?view=activity")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Apps/Show")
        .equals("activity.total", 1)
        .equals("activity.rows.0.id", 5521)
        .equals("activity.rows.0.event", "token");
    console.smart.verify().await;
}

#[tokio::test]
async fn a_refusal_of_the_activity_read_draws_its_status() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    mount_grants(&console.smart, 0).await;
    Mock::given(method("GET"))
        .and(path("/admin/audit"))
        .respond_with(refusal(500, "server_error"))
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/apps/ward-board?view=activity")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_status(StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn a_delete_removes_the_app_at_its_configuration_endpoint() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("DELETE"))
        .and(path("/register/ward-board"))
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
        .post("/apps/ward-board/delete")
        .header("sec-fetch-site", "same-origin")
        .cookie(SESSION_COOKIE, &session)
        .json(serde_json::json!({}))
        .await;
    answer.assert_ok();
    answer.assert_json_path("clientId", "ward-board");
    console.smart.verify().await;
}

#[tokio::test]
async fn a_delete_ferrosmart_refuses_is_answered_as_refused_or_unavailable() {
    for (status, answered, error) in [
        (404, StatusCode::BAD_REQUEST, "refused"),
        (403, StatusCode::BAD_GATEWAY, "unavailable"),
        (500, StatusCode::BAD_GATEWAY, "unavailable"),
    ] {
        let (console, provider) = operator_console().await;
        let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
        Mock::given(method("DELETE"))
            .and(path("/register/ward-board"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&console.smart)
            .await;
        let answer = console
            .app
            .post("/apps/ward-board/delete")
            .header("sec-fetch-site", "same-origin")
            .cookie(SESSION_COOKIE, &session)
            .json(serde_json::json!({}))
            .await;
        answer.assert_status(answered);
        answer.assert_json_path("error", error);
    }
}
