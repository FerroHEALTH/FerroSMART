// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The Scopes, Consent wording and Roles pages (`docs/architecture.md`
//! 13.6 and 13.27): FerroSMART's scopes in the operator's language, the
//! consent page as a person with a role reads it, and the roles, each read
//! from the admin API with the operator's own token.

use http::StatusCode;
use laravel::testing::MakesHttpRequests as _;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::audit::mount_clients;
use crate::operator::{OPERATOR, SESSION_COOKIE, operator_console, signed_in};
use crate::support::{carried, refusal};

/// Answers `GET /admin/scopes` in `locale` for the operator.
async fn mount_scopes(smart: &MockServer, locale: &str) {
    Mock::given(method("GET"))
        .and(path("/admin/scopes"))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .and(query_param("locale", locale))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "locales": ["en", "nl"],
            "locale": locale,
            "scopes": [
                {
                    "scope": "openid", "fixed": true, "words": "Who you are", "operations": [],
                    "roles": [], "clients": ["ward-board"], "grants": 12,
                },
                {
                    "scope": "user/Observation.rs", "fixed": false,
                    "words": "Measurements and test results", "operations": ["Read", "Search"],
                    "roles": ["clinician"], "clients": ["ward-board"], "grants": 4,
                },
            ],
        })))
        .mount(smart)
        .await;
}

/// Answers `GET /admin/roles` for the operator.
async fn mount_roles(smart: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/admin/roles"))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "roles": [
                { "role": "clinician", "scopes": ["user/Observation.rs"], "people": 3 },
                { "role": "ward-nurse", "scopes": [], "people": 0 },
            ],
            "upstreams": [
                {
                    "name": "hospital", "label": "Hospital account",
                    "role_claims": ["realm_access.roles"], "fhir_user_claim": "fhir_user",
                },
            ],
        })))
        .mount(smart)
        .await;
}

#[tokio::test]
async fn the_scopes_page_shows_each_scope_in_the_operator_s_language() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_clients(&console.smart).await;
    mount_scopes(&console.smart, "nl").await;
    let page = console
        .app
        .get("/scopes")
        .header("accept-language", "nl-NL,nl;q=0.9")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Scopes/Index")
        .equals("languages", 2)
        .equals("scopes.1.scope", "user/Observation.rs")
        .equals("scopes.1.words", "Measurements and test results")
        .equals("scopes.1.roles.0", "clinician")
        .equals("scopes.0.fixed", true)
        .equals("apps.0.clientName", "Ward Board");
    assert!(
        !carried(&page).contains(OPERATOR),
        "the token never reaches the browser"
    );
}

#[tokio::test]
async fn the_roles_page_shows_each_role_and_where_providers_carry_them() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_roles(&console.smart).await;
    let page = console
        .app
        .get("/roles")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Roles/Index")
        .equals("roles.0.role", "clinician")
        .equals("roles.0.people", 3)
        .equals("providers.0.label", "Hospital account")
        .equals("providers.0.roleClaims.0", "realm_access.roles")
        .equals("providers.0.fhirUserClaim", "fhir_user");
}

#[tokio::test]
async fn the_preview_shows_the_first_app_and_role_until_one_is_chosen() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_clients(&console.smart).await;
    mount_scopes(&console.smart, "en").await;
    mount_roles(&console.smart).await;
    Mock::given(method("GET"))
        .and(path("/admin/clients/ward-board/consent"))
        .and(query_param("role", "clinician"))
        .and(query_param("locale", "en"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "client_id": "ward-board", "role": "clinician", "locale": "en",
            "scopes": [
                { "scope": "openid", "fixed": true, "words": "Who you are", "operations": [] },
                {
                    "scope": "user/Observation.rs", "fixed": false,
                    "words": "Measurements and test results", "operations": ["Read"],
                },
            ],
        })))
        .expect(1)
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/scopes/preview")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Scopes/Preview")
        .equals("app", "ward-board")
        .equals("role", "clinician")
        .equals("language", "en")
        .equals("roles.1", "ward-nurse")
        .equals("offered.1.words", "Measurements and test results");
}

#[tokio::test]
async fn the_preview_asks_for_the_app_role_and_language_chosen() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_clients(&console.smart).await;
    mount_scopes(&console.smart, "en").await;
    mount_roles(&console.smart).await;
    Mock::given(method("GET"))
        .and(path("/admin/clients/admin/consent"))
        .and(query_param("role", "ward-nurse"))
        .and(query_param("locale", "nl"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "client_id": "admin", "role": "ward-nurse", "locale": "nl", "scopes": [],
        })))
        .expect(1)
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/scopes/preview?app=admin&role=ward-nurse&language=nl")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Scopes/Preview")
        .equals("app", "admin")
        .equals("language", "nl")
        .equals("offered", serde_json::json!([]));
}

#[tokio::test]
async fn a_choice_the_preview_does_not_offer_is_refused() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_clients(&console.smart).await;
    mount_scopes(&console.smart, "en").await;
    mount_roles(&console.smart).await;
    for asked in ["app=nobody", "role=surgeon", "language=fr"] {
        let page = console
            .app
            .get(format!("/scopes/preview?{asked}"))
            .cookie(SESSION_COOKIE, &session)
            .await;
        page.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let page = console
        .app
        .get("/scopes/preview?colour=red")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_refusal_of_the_policy_reads_draws_the_forbidden_page() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid").await;
    for route in ["/admin/scopes", "/admin/roles", "/admin/clients"] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(refusal(403, "insufficient_scope"))
            .mount(&console.smart)
            .await;
    }
    for page in ["/scopes", "/scopes/preview", "/roles"] {
        let answer = console.app.get(page).cookie(SESSION_COOKIE, &session).await;
        answer.assert_status(StatusCode::FORBIDDEN);
        answer.assert_inertia().component("Error");
    }
}

#[tokio::test]
async fn an_app_s_scopes_carry_the_words_and_roles_ferrosmart_lists() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    crate::apps::mount_registry(&console.smart).await;
    mount_scopes(&console.smart, "en").await;
    Mock::given(method("GET"))
        .and(path("/admin/clients/ward-board/grants"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "grants": [], "remembered": 0 })),
        )
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/apps/ward-board?view=scopes")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Apps/Show")
        .equals("scopes.0.scope", "openid")
        .equals("scopes.0.row.words", "Who you are")
        .equals("scopes.1.scope", "launch")
        .equals("scopes.1.row", serde_json::Value::Null)
        .equals("scopes.2.scope", "user/Observation.rs")
        .equals("scopes.2.row.words", "Measurements and test results")
        .equals("scopes.2.row.roles.0", "clinician");
}
