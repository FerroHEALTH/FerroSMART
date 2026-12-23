// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! An app registered and edited through the console's one form, over
//! FerroSMART's registration and configuration endpoints (RFC 7591 §3,
//! RFC 7592 §2.2), each refusal answered on the field it names.

use http::StatusCode;
use laravel::testing::MakesHttpRequests as _;
use wiremock::matchers::{body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::apps::{mount_providers, mount_registry};
use crate::operator::{OPERATOR, SESSION_COOKIE, operator_console, signed_in};
use crate::support::{listed, refusal};

/// The secret FerroSMART answers once, invented.
const SECRET: &str = "synthetic-registered-secret-0123456789";

/// The form of a confidential app that asks a client secret.
fn form() -> serde_json::Value {
    serde_json::json!({
        "name": "Synthetic Board",
        "client_id": "synthetic-board",
        "shape": "confidential",
        "authentication": "client_secret_basic",
        "redirect_uris": ["https://board.example.org/callback"],
        "scopes": ["openid", "launch"],
        "resources": ["https://fhir.example.org"],
        "upstreams": ["hospital"],
        "pushed": true,
        "launch_uri": "",
        "jwks_uri": "",
        "logo_uri": "",
        "post_logout_redirect_uris": [],
    })
}

/// Mounts FerroSMART's answer `status` with `body` to `verb` at `at`.
async fn mount_answer(
    smart: &MockServer,
    verb: &str,
    at: &str,
    status: u16,
    body: serde_json::Value,
) {
    Mock::given(method(verb))
        .and(path(at))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(smart)
        .await;
}

#[tokio::test]
async fn the_form_offers_the_configured_providers() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_providers(&console.smart).await;
    let page = console
        .app
        .get("/apps/register")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Apps/Register")
        .equals("providers.0.name", "hospital")
        .equals("providers.0.label", "Hospital account");
}

#[tokio::test]
async fn a_registration_sends_the_document_and_answers_its_secret_once() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("POST"))
        .and(path("/register"))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .and(body_partial_json(serde_json::json!({
            "client_id": "synthetic-board",
            "client_name": "Synthetic Board",
            "token_endpoint_auth_method": "client_secret_basic",
            "grant_types": ["authorization_code", "refresh_token"],
            "redirect_uris": ["https://board.example.org/callback"],
            "scope": "openid launch",
            "upstreams": ["hospital"],
            "require_pushed_authorization_requests": true,
            "dpop_bound_access_tokens": false,
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "client_id": "synthetic-board", "client_secret": SECRET, "client_secret_expires_at": 0,
        })))
        .expect(1)
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/apps")
        .header("sec-fetch-site", "same-origin")
        .cookie(SESSION_COOKIE, &session)
        .json(form())
        .await;
    answer.assert_ok();
    answer.assert_json_path("clientId", "synthetic-board");
    answer.assert_json_path("secret", SECRET);
    console.smart.verify().await;
}

#[tokio::test]
async fn a_registration_without_a_kind_is_refused_before_ferrosmart_is_asked() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    let mut form = form();
    if let Some(members) = form.as_object_mut() {
        members.remove("shape");
    }
    let answer = console
        .app
        .post("/apps")
        .header("sec-fetch-site", "same-origin")
        .cookie(SESSION_COOKIE, &session)
        .json(form)
        .await;
    answer.assert_status(StatusCode::BAD_REQUEST);
    answer.assert_json_path("error", "refused");
}

#[tokio::test]
async fn a_refused_registration_is_answered_on_the_field_it_names() {
    for (status, error, field) in [
        (
            400,
            "invalid_redirect_uri",
            serde_json::json!("redirectUris"),
        ),
        (409, "client_exists", serde_json::json!("clientId")),
        (409, "launch_uri_taken", serde_json::json!("launchUri")),
        (400, "invalid_client_metadata", serde_json::Value::Null),
    ] {
        assert!(
            listed(status, error),
            "FerroSMART answers no {status} {error}"
        );
        let (console, provider) = operator_console().await;
        let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
        let words = format!("synthetic words for {error}");
        mount_answer(
            &console.smart,
            "POST",
            "/register",
            status,
            serde_json::json!({ "error": error, "error_description": words }),
        )
        .await;
        let answer = console
            .app
            .post("/apps")
            .header("sec-fetch-site", "same-origin")
            .cookie(SESSION_COOKIE, &session)
            .json(form())
            .await;
        answer.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        answer.assert_json_path("error", error);
        answer.assert_json_path("description", words.as_str());
        answer.assert_json_path("field", field);
    }
}

#[tokio::test]
async fn a_registration_ferrosmart_does_not_take_is_refused_or_unavailable() {
    for (refused, answered, error) in [
        (
            refusal(403, "insufficient_scope"),
            StatusCode::BAD_REQUEST,
            "refused",
        ),
        (
            ResponseTemplate::new(400),
            StatusCode::BAD_GATEWAY,
            "unavailable",
        ),
        (
            refusal(500, "server_error"),
            StatusCode::BAD_GATEWAY,
            "unavailable",
        ),
    ] {
        let (console, provider) = operator_console().await;
        let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
        // NOTE: a 400 with no RFC 7591 error body is FerroSMART's fault, not the form's.
        Mock::given(method("POST"))
            .and(path("/register"))
            .respond_with(refused)
            .mount(&console.smart)
            .await;
        let answer = console
            .app
            .post("/apps")
            .header("sec-fetch-site", "same-origin")
            .cookie(SESSION_COOKIE, &session)
            .json(form())
            .await;
        answer.assert_status(answered);
        answer.assert_json_path("error", error);
    }
}

#[tokio::test]
async fn an_edit_replaces_the_registration_and_keeps_what_the_form_does_not_show() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    Mock::given(method("PUT"))
        .and(path("/register/ward-board"))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .and(body_partial_json(serde_json::json!({
            "client_id": "ward-board",
            "client_name": "Synthetic Board",
            "token_endpoint_auth_method": "client_secret_basic",
            "grant_types": ["authorization_code", "refresh_token"],
            "jwks": { "keys": [{ "kty": "EC" }] },
            "id_token_signed_response_alg": "RS256",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "client_id": "ward-board", "client_secret": SECRET,
        })))
        .expect(1)
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/apps/ward-board")
        .header("sec-fetch-site", "same-origin")
        .cookie(SESSION_COOKIE, &session)
        .json(form())
        .await;
    answer.assert_ok();
    answer.assert_json_path("clientId", "ward-board");
    answer.assert_json_path("secret", SECRET);
    console.smart.verify().await;
}

#[tokio::test]
async fn an_edit_of_an_app_ferrosmart_does_not_hold_is_answered_as_ended() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    let answer = console
        .app
        .post("/apps/no-such-app")
        .header("sec-fetch-site", "same-origin")
        .cookie(SESSION_COOKIE, &session)
        .json(form())
        .await;
    answer.assert_status(StatusCode::NOT_FOUND);
    answer.assert_json_path("error", "ended");
}

#[tokio::test]
async fn a_refused_edit_is_answered_with_ferrosmart_s_words() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    mount_answer(
        &console.smart,
        "PUT",
        "/register/ward-board",
        400,
        serde_json::json!({ "error": "invalid_client_metadata", "error_description": "synthetic words" }),
    )
    .await;
    let answer = console
        .app
        .post("/apps/ward-board")
        .header("sec-fetch-site", "same-origin")
        .cookie(SESSION_COOKIE, &session)
        .json(form())
        .await;
    answer.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    answer.assert_json_path("error", "invalid_client_metadata");
    answer.assert_json_path("description", "synthetic words");
}

#[tokio::test]
async fn an_app_with_its_own_scheme_is_registered() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    // NOTE: RFC 8252 §7.1, a native app's private-use URI scheme redirect.
    let addresses = serde_json::json!(["com.example.app:/callback"]);
    Mock::given(method("POST"))
        .and(path("/register"))
        .and(body_partial_json(serde_json::json!({
            "redirect_uris": addresses, "post_logout_redirect_uris": addresses,
        })))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(serde_json::json!({ "client_id": "synthetic-board" })),
        )
        .expect(1)
        .mount(&console.smart)
        .await;
    let mut form = form();
    form["redirect_uris"] = addresses.clone();
    form["post_logout_redirect_uris"] = addresses.clone();
    let answer = console
        .app
        .post("/apps")
        .header("sec-fetch-site", "same-origin")
        .cookie(SESSION_COOKIE, &session)
        .json(form)
        .await;
    answer.assert_ok();
}

#[tokio::test]
async fn an_emptied_key_set_address_is_refused_on_its_field() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    mount_registry(&console.smart).await;
    Mock::given(method("PUT"))
        .and(path("/register/acme-ehr"))
        .and(|request: &wiremock::Request| {
            request
                .body_json::<serde_json::Map<String, serde_json::Value>>()
                .is_ok_and(|document| !document.contains_key("jwks_uri"))
        })
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "error": "invalid_client_metadata",
            "error_description": "synthetic words",
            "member": "jwks_uri",
        })))
        .expect(1)
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .post("/apps/acme-ehr")
        .header("sec-fetch-site", "same-origin")
        .cookie(SESSION_COOKIE, &session)
        .json(serde_json::json!({ "name": "Acme EHR", "jwks_uri": "", "scopes": ["system/launch.c"] }))
        .await;
    answer.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    answer.assert_json_path("field", "jwksUri");
    answer.assert_json_path("description", "synthetic words");
}
