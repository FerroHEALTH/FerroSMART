// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The Settings page (`docs/architecture.md` 13.27): the settings
//! FerroSMART runs on, each with where its value came from, read from the
//! admin API with the operator's own token.

use http::StatusCode;
use laravel::testing::MakesHttpRequests as _;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, ResponseTemplate};

use crate::operator::{OPERATOR, SESSION_COOKIE, operator_console, signed_in};
use crate::support::{carried, refusal};

#[tokio::test]
async fn the_settings_page_shows_each_setting_and_its_source() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("GET"))
        .and(path("/admin/settings"))
        .and(header(
            "authorization",
            format!("Bearer {OPERATOR}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "settings": [
                { "key": "ferrosmart.name", "value": "Acme Hospital", "source": "file" },
                { "key": "ferrosmart.access_token_lifetime", "value": 300, "source": "default" },
                { "key": "ferrosmart.registration.open", "value": false, "source": "environment" },
                { "key": "ferrosmart.registration.scope", "value": [], "source": "default" },
                { "key": "ferrosmart.audit.feed.url", "value": null, "source": "default" },
            ],
        })))
        .mount(&console.smart)
        .await;
    let page = console
        .app
        .get("/settings")
        .cookie(SESSION_COOKIE, &session)
        .await;
    page.assert_ok();
    page.assert_inertia()
        .component("Settings")
        .equals("settings.0.key", "ferrosmart.name")
        .equals("settings.0.value", "Acme Hospital")
        .equals("settings.0.source", "file")
        .equals("settings.1.value", 300)
        .equals("settings.2.value", false)
        .equals("settings.2.source", "environment")
        .equals("settings.4.value", serde_json::Value::Null);
    assert!(
        !carried(&page).contains(OPERATOR),
        "the token never reaches the browser"
    );
}

#[tokio::test]
async fn a_refusal_of_the_settings_read_draws_the_forbidden_page() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid").await;
    Mock::given(method("GET"))
        .and(path("/admin/settings"))
        .respond_with(refusal(403, "insufficient_scope"))
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .get("/settings")
        .cookie(SESSION_COOKIE, &session)
        .await;
    answer.assert_status(StatusCode::FORBIDDEN);
    answer.assert_inertia().component("Error");
}

#[tokio::test]
async fn an_unreadable_settings_answer_draws_the_unavailable_page() {
    let (console, provider) = operator_console().await;
    let (_answers, session) = signed_in(&console, &provider, "openid user/admin").await;
    Mock::given(method("GET"))
        .and(path("/admin/settings"))
        .respond_with(refusal(500, "server_error"))
        .mount(&console.smart)
        .await;
    let answer = console
        .app
        .get("/settings")
        .cookie(SESSION_COOKIE, &session)
        .await;
    answer.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    answer.assert_inertia().component("Error");
}
