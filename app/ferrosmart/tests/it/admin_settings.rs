// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The deployment's settings through the admin API (#1302) against a real
//! PostgreSQL: held to their OpenAPI schema, and answering no secret.

use http::{Method, StatusCode};
use serde_json::json;

use crate::admin_subjects::checked;
use crate::introspection::{ISSUER, Server};

/// A deployment with its own consent words and an open registration.
const SETTINGS: &str = "[ferrosmart.branding]\nconsent_text = \"Every access is recorded.\"\n\
    [ferrosmart.registration]\nopen = true\nscope = \"patient/*.rs\"\n";

#[tokio::test]
async fn the_settings_name_each_value_and_where_it_came_from() {
    let server = Server::start_with(SETTINGS).await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    let route = "/admin/settings";
    let (status, headers, body) = checked(&server, Method::GET, route, route, &admin).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    assert_eq!(
        Some("no-store"),
        headers
            .get(http::header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok())
    );
    let row = |key: &str| {
        body["settings"]
            .as_array()
            .expect("settings")
            .iter()
            .find(|row| row["key"] == json!(key))
            .unwrap_or_else(|| panic!("{key} is listed: {body}"))
            .clone()
    };
    assert_eq!(json!(ISSUER), row("ferrosmart.issuer")["value"]);
    assert_eq!(
        json!(300),
        row("ferrosmart.access_token_lifetime")["value"],
        "five minutes by default"
    );
    assert_eq!(
        json!("Every access is recorded."),
        row("ferrosmart.branding.consent_text")["value"]
    );
    assert_eq!(json!(true), row("ferrosmart.registration.open")["value"]);
    assert_eq!(
        json!(["patient/*.rs"]),
        row("ferrosmart.registration.scope")["value"]
    );
    assert_eq!(
        json!("substantial"),
        row("ferrosmart.assurance_minimum")["value"]
    );
    assert_eq!(json!(null), row("ferrosmart.audit.feed.url")["value"]);
    server.stop().await;
}

#[tokio::test]
async fn the_settings_answer_no_secret() {
    let server = Server::start().await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    let route = "/admin/settings";
    let (status, _, body) = checked(&server, Method::GET, route, route, &admin).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let text = body.to_string();
    for secret in [
        "postgres",
        "database",
        "private_key",
        ".pem",
        "secret",
        "BEGIN",
    ] {
        assert!(
            !text.contains(secret),
            "the settings answer no {secret}: {text}"
        );
    }
    server.stop().await;
}

#[tokio::test]
async fn the_settings_admit_only_a_token_with_the_admin_scope() {
    let server = Server::start().await;
    let (status, _, _) = server
        .call(Method::GET, "/admin/settings", None, None)
        .await;
    assert_eq!(StatusCode::UNAUTHORIZED, status, "no token");
    let introspector = server.token("rs", "system/introspect", ISSUER).await;
    let (status, _, _) = server
        .call(Method::GET, "/admin/settings", None, Some(&introspector))
        .await;
    assert_eq!(StatusCode::FORBIDDEN, status, "no admin scope");
    server.stop().await;
}
