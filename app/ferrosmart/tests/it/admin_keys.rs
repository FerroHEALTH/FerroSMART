// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! One client's public keys through the admin API (#1374) against a real
//! PostgreSQL: a set registered by value, a set read from its `jwks_uri`
//! through the token endpoint's cache, and each refusal, every answer held
//! to its OpenAPI schema.

use http::{Method, StatusCode};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::admin_subjects::checked;
use crate::introspection::{ISSUER, Server};

/// The route template.
const TEMPLATE: &str = "/admin/clients/{client_id}/keys";

/// Starts a server with the client `remote`, which registers its JWK Set at
/// `{jwks}/jwks.json`.
async fn with_remote(jwks: &MockServer) -> Server {
    let uri = format!("{}/jwks.json", jwks.uri());
    Server::start_with(&format!(
        "[[client]]\nclient_id = \"remote\"\ntoken_endpoint_auth_method = \"private_key_jwt\"\n\
         jwks_uri = {uri:?}\nscope = [\"system/Patient.rs\"]\ngrant_types = [\"client_credentials\"]\n"
    ))
    .await
}

/// Reads the keys of `client_id` as the admin client.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn keys_of(server: &Server, client_id: &str) -> (StatusCode, Value) {
    let admin = server.token("admin", "system/admin", ISSUER).await;
    let (status, _, body) = checked(
        server,
        Method::GET,
        TEMPLATE,
        &format!("/admin/clients/{client_id}/keys"),
        &admin,
    )
    .await;
    (status, body)
}

#[tokio::test]
async fn a_set_registered_by_value_lists_each_key_s_id_type_algorithm_and_use() {
    let server = Server::start().await;
    let (status, body) = keys_of(&server, "export").await;
    assert_eq!(StatusCode::OK, status, "{body}");
    assert_eq!(json!("export"), body["client_id"]);
    assert_eq!(json!("jwks"), body["source"]);
    assert!(body.get("jwks_uri").is_none(), "{body}");
    let keys = body["keys"].as_array().expect("keys");
    assert_eq!(1, keys.len(), "{body}");
    assert_eq!(json!("client-1"), keys[0]["kid"]);
    assert_eq!(json!("EC"), keys[0]["kty"]);
    assert!(keys[0].get("x").is_none(), "no key material: {body}");
    server.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_set_at_a_url_is_read_through_the_token_endpoint_s_cache() {
    let jwks = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/jwks.json"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("cache-control", "max-age=600")
                .set_body_json(json!({"keys": [
                    {"kty": "EC", "kid": "one", "alg": "ES384", "use": "sig", "crv": "P-384", "x": "AA", "y": "AA"},
                    {"kty": "RSA", "kid": "two", "n": "AA", "e": "AQAB"},
                ]})),
        )
        .expect(1)
        .mount(&jwks)
        .await;
    let server = with_remote(&jwks).await;
    for _ in 0..2 {
        let (status, body) = keys_of(&server, "remote").await;
        assert_eq!(StatusCode::OK, status, "{body}");
        assert_eq!(json!("jwks_uri"), body["source"]);
        assert_eq!(json!(format!("{}/jwks.json", jwks.uri())), body["jwks_uri"]);
        assert_eq!(
            json!([
                {"kty": "EC", "kid": "one", "alg": "ES384", "use": "sig"},
                {"kty": "RSA", "kid": "two"},
            ]),
            body["keys"]
        );
    }
    server.stop().await;
    jwks.verify().await;
}

#[tokio::test]
async fn a_set_the_url_does_not_answer_is_refused_never_listed_empty() {
    let jwks = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/jwks.json"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&jwks)
        .await;
    let server = with_remote(&jwks).await;
    let (status, body) = keys_of(&server, "remote").await;
    assert_eq!(StatusCode::BAD_GATEWAY, status, "{body}");
    assert_eq!(json!("jwks_unavailable"), body["error"]);
    assert!(body.get("keys").is_none(), "{body}");
    server.stop().await;
}

#[tokio::test]
async fn a_document_at_the_url_that_is_no_json_is_refused() {
    let jwks = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/jwks.json"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html></html>"))
        .mount(&jwks)
        .await;
    let server = with_remote(&jwks).await;
    let (status, body) = keys_of(&server, "remote").await;
    assert_eq!(StatusCode::BAD_GATEWAY, status, "{body}");
    assert_eq!(json!("jwks_unavailable"), body["error"]);
    server.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_document_at_the_url_that_is_no_jwk_set_is_refused() {
    let jwks = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/jwks.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"keys": [{"kid": "one"}]})))
        .mount(&jwks)
        .await;
    let server = with_remote(&jwks).await;
    let (status, body) = keys_of(&server, "remote").await;
    assert_eq!(StatusCode::BAD_GATEWAY, status, "{body}");
    assert_eq!(json!("jwks_unavailable"), body["error"]);
    server.stop().await;
}

#[tokio::test]
async fn a_client_that_registers_no_set_has_no_keys_to_list() {
    let server = Server::start().await;
    let (status, body) = keys_of(&server, "app").await;
    assert_eq!(StatusCode::NOT_FOUND, status, "{body}");
    assert_eq!(json!("not_found"), body["error"]);
    server.stop().await;
}

#[tokio::test]
async fn the_keys_of_an_unknown_client_are_not_found() {
    let server = Server::start().await;
    let (status, body) = keys_of(&server, "no-such-client").await;
    assert_eq!(StatusCode::NOT_FOUND, status, "{body}");
    server.stop().await;
}

#[tokio::test]
async fn the_keys_are_refused_without_a_token() {
    let server = Server::start().await;
    let (status, _, _) = server
        .call(Method::GET, "/admin/clients/export/keys", None, None)
        .await;
    assert_eq!(StatusCode::UNAUTHORIZED, status);
    server.stop().await;
}
