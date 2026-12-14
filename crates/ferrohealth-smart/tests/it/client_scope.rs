// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The scope a client credentials token was granted (RFC 6749 §3.3, §5.1):
//! a narrowed response, an omitted `scope`, a renewal that changes it, and a
//! granted scope outside the RFC 6749 character set.

#![expect(
    clippy::disallowed_types,
    reason = "the tests' fixtures and wire assertions are JSON"
)]

use std::error::Error as StdError;
use std::time::Duration;

use ferrohealth_smart::client::ClientCredentials;
use ferrohealth_smart::client::Endpoint;
use ferrohealth_smart::client::TokenError;
use ferrohealth_smart::client::cache::TokenSource;
use ferrohealth_smart::scope::ScopeSet;
use http::StatusCode;
use secrecy::SecretString;
use serde_json::Value;
use serde_json::json;
use wiremock::Mock;
use wiremock::MockServer;
use wiremock::ResponseTemplate;
use wiremock::matchers::header;
use wiremock::matchers::method;
use wiremock::matchers::path;

/// The token endpoint path every stub serves.
const TOKEN_PATH: &str = "/oauth/token";

/// The upstream route the call reaches.
const UPSTREAM: &str = "/v1/query";

/// The scope every grant here asks for.
const ASKED: &str = "system/aql-eu.ferrotask::changes_since.s system/composition-a.r \
                     system/composition-b.r";

/// Returns a grant against the token endpoint of `server` asking for `scope`.
fn grant(server: &MockServer, scope: Option<&str>) -> Result<ClientCredentials, Box<dyn StdError>> {
    let mut config = ClientCredentials::new(
        Endpoint::Token(format!("{}{TOKEN_PATH}", server.uri()).parse()?),
        String::from("poller"),
        SecretString::from("synthetic-secret"),
    );
    config.timeout = Duration::from_secs(5);
    config.scope = scope.map(ScopeSet::parse).transpose()?;
    Ok(config)
}

/// Returns an access token response for `token`, stating `scope` when given.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn issued(token: &str, scope: Option<&str>) -> ResponseTemplate {
    let mut body = json!({
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": 300,
    });
    if let (Some(scope), Value::Object(members)) = (scope, &mut body) {
        members.insert(String::from("scope"), Value::from(scope));
    }
    ResponseTemplate::new(200).set_body_json(body)
}

/// Mounts the token endpoint answering `response` to every request.
async fn token_endpoint(server: &MockServer, response: ResponseTemplate) {
    Mock::given(method("POST"))
        .and(path(TOKEN_PATH))
        .respond_with(response)
        .mount(server)
        .await;
}

#[tokio::test]
async fn a_narrowed_response_names_the_scope_it_granted() -> Result<(), Box<dyn StdError>> {
    let server = MockServer::start().await;
    let granted = "system/composition-a.r system/aql-eu.ferrotask::changes_since.s";
    token_endpoint(&server, issued("synthetic-token-1", Some(granted))).await;

    let config = grant(&server, Some(ASKED))?;
    let asked = config.scope.clone().ok_or("a requested scope")?;
    let source = TokenSource::new(config)?;
    assert_eq!(
        None,
        source.granted_scope(),
        "nothing is held before a fetch"
    );
    let token = source.token().await?;
    let scope = token.scope().ok_or("a granted scope")?;
    assert_eq!(&ScopeSet::parse(granted)?, scope);
    assert_eq!(
        vec!["system/composition-b.r"],
        asked.difference(scope).collect::<Vec<_>>(),
        "the narrowed-away token"
    );
    assert_eq!(Some(scope), source.granted_scope().as_ref());
    Ok(())
}

#[tokio::test]
async fn an_omitted_scope_grants_the_request() -> Result<(), Box<dyn StdError>> {
    let server = MockServer::start().await;
    token_endpoint(&server, issued("synthetic-token-1", None)).await;

    let source = TokenSource::new(grant(&server, Some(ASKED))?)?;
    let token = source.token().await?;
    assert_eq!(Some(&ScopeSet::parse(ASKED)?), token.scope());
    assert_eq!(Some(ScopeSet::parse(ASKED)?), source.granted_scope());

    let unasked = TokenSource::new(grant(&server, None)?)?;
    assert_eq!(None, unasked.token().await?.scope(), "neither names one");
    assert_eq!(None, unasked.granted_scope());
    Ok(())
}

#[tokio::test]
async fn a_renewal_replaces_the_granted_scope() -> Result<(), Box<dyn StdError>> {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(TOKEN_PATH))
        .respond_with(issued("synthetic-token-1", Some("system/composition-a.r")))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    token_endpoint(&server, issued("synthetic-token-2", None)).await;
    Mock::given(method("GET"))
        .and(path(UPSTREAM))
        .and(header("authorization", "Bearer synthetic-token-1"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(UPSTREAM))
        .and(header("authorization", "Bearer synthetic-token-2"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    let source = TokenSource::new(grant(&server, Some(ASKED))?)?;
    source.token().await?;
    assert_eq!(
        Some(ScopeSet::parse("system/composition-a.r")?),
        source.granted_scope()
    );
    let url = format!("{}{UPSTREAM}", server.uri());
    let response = source
        .call(|authorization| {
            reqwest::Client::new()
                .get(&url)
                .header(http::header::AUTHORIZATION, authorization)
                .send()
        })
        .await
        .map_err(|error| error.to_string())?;
    assert_eq!(StatusCode::OK, response.status());
    assert_eq!(
        Some(ScopeSet::parse(ASKED)?),
        source.granted_scope(),
        "the renewed token's response omits scope, so it grants the request"
    );
    Ok(())
}

#[tokio::test]
async fn a_granted_scope_outside_the_character_set_is_refused() -> Result<(), Box<dyn StdError>> {
    let server = MockServer::start().await;
    token_endpoint(
        &server,
        issued("synthetic-token-1", Some("system/a.r quo\"te")),
    )
    .await;

    let source = TokenSource::new(grant(&server, Some(ASKED))?)?;
    let error = source.token().await.err().ok_or("a refused token")?;
    assert!(
        matches!(*error, TokenError::GrantedScope { .. }),
        "{error:?}"
    );
    assert_eq!(None, source.granted_scope(), "the token is not kept");
    Ok(())
}
