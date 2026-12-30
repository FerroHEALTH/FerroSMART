// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The scopes, the roles and the consent preview through the admin API
//! (#1400) against a real PostgreSQL: each held to its OpenAPI schema,
//! the preview drawn by the rule the authorization endpoint offers by.

use std::collections::BTreeMap;

use ferrosmart::authorize::consent::{FhirUser, offer};
use ferrosmart::launch::context::Context;
use ferrosmart::store::grant::{Access, NewGrant};
use http::{Method, StatusCode};
use serde_json::json;

use crate::admin_subjects::{checked, granted};
use crate::introspection::{ISSUER, Server, unique};
use crate::support::RESOURCE;

/// The role and the app every case reads.
const SETTINGS: &str = "[[ferrosmart.role]]\nname = \"clinician\"\n\
    scopes = [\"user/Observation.rs\", \"patient/*.rs\"]\n\
    [[client]]\nclient_id = \"viewer\"\ntoken_endpoint_auth_method = \"none\"\n\
    redirect_uris = [\"https://viewer.example.org/callback\"]\n\
    scope = [\"openid\", \"fhirUser\", \"launch\", \"launch/patient\", \"patient/*.rs\", \
    \"user/Observation.rs\", \"user/Patient.rs\", \"offline_access\"]\n\
    grant_types = [\"authorization_code\", \"refresh_token\"]\n";

/// The three reads.
const READS: [&str; 3] = [
    "/admin/scopes",
    "/admin/roles",
    "/admin/clients/viewer/consent?role=clinician",
];

#[tokio::test]
async fn the_scopes_name_their_roles_clients_and_live_grants() {
    let server = Server::start_with(SETTINGS).await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    granted(&server, "alice", Access::Offline, None).await;
    let route = "/admin/scopes";
    let (status, _, body) = checked(&server, Method::GET, route, route, &admin).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let row = |scope: &str| {
        body["scopes"]
            .as_array()
            .expect("scopes")
            .iter()
            .find(|row| row["scope"] == json!(scope))
            .unwrap_or_else(|| panic!("{scope} is listed: {body}"))
            .clone()
    };
    let wildcard = row("patient/*.rs");
    assert_eq!(json!(["clinician"]), wildcard["roles"]);
    assert_eq!(json!(["viewer"]), wildcard["clients"]);
    assert_eq!(
        json!(1),
        wildcard["grants"],
        "it covers the grant's patient/Observation.rs"
    );
    assert_eq!(json!(false), wildcard["fixed"]);
    let openid = row("openid");
    assert_eq!(json!(true), openid["fixed"]);
    assert_eq!(json!(1), openid["grants"]);
    assert_eq!(json!([]), openid["roles"], "no role lists openid");
    assert_eq!(
        json!(["clinician"]),
        row("user/Observation.rs")["roles"],
        "the role lists it"
    );
    assert_eq!(
        json!([]),
        row("user/Patient.rs")["roles"],
        "only the ceiling lists it"
    );
    row("launch/encounter");
    assert!(
        body["locales"]
            .as_array()
            .expect("locales")
            .contains(&body["locale"]),
        "the words are in a language of the catalog: {body}"
    );
    server.stop().await;
}

#[tokio::test]
async fn the_scopes_are_worded_in_the_language_asked() {
    let server = Server::start_with(SETTINGS).await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    let route = "/admin/scopes";
    let (_, _, english) = checked(&server, Method::GET, route, route, &admin).await;
    assert_eq!(json!("en"), english["locale"], "English without a locale");
    for tag in english["locales"].as_array().expect("locales") {
        let tag = tag.as_str().expect("a tag");
        let path = format!("{route}?locale={tag}");
        let (status, _, body) = checked(&server, Method::GET, route, &path, &admin).await;
        assert_eq!(StatusCode::OK, status, "{path}: {body}");
        assert_eq!(json!(tag), body["locale"], "{path}");
    }
    server.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_roles_count_the_people_whose_newest_grant_carries_them() {
    let server = Server::start_with(SETTINGS).await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    let roles = [String::from("clinician")];
    for subject in ["alice", "bob"] {
        server
            .store
            .create_grant(&NewGrant {
                id: &unique(),
                client_id: "viewer",
                subject,
                fhir_user: None,
                audience: RESOURCE,
                scope: "openid user/Observation.rs",
                context: &json!({}),
                auth_time: None,
                access: None,
                upstream_session: None,
                basis: Some("page"),
                roles: if subject == "alice" { &roles } else { &[] },
                acr: None,
                dpop_jkt: None,
                person_claims: None,
                upstream_login: None,
                upstream_provider: None,
                own_patient: false,
                asks_record: false,
            })
            .await
            .expect("recorded");
    }
    let route = "/admin/roles";
    let (status, _, body) = checked(&server, Method::GET, route, route, &admin).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    assert_eq!(
        json!([{
            "role": "clinician",
            "scopes": ["user/Observation.rs", "patient/*.rs"],
            "people": 1,
        }]),
        body["roles"]
    );
    assert!(body["upstreams"].is_array(), "{body}");
    server.stop().await;
}

#[tokio::test]
async fn the_consent_preview_offers_what_the_authorization_endpoint_offers() {
    let server = Server::start_with(SETTINGS).await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    let template = "/admin/clients/{client_id}/consent";
    let path = "/admin/clients/viewer/consent?role=clinician";
    let (status, _, body) = checked(&server, Method::GET, template, path, &admin).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let client = server
        .store
        .registered_client("viewer")
        .await
        .expect("read")
        .expect("registered")
        .client;
    let roles = BTreeMap::from([(
        String::from("clinician"),
        vec![
            String::from("user/Observation.rs"),
            String::from("patient/*.rs"),
        ],
    )]);
    let context = Context {
        patient: Some(String::from("preview")),
        encounter: Some(String::from("preview")),
        ..Context::default()
    };
    let expected = offer(
        &client.scopes.join(" "),
        &client,
        &[String::from("clinician")],
        &roles,
        FhirUser::Present,
        Some(&context),
        ferrosmart::picker::Reach::Nothing,
    );
    let offered: Vec<&str> = body["scopes"]
        .as_array()
        .expect("scopes")
        .iter()
        .map(|row| row["scope"].as_str().expect("a scope"))
        .collect();
    assert_eq!(expected, offered);
    assert!(
        !offered.contains(&"user/Patient.rs"),
        "the role does not list it"
    );
    assert!(offered.contains(&"patient/*.rs"), "{body}");
    server.stop().await;
}

#[tokio::test]
async fn the_consent_preview_refuses_an_unknown_role_or_client() {
    let server = Server::start_with(SETTINGS).await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    let template = "/admin/clients/{client_id}/consent";
    for path in [
        "/admin/clients/viewer/consent",
        "/admin/clients/viewer/consent?role=surgeon",
        "/admin/clients/viewer/consent?role=clinician&colour=red",
    ] {
        let (status, _, body) = checked(&server, Method::GET, template, path, &admin).await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{path}: {body}");
    }
    let path = "/admin/clients/nobody/consent?role=clinician";
    let (status, _, body) = checked(&server, Method::GET, template, path, &admin).await;
    assert_eq!(StatusCode::NOT_FOUND, status, "{body}");
    server.stop().await;
}

#[tokio::test]
async fn the_scopes_and_roles_refuse_a_query_they_do_not_take() {
    let server = Server::start_with(SETTINGS).await;
    let admin = server.token("admin", "system/admin", ISSUER).await;
    for (route, path) in [
        ("/admin/scopes", "/admin/scopes?colour=red"),
        ("/admin/scopes", "/admin/scopes?locale=en&locale=nl"),
        ("/admin/roles", "/admin/roles?locale=en"),
    ] {
        let (status, _, body) = checked(&server, Method::GET, route, path, &admin).await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{path}: {body}");
    }
    server.stop().await;
}

#[tokio::test]
async fn the_policy_reads_admit_only_a_token_with_the_admin_scope() {
    let server = Server::start_with(SETTINGS).await;
    let introspector = server.token("rs", "system/introspect", ISSUER).await;
    for route in READS {
        let (status, _, _) = server.call(Method::GET, route, None, None).await;
        assert_eq!(StatusCode::UNAUTHORIZED, status, "{route}: no token");
        let (status, _, _) = server
            .call(Method::GET, route, None, Some(&introspector))
            .await;
        assert_eq!(StatusCode::FORBIDDEN, status, "{route}: no admin scope");
    }
    server.stop().await;
}
