// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! What a client may ask for a professional at an onward resource beyond the
//! reads, under `[[ferrosmart.token_exchange.onward]]` (RFC 8693 §2.1;
//! `docs/architecture.md` §13.29): each way the issued token must not widen.
//! No specification governs the setting: our own design.

use super::failed_lookup::Log;
use super::logout::{SID, decide, with_sid};
use super::onward_resource::{exchange_as, token_holding};
use super::*;
use crate::support::LAST_OF_0_27_1;

/// The base of the server that acts for the person.
const TASK: &str = "https://task.example.org/openehr/v1";
/// The onward resource the entries name.
const CDR: &str = "https://cdr.example.org/openehr/v1";
/// Another onward resource, which no entry names.
const OTHER: &str = "https://other.example.org/openehr/v1";
/// Every scope a person may be granted here.
const ALL: &str = "openid user/composition-*.crud user/template-*.crud user/aql-*.crus";
/// What the app of the person is registered for.
const APP: &str = "[\"openid\", \"user/composition-*.crud\", \"user/template-*.crud\", \"user/aql-*.crus\", \"user/*.cruds\"]";
/// What a client is registered for, with scopes no exchange may issue.
const CEILING: &str = "[\"openid\", \"user/composition-*.crud\", \"user/template-*.crud\", \"user/aql-*.crus\", \"system/composition-*.c\", \"patient/composition-*.c\", \"__synthetic_admin\"]";
/// What a role may grant.
const ROLE: &str = "[\"user/composition-*.crud\", \"user/template-*.crud\", \"user/aql-*.crus\", \"user/*.cruds\"]";
/// What an entry allows.
const ENTRY: &str = "[\"user/composition-*.cru\", \"user/template-*.cr\", \"user/aql-*.crs\"]";
/// The write of a composition.
const WRITE: &str = "user/composition-*.c";

/// The clients and their secrets.
const TASK_CLIENT: (&str, &str) = ("task", "synthetic-task-secret");
/// Registered like the first one, and in no entry.
const UNLISTED: (&str, &str) = ("unlisted", "synthetic-unlisted-secret");
/// In an entry, with a registration that only reads.
const READER: (&str, &str) = ("reader", "synthetic-reader-secret");

/// Starts FerroSMART for the platform [`TASK`] whose onward resources are
/// [`CDR`] and [`OTHER`], with an entry at the first for `task` and `reader`
/// alone, whose tokens may carry the role `clinician` or `read-only`.
pub(super) async fn platform() -> Smart {
    // NOTE: the harness ends the last client's table with its `scope`.
    let client = |(client_id, _): (&str, &str)| {
        format!(
            "[[client]]\nclient_id = {client_id:?}\ntoken_endpoint_auth_method = \"client_secret_post\"\n\
             resources = [{TASK:?}, {CDR:?}, {OTHER:?}]\n\
             grant_types = [\"urn:ietf:params:oauth:grant-type:token-exchange\"]\n"
        )
    };
    let grants = format!(
        "[\"authorization_code\"]\nscope = {APP}\n{}scope = {CEILING}\n{}scope = {CEILING}\n{}",
        client(TASK_CLIENT),
        client(UNLISTED),
        client(READER).trim_end(),
    );
    let role = |name: &str| {
        format!("[[ferrosmart.role]]\nname = {name:?}\nupstreams = [\"idp\"]\nscopes = {ROLE}\n")
    };
    let entry = |(client_id, _): (&str, &str)| {
        format!(
            "[[ferrosmart.token_exchange.onward]]\nclient_id = {client_id:?}\nresource = {CDR:?}\n\
             scopes = {ENTRY}\nroles = [\"clinician\", \"read-only\"]\nroles_left_out = [\"administrator\"]\n"
        )
    };
    let smart = Smart::serving(Over {
        grants: &grants,
        ceiling: "[\"user/composition-*.r\", \"user/aql-*.s\"]",
        role: ROLE,
        resource: &format!(
            "[[ferrosmart.resource]]\nbase = {TASK:?}\nkind = \"openehr\"\n\
             onward_resources = [{CDR:?}, {OTHER:?}]\n\
             [[ferrosmart.resource]]\nbase = {CDR:?}\nkind = \"openehr\"\n\
             onward_resources = [{OTHER:?}]\n\
             [[ferrosmart.resource]]\nbase = {OTHER:?}\nkind = \"openehr\"\n{}{}{}{}",
            role("read-only"),
            role("administrator"),
            entry(TASK_CLIENT),
            entry(READER),
        ),
        ..Over::default()
    })
    .await;
    for (client_id, secret) in [TASK_CLIENT, UNLISTED, READER] {
        crate::support::set_secret(&smart.store, client_id, secret).await;
    }
    smart
}

/// Returns the access token of a person holding `roles` who granted `scope`
/// at [`TASK`].
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn person(smart: &Smart, scope: &str, roles: &[&str]) -> String {
    token_holding(smart, TASK, scope, roles)
        .await
        .get("access_token")
        .and_then(Value::as_str)
        .expect("a token")
        .to_owned()
}

/// Asserts that `client` is refused `scope` at `resource` for the person of
/// `token`, with the error `error` and no token.
async fn refused(
    smart: &Smart,
    client: (&str, &str),
    token: &str,
    (resource, scope): (&str, &str),
    error: &str,
) {
    let (status, body) = exchange_as(
        smart,
        client,
        token,
        &[("resource", resource), ("scope", scope)],
    )
    .await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{scope}: {body}");
    assert_eq!(Some(&json!(error)), body.get("error"), "{scope}: {body}");
    assert!(body.get("access_token").is_none(), "no token: {body}");
}

// NOTE: RFC 8693 §2.2.1 and §4.1, the answer states its scope and the token names
// the acting client beside the person.
#[tokio::test]
async fn a_listed_client_gets_each_scope_its_entry_names() {
    let smart = platform().await;
    let subject = token_holding(&smart, TASK, ALL, &["clinician"]).await;
    let token = subject["access_token"].as_str().expect("a token");
    let original = jwt_claims(&subject, "access_token");
    for scope in [
        WRITE,
        "user/composition-*.u",
        "user/template-*.r",
        "user/template-*.c",
        "user/aql-*.cr",
        "user/composition-*.cr user/aql-*.s",
    ] {
        let (status, body) = exchange_as(
            &smart,
            TASK_CLIENT,
            token,
            &[("resource", CDR), ("scope", scope)],
        )
        .await;
        assert_eq!(StatusCode::OK, status, "{scope}: {body}");
        assert_eq!(json!(scope), body["scope"]);
        assert!(body.get("refresh_token").is_none(), "no refresh: {body}");
        let issued = jwt_claims(&body, "access_token");
        assert_eq!(json!(scope), issued["scope"]);
        assert_eq!(original["sub"], issued["sub"], "the person");
        assert_eq!(acting("task"), issued["act"], "the application");
        assert_eq!(json!("task"), issued["client_id"]);
        assert_eq!(json!(CDR), issued["aud"]);
        assert_eq!(json!(["clinician"]), issued["roles"]);
        let (iat, exp) = (issued["iat"].as_i64(), issued["exp"].as_i64());
        assert!(
            exp.expect("exp") - iat.expect("iat") <= 300 && exp <= original["exp"].as_i64(),
            "as short as every exchanged token: {issued}"
        );
    }
    smart.stop().await;
}

// NOTE: RFC 9700 §2.3, the least privilege: a request that names no scope gets the
// reads, never the writes the entry allows.
#[tokio::test]
async fn a_request_without_a_scope_gets_the_reads() {
    let smart = platform().await;
    let token = person(&smart, ALL, &["clinician"]).await;
    let (status, body) = exchange_as(&smart, TASK_CLIENT, &token, &[("resource", CDR)]).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    assert_eq!(json!("user/composition-*.r user/aql-*.s"), body["scope"]);
    smart.stop().await;
}

#[tokio::test]
async fn a_client_in_no_entry_only_reads() {
    let smart = platform().await;
    let token = person(&smart, ALL, &["clinician", "administrator"]).await;
    for scope in [WRITE, "user/template-*.r", "user/aql-*.cr"] {
        refused(&smart, UNLISTED, &token, (CDR, scope), "invalid_scope").await;
    }
    let (status, body) = exchange_as(&smart, UNLISTED, &token, &[("resource", CDR)]).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let issued = jwt_claims(&body, "access_token");
    assert_eq!(json!("user/composition-*.r user/aql-*.s"), issued["scope"]);
    assert!(issued.get("act").is_none(), "no actor: {issued}");
    smart.stop().await;
}

#[tokio::test]
async fn an_entry_counts_at_its_own_resource_alone() {
    let smart = platform().await;
    let token = person(&smart, ALL, &["clinician"]).await;
    for scope in [WRITE, "user/template-*.r", "user/aql-*.cr"] {
        refused(&smart, TASK_CLIENT, &token, (OTHER, scope), "invalid_scope").await;
    }
    smart.stop().await;
}

#[tokio::test]
async fn an_entry_gives_nothing_the_client_s_registration_lacks() {
    let smart = platform().await;
    let token = person(&smart, ALL, &["clinician"]).await;
    for scope in [WRITE, "user/template-*.r", "user/aql-*.cr"] {
        refused(&smart, READER, &token, (CDR, scope), "invalid_scope").await;
    }
    smart.stop().await;
}

#[tokio::test]
async fn an_entry_gives_nothing_the_person_s_token_lacks() {
    let smart = platform().await;
    // NOTE: SMART on openEHR, master08 §Resource Scopes, the scopes of its three
    // families are the ones that say something at an openEHR base.
    for held in [
        "openid user/composition-*.r user/aql-*.s",
        "openid user/composition-*.r user/aql-*.s user/*.cruds",
    ] {
        let token = person(&smart, held, &["clinician"]).await;
        for scope in [
            WRITE,
            "user/composition-*.cr",
            "user/template-*.r",
            "user/aql-*.cr",
        ] {
            refused(&smart, TASK_CLIENT, &token, (CDR, scope), "invalid_scope").await;
        }
    }
    smart.stop().await;
}

#[tokio::test]
async fn a_scope_the_entry_does_not_name_is_refused() {
    let smart = platform().await;
    let token = person(&smart, ALL, &["clinician"]).await;
    for scope in [
        "user/composition-*.d",
        "user/template-*.u",
        "user/aql-*.u",
        "user/*.c",
        "user/composition-*.c user/composition-*.d",
        "system/composition-*.c",
        "patient/composition-*.c",
        "__synthetic_admin",
        "openid",
        "offline_access",
    ] {
        refused(&smart, TASK_CLIENT, &token, (CDR, scope), "invalid_scope").await;
    }
    smart.stop().await;
}

#[tokio::test]
async fn a_role_the_entry_does_not_name_stays_behind() {
    let smart = platform().await;
    for (held, carried) in [
        (vec!["clinician", "administrator"], json!(["clinician"])),
        (
            vec!["administrator", "clinician", "read-only"],
            json!(["clinician", "read-only"]),
        ),
    ] {
        let token = person(&smart, ALL, &held).await;
        for scope in [WRITE, "user/composition-*.r"] {
            let (status, body) = exchange_as(
                &smart,
                TASK_CLIENT,
                &token,
                &[("resource", CDR), ("scope", scope)],
            )
            .await;
            assert_eq!(StatusCode::OK, status, "{body}");
            let issued = jwt_claims(&body, "access_token");
            assert_eq!(carried, issued["roles"], "{held:?}, {scope}");
        }
    }
    smart.stop().await;
}

// NOTE: RFC 8693 §2.2.2, a subject token "unacceptable based on policy" is
// invalid_request.
#[tokio::test]
async fn a_person_with_none_of_the_entry_s_roles_is_refused() {
    let smart = platform().await;
    let token = person(&smart, ALL, &["administrator"]).await;
    refused(&smart, TASK_CLIENT, &token, (CDR, WRITE), "invalid_request").await;
    smart.stop().await;
}

// NOTE: RFC 7662 §2.2 and RFC 8693 §4.1, a resource server that introspects learns
// what one that reads the token does.
#[tokio::test]
async fn introspection_names_the_actor_and_only_the_roles_the_token_carries() {
    let smart = platform().await;
    let token = person(&smart, ALL, &["clinician", "administrator"]).await;
    let (_, body) = exchange_as(
        &smart,
        TASK_CLIENT,
        &token,
        &[("resource", CDR), ("scope", WRITE)],
    )
    .await;
    let issued = body["access_token"].as_str().expect("a token");
    let answer = introspected(&smart, issued).await;
    assert_eq!(json!(true), answer["active"], "{answer}");
    assert_eq!(acting("task"), answer["act"]);
    assert_eq!(json!(["clinician"]), answer["roles"]);
    let own = introspected(&smart, &token).await;
    assert!(own.get("act").is_none(), "the person's own token: {own}");
    assert_eq!(json!(["administrator", "clinician"]), own["roles"]);
    smart.stop().await;
}

/// Returns the introspection answer for `token`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn introspected(smart: &Smart, token: &str) -> Value {
    let caller = smart.token("another-ui", "system/introspect").await;
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", token)
        .finish();
    let request = Request::post("/introspect")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::AUTHORIZATION, format!("Bearer {caller}"))
        .body(Body::from(body))
        .expect("a request");
    let (status, _, body) = smart.send(request).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    serde_json::from_str(&body).expect("JSON")
}

// NOTE: RFC 8693 §4.1, a token with an actor exchanged again would lose the actor
// and regain the roles left out.
#[tokio::test]
async fn a_token_with_an_actor_is_no_subject_token() {
    let smart = platform().await;
    let token = person(&smart, ALL, &["clinician", "administrator"]).await;
    let (status, body) = exchange_as(
        &smart,
        TASK_CLIENT,
        &token,
        &[("resource", CDR), ("scope", "user/composition-*.cr")],
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let acted = body["access_token"].as_str().expect("a token");
    for client in [TASK_CLIENT, UNLISTED] {
        refused(
            &smart,
            client,
            acted,
            (OTHER, "user/composition-*.r"),
            "invalid_request",
        )
        .await;
    }
    smart.stop().await;
}

/// Asserts that no entry lets `task` act for the person of `token` any more.
async fn ended(smart: &Smart, token: &str) {
    for scope in [WRITE, "user/composition-*.r"] {
        refused(smart, TASK_CLIENT, token, (CDR, scope), "invalid_request").await;
    }
}

// NOTE: no specification governs this: our own design; the person's app holds no
// refresh token, so the logout ends their login and leaves the access token.
#[tokio::test]
async fn a_person_who_signed_out_at_the_provider_is_refused() {
    let smart = platform().await;
    let token = person(&smart, ALL, &["clinician"]).await;
    with_sid(&smart).await;
    let path = format!(
        "/frontchannel-logout?iss={}&sid={SID}",
        url::form_urlencoded::byte_serialize(smart.provider.server.uri().as_bytes())
            .collect::<String>()
    );
    let (status, _, _) = smart.get(&path, None).await;
    assert_eq!(StatusCode::OK, status, "the logout succeeds");
    ended(&smart, &token).await;
    smart.stop().await;
}

// NOTE: OpenID Connect RP-Initiated Logout 1.0 §2, the person confirms the logout
// at FerroSMART itself, where no `online_access` grant has to exist.
#[tokio::test]
async fn a_person_who_signed_out_at_ferrosmart_is_refused() {
    let smart = platform().await;
    let subject = token_holding(&smart, TASK, ALL, &["clinician"]).await;
    let token = subject["access_token"].as_str().expect("a token");
    let hint = subject["id_token"].as_str().expect("an ID Token");
    let (cookie, challenge) =
        interaction_logout::to_logout_with(&smart, &[("id_token_hint", hint)]).await;
    let (status, body) = exchange_as(&smart, TASK_CLIENT, token, &[("resource", CDR)]).await;
    assert_eq!(
        StatusCode::OK,
        status,
        "nothing ends before the yes: {body}"
    );
    let (status, _) = decide(&smart, (&cookie, &challenge), true).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    ended(&smart, token).await;
    smart.stop().await;
}

// NOTE: a second login is another session, so its token is not refused for the first.
#[tokio::test]
async fn a_person_who_signs_in_again_is_served_again() {
    let smart = platform().await;
    let first = person(&smart, ALL, &["clinician"]).await;
    let mut tx = smart.store.begin().await.expect("begins");
    tx.end_sessions(&claim_of(&first, "sub"))
        .await
        .expect("ends");
    commit(tx).await;
    let second = person(&smart, ALL, &["clinician"]).await;
    ended(&smart, &first).await;
    let (status, body) = exchange_as(
        &smart,
        TASK_CLIENT,
        &second,
        &[("resource", CDR), ("scope", WRITE)],
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{body}");
    smart.stop().await;
}

/// Returns the `act` of a token `client` acts with.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn acting(client: &str) -> Value {
    json!({ "sub": client })
}

/// Returns the claim `name` of `token`, a string.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn claim_of(token: &str, name: &str) -> String {
    jwt_claims(&json!({ "access_token": token }), "access_token")
        .get(name)
        .and_then(Value::as_str)
        .expect("the claim")
        .to_owned()
}

#[tokio::test]
async fn a_person_whose_sessions_an_administrator_ended_is_refused() {
    let smart = platform().await;
    let token = person(&smart, ALL, &["clinician"]).await;
    let mut tx = smart.store.begin().await.expect("begins");
    tx.end_sessions(&claim_of(&token, "sub"))
        .await
        .expect("ends");
    commit(tx).await;
    ended(&smart, &token).await;
    smart.stop().await;
}

#[tokio::test]
async fn a_person_whose_access_an_administrator_revoked_is_refused() {
    let smart = platform().await;
    let token = person(&smart, ALL, &["clinician"]).await;
    let record = smart
        .store
        .access_token(&claim_of(&token, "jti"))
        .await
        .expect("reads")
        .expect("recorded");
    let grant = record.grant.expect("a grant").id;
    let mut tx = smart.store.begin().await.expect("begins");
    tx.revoke_subject_grant(&claim_of(&token, "sub"), &grant)
        .await
        .expect("revokes");
    commit(tx).await;
    ended(&smart, &token).await;
    smart.stop().await;
}

/// Asserts that introspection answers each claim of the exchanged token of
/// `body` as the token carries it, and names none it does not carry.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
pub(super) async fn answered_as_carried(smart: &Smart, body: &Value) {
    let token = body["access_token"].as_str().expect("a token");
    let carried = jwt_claims(body, "access_token");
    let answer = introspected(smart, token).await;
    assert_eq!(Some(&json!(true)), answer.get("active"), "{answer}");
    for claim in [
        "sub",
        "aud",
        "client_id",
        "scope",
        "exp",
        "iat",
        "patient",
        "encounter",
        "ehrId",
        "fhirUser",
        "roles",
        "act",
        "auth_time",
        "acr",
    ] {
        assert_eq!(carried.get(claim), answer.get(claim), "{claim}: {answer}");
    }
}

// NOTE: no specification governs this: our own design; the start warns with the reason.
#[tokio::test]
async fn an_entry_says_what_its_client_s_registration_lacks() {
    let smart = platform().await;
    let of = |client_id: &'static str| {
        smart
            .settings
            .onward_exchanges
            .get(&(client_id.to_owned(), CDR.to_owned()))
            .expect("an entry")
    };
    let onward = &smart.settings.onward_resources;
    let client = async |client_id: &str| {
        let read = smart.store.client(client_id).await.expect("reads");
        read.expect("registered")
    };
    let task = client("task").await;
    assert_eq!(None, of("task").unusable_by(&task, CDR, onward));
    let without = |change: fn(&mut ferrosmart::clients::Client)| {
        let mut changed = task.clone();
        change(&mut changed);
        of("task").unusable_by(&changed, CDR, onward)
    };
    for (reason, found) in [
        (
            "is public",
            of("task").unusable_by(&client("app").await, CDR, onward),
        ),
        (
            "no token exchange grant",
            without(|client| client.grant_types.clear()),
        ),
        (
            "do not list the onward resource",
            without(|client| client.resources.retain(|base| base != CDR)),
        ),
        (
            "no base the resource is onward from",
            without(|client| client.resources.retain(|base| base != TASK)),
        ),
        (
            "lacks a scope",
            of("reader").unusable_by(&client("reader").await, CDR, onward),
        ),
    ] {
        assert!(
            found.is_some_and(|found| found.contains(reason)),
            "{reason}: {found:?}"
        );
    }
    smart.stop().await;
}

// NOTE: RFC 7662 §2.2, the answer describes the token it was asked about, which here
// was exchanged from one with a launch context.
#[tokio::test]
async fn introspection_says_of_an_exchanged_token_what_the_token_says() {
    let smart = platform().await;
    let token = person(&smart, ALL, &["clinician", "administrator"]).await;
    run(
        &smart,
        "UPDATE authorization_grant SET context = \
         '{\"patient\": \"synthetic-patient\", \"encounter\": \"synthetic-encounter\"}'",
    )
    .await;
    let own = introspected(&smart, &token).await;
    assert_eq!(json!("synthetic-patient"), own["patient"], "{own}");
    for client in [TASK_CLIENT, UNLISTED] {
        let (status, body) = exchange_as(&smart, client, &token, &[("resource", CDR)]).await;
        assert_eq!(StatusCode::OK, status, "{body}");
        answered_as_carried(&smart, &body).await;
    }
    smart.stop().await;
}

// NOTE: BALP 1.1.4 `IHE.IUA.71`, the person is the record's `agent:user`; a refused
// exchange names them too, so a token in the wrong hands can be traced.
#[tokio::test]
async fn a_refusal_names_the_person_and_their_token_and_never_its_value() {
    let smart = platform().await;
    let token = person(&smart, ALL, &["clinician"]).await;
    let (subject, jti) = (claim_of(&token, "sub"), claim_of(&token, "jti"));
    let (log, _guard) = Log::start();
    let forbidden = (CDR, "user/composition-*.d");
    refused(&smart, TASK_CLIENT, &token, forbidden, "invalid_scope").await;
    let mut tx = smart.store.begin().await.expect("begins");
    tx.revoke_access_token(&jti).await.expect("revokes");
    commit(tx).await;
    refused(&smart, TASK_CLIENT, &token, (CDR, WRITE), "invalid_request").await;

    let text = log.text();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("the exchange of a person's token was refused"))
        .collect();
    assert_eq!(2, lines.len(), "{text}");
    for line in lines {
        assert!(line.contains(&subject) && line.contains(&jti), "{line}");
    }
    assert!(!text.contains(&token), "never the token: {text}");

    let filed = smart
        .store
        .audit_records(&ferrosmart::store::audit::AuditQuery {
            subject: Some(subject.clone()),
            client: Some(String::from(TASK_CLIENT.0)),
            limit: 100,
            ..ferrosmart::store::audit::AuditQuery::default()
        })
        .await
        .expect("the records read");
    assert_eq!(2, filed.len(), "both are filed under the person: {filed:?}");
    for record in filed {
        let record = json!(record).to_string();
        for part in [&subject, &jti] {
            assert!(record.contains(part), "{part}: {record}");
        }
    }
    smart.stop().await;
}

// NOTE: RFC 6749 §10.3, an access token is kept confidential, so the request a record
// holds leaves it out.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_record_of_an_exchange_leaves_the_tokens_out() {
    use base64::Engine as _;
    let smart = platform().await;
    let token = person(&smart, ALL, &["clinician"]).await;
    let actor = "synthetic-actor-token";
    for extra in [&[("resource", CDR)][..], &[("actor_token", actor)]] {
        exchange_as(&smart, TASK_CLIENT, &token, extra).await;
    }
    let requests: Vec<String> = records(&smart.store)
        .await
        .iter()
        .filter_map(|record| record.pointer("/entity/0/query").and_then(Value::as_str))
        .map(|query| {
            let raw = base64::engine::general_purpose::STANDARD
                .decode(query)
                .expect("base64");
            String::from_utf8(raw).expect("UTF-8")
        })
        .filter(|request| request.contains("token-exchange"))
        .collect();
    assert_eq!(2, requests.len(), "{requests:?}");
    for request in requests {
        assert!(request.contains("subject_token="), "it was sent: {request}");
        for secret in [token.as_str(), actor] {
            assert!(!request.contains(secret), "{request}");
        }
    }
    smart.stop().await;
}

#[tokio::test]
async fn the_audit_line_says_who_asked_what_and_why_it_was_refused() {
    let smart = platform().await;
    let token = person(&smart, ALL, &["clinician", "administrator"]).await;
    let (log, _guard) = Log::start();
    let (status, body) = exchange_as(
        &smart,
        TASK_CLIENT,
        &token,
        &[("resource", CDR), ("scope", WRITE)],
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let issued = body["access_token"].as_str().expect("a token");
    let granted = log.text();
    for part in ["token.exchange", CDR, WRITE, "[\"clinician\"]"] {
        assert!(granted.contains(part), "{part} of the grant: {granted}");
    }
    refused(
        &smart,
        TASK_CLIENT,
        &token,
        (CDR, "user/composition-*.d"),
        "invalid_scope",
    )
    .await;
    refused(
        &smart,
        TASK_CLIENT,
        &token,
        ("https://elsewhere.example.org/synthetic", WRITE),
        "invalid_target",
    )
    .await;
    let text = log.text();
    for part in [
        "the exchange of a person's token was refused",
        "a requested scope is wider than the exchange allows",
        "the target is not an onward resource of the subject token's",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    for part in [
        token.as_str(),
        issued,
        TASK_CLIENT.1,
        "composition-*.d",
        "elsewhere.example.org",
    ] {
        assert!(
            !text.contains(part),
            "nothing of the client's own text: {text}"
        );
    }
    smart.stop().await;
}

// NOTE: 0.27.1 kept the login of an `online_access` grant alone, so nobody could say
// when the login of any other ended. The upgrade signs nobody out; an entry waits for a login.
#[tokio::test]
async fn after_the_upgrade_access_stays_and_an_entry_waits_for_the_next_login() {
    let smart = platform().await;
    let before = person(&smart, ALL, &["clinician"]).await;
    forget_logins(&smart).await;
    let smart = smart.upgraded(LAST_OF_0_27_1).await;

    let answer = introspected(&smart, &before).await;
    assert_eq!(
        json!(true),
        answer["active"],
        "nobody is signed out: {answer}"
    );
    assert_eq!(json!(["clinician"]), answer["roles"]);
    let (status, body) = exchange_as(&smart, UNLISTED, &before, &[("resource", CDR)]).await;
    assert_eq!(StatusCode::OK, status, "the reads go on: {body}");
    ended(&smart, &before).await;

    let after = person(&smart, ALL, &["clinician"]).await;
    let (status, body) = exchange_as(
        &smart,
        TASK_CLIENT,
        &after,
        &[("resource", CDR), ("scope", WRITE)],
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{body}");
    smart.stop().await;
}

/// Leaves the grants of `smart` as 0.27.1 did, which kept the login of an
/// `online_access` grant alone.
async fn forget_logins(smart: &Smart) {
    run(
        smart,
        "UPDATE authorization_grant SET upstream_session = NULL \
         WHERE access IS DISTINCT FROM 'online'",
    )
    .await;
}

/// Runs `statement` on the database of `smart`.
async fn run(smart: &Smart, statement: &'static str) {
    use sqlx::Connection as _;
    let mut connection =
        sqlx::PgConnection::connect(secrecy::ExposeSecret::expose_secret(&smart.database.url))
            .await
            .expect("connects");
    sqlx::query(statement)
        .execute(&mut connection)
        .await
        .expect("updated");
}
