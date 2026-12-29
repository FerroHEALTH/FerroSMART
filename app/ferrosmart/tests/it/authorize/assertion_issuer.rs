// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The token exchange of a trusted assertion issuer's assertion of a
//! professional (RFC 8693 §2.1; `docs/architecture.md` §13.35), through the
//! whole stack against a real PostgreSQL, each refusal its own case.

use base64::Engine as _;
use ferrohealth_smart::client::assertion::AssertionKey;
use ferrohealth_smart::jws::algorithm::Algorithm as JwsAlgorithm;
use sqlx::Connection as _;

use super::*;
use crate::support::{Keys, ec_key, ml_dsa_key, rsa_key};

/// The token endpoint of [`ISSUER`], the assertion's audience.
const TOKEN_URL: &str = "https://smart.example.org/token";
/// The openEHR base the exchanged tokens are for.
const OPENEHR: &str = "https://cdr.example.org/openehr/v1";
/// The FHIR base the professional's own grant is for.
const FHIR: &str = "https://ehr.example.org/fhir";
/// The grant type of a token exchange (RFC 8693 §2.1).
const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
/// The token type of a JWT (RFC 8693 §3).
const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
/// The assertion type of RFC 7523 §2.2.
const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// The professional the cases assert.
const PROFESSIONAL: &str = "hp-1";

/// The writer of a fresh key file and the algorithm it signs user
/// assertions with.
type UserKey = (
    fn(&std::path::Path, &str) -> std::path::PathBuf,
    JwsAlgorithm,
);

/// FerroSMART with a login upstream, whose client `ferrotask` is a trusted
/// assertion issuer unless the case configures none, and whose client
/// `other` may exchange tokens but is no issuer.
struct Server {
    /// The server.
    smart: Smart,
    /// The key both clients sign their client assertions with.
    key: AssertionKey,
    /// The key `ferrotask` signs its user assertions with, when it is not
    /// [`Server::key`].
    user_key: Option<AssertionKey>,
    /// The directory of the clients' key, kept for the case's length.
    keys: Keys,
}

impl Server {
    /// Starts a server with `issuer` as the `[[ferrosmart.assertion_issuer]]`
    /// table, none when it is empty, whose clients sign both kinds of
    /// assertion with one ES384 key.
    async fn start(issuer: &str) -> Self {
        Self::start_signing(issuer, None).await
    }

    /// Starts a server as [`Server::start`] does, with `user` as the key file
    /// and algorithm of the user assertions, registered as `user-1` beside
    /// the client assertion key, when it is named.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    async fn start_signing(issuer: &str, user: Option<UserKey>) -> Self {
        let keys = Keys::new();
        let pem = std::fs::read(ec_key(keys.dir.path(), "client.pem")).expect("the key reads");
        let key = AssertionKey::from_pem(
            &pem,
            Some(crate::support::jws_algorithm(Algorithm::ES384)),
            Some(String::from("client-1")),
        )
        .expect("a client key");
        let user_key = user.map(|(write, algorithm)| {
            let pem = std::fs::read(write(keys.dir.path(), "user.pem")).expect("the key reads");
            AssertionKey::from_pem(&pem, Some(algorithm), Some(String::from("user-1")))
                .expect("a user assertion key")
        });
        let mut published = vec![key.public_jwk()];
        published.extend(user_key.iter().map(AssertionKey::public_jwk));
        let set = crate::support::inline(&json!({ "keys": published }));
        let client = |id: &str| {
            format!(
                "\n[[client]]\nclient_id = {id:?}\ntoken_endpoint_auth_method = \"private_key_jwt\"\njwks = {set}\n\
                 scope = [\"user/composition-*.r\", \"user/aql-*.s\", \"user/composition-*.cru\"]\n\
                 resources = [{OPENEHR:?}]\ngrant_types = [{TOKEN_EXCHANGE:?}]"
            )
        };
        let ceiling = format!(
            "[\"openid\", \"fhirUser\", \"user/Observation.rs\"]{}{}",
            client("ferrotask"),
            client("other")
        );
        let resource = format!(
            "[[ferrosmart.resource]]\nbase = {FHIR:?}\n\
             [[ferrosmart.resource]]\nbase = {OPENEHR:?}\nkind = \"openehr\"\n"
        );
        let smart = Smart::start_setting(
            "[\"authorization_code\"]",
            &ceiling,
            "[\"user/Observation.rs\"]",
            &resource,
            &[REDIRECT],
            issuer,
        )
        .await;
        Self {
            smart,
            key,
            user_key,
            keys,
        }
    }

    /// Records a live grant of `subject` at the FHIR base, its `fhirUser`
    /// and scope as given, with a live access token under it.
    async fn grant(&self, subject: &str, fhir_user: &str, scope: &str) {
        let url = &self.smart.database.url;
        let mut connection = sqlx::PgConnection::connect(secrecy::ExposeSecret::expose_secret(url))
            .await
            .expect("connects");
        let id = format!("grant-{subject}");
        sqlx::query(
            "INSERT INTO authorization_grant (id, client_id, subject, fhir_user, audience, scope, \
             own_patient) VALUES ($1, 'epd', $2, $3, $4, $5, false)",
        )
        .bind(&id)
        .bind(subject)
        .bind(fhir_user)
        .bind(FHIR)
        .bind(scope)
        .execute(&mut connection)
        .await
        .expect("the grant is recorded");
        sqlx::query(
            "INSERT INTO access_token (jti, client_id, subject, audience, scope, issued_at, expires_at, grant_id) \
             VALUES ($1, 'epd', $2, $3, $4, now(), now() + interval '5 minutes', $5)",
        )
        .bind(format!("at-{subject}"))
        .bind(subject)
        .bind(FHIR)
        .bind(scope)
        .bind(&id)
        .execute(&mut connection)
        .await
        .expect("the access token is recorded");
    }

    /// Returns the client assertion of `client`.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    fn client_assertion(&self, client: &str) -> String {
        let now = jiff::Timestamp::now().as_second();
        self.key
            .sign(
                "JWT",
                &json!({"iss": client, "sub": client, "aud": TOKEN_URL, "exp": now + 60, "jti": unique()}),
            )
            .expect("signs")
    }

    /// Returns the assertion of `sub` by `ferrotask`, with `change` applied
    /// to its claims, typed `typ`.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    fn assertion(&self, sub: &str, typ: &str, change: impl FnOnce(&mut Value)) -> String {
        let now = jiff::Timestamp::now().as_second();
        let mut claims = json!({
            "iss": "ferrotask", "sub": sub, "aud": TOKEN_URL, "iat": now, "exp": now + 60,
            "jti": unique(), "cds_client": "https://fhir-ehr.example.com/"
        });
        change(&mut claims);
        self.user_key
            .as_ref()
            .unwrap_or(&self.key)
            .sign(typ, &claims)
            .expect("signs")
    }

    /// Posts a token exchange of `subject_token` by `client`, with `extra`
    /// parameters, and returns the status and the JSON body.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    async fn exchange(
        &self,
        client: &str,
        subject_token: &str,
        extra: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let assertion = self.client_assertion(client);
        let mut form = vec![
            ("grant_type", TOKEN_EXCHANGE),
            ("client_assertion_type", JWT_BEARER),
            ("client_assertion", assertion.as_str()),
            ("subject_token", subject_token),
            ("subject_token_type", JWT),
        ];
        form.extend_from_slice(extra);
        let (status, _, body) = self.smart.post("/token", &form, None).await;
        (status, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    /// Drops the database.
    async fn stop(self) {
        self.smart.stop().await;
    }
}

/// The trusted issuer table of the cases: `ferrotask` for the professionals
/// whose `sub` starts `hp-`.
fn issuer_table() -> String {
    format!(
        "[[ferrosmart.assertion_issuer]]\nclient_id = \"ferrotask\"\naudiences = [{OPENEHR:?}]\n\
         subjects = [\"hp-*\"]\n"
    )
}

/// Returns an id no other assertion of the run carries.
fn unique() -> String {
    let mut bytes = [0_u8; 12];
    aws_lc_rs::rand::fill(&mut bytes).expect("draws");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Asserts that `answer` is the refusal `expected`, its `error` and its
/// `error_description` joined by `: `.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn assert_refused(answer: &(StatusCode, Value), expected: &str, case: &str) {
    assert_eq!(StatusCode::BAD_REQUEST, answer.0, "{case}: {}", answer.1);
    let found = format!(
        "{}: {}",
        answer
            .1
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        answer
            .1
            .get("error_description")
            .and_then(Value::as_str)
            .unwrap_or_default()
    );
    assert_eq!(expected, found, "{case}");
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_trusted_issuer_s_assertion_of_a_professional_is_exchanged() {
    let server = Server::start(&issuer_table()).await;
    server
        .grant(
            PROFESSIONAL,
            "Practitioner/d-1",
            "openid fhirUser user/Observation.rs",
        )
        .await;
    let assertion = server.assertion(PROFESSIONAL, "user-assertion+jwt", |_| {});
    let asserted_exp = crate::support::claims(&assertion)["exp"]
        .as_i64()
        .expect("an exp");
    let (status, body) = server.exchange("ferrotask", &assertion, &[]).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    assert_eq!(
        Some("urn:ietf:params:oauth:token-type:access_token"),
        body["issued_token_type"].as_str(),
        "RFC 8693 §2.2.1"
    );
    assert!(body.get("refresh_token").is_none(), "no refresh token");
    let token = crate::support::claims(body["access_token"].as_str().expect("a token"));
    assert_eq!(Some(PROFESSIONAL), token["sub"].as_str());
    assert_eq!(Some(OPENEHR), token["aud"].as_str());
    assert_eq!(json!({"sub": "ferrotask"}), token["act"], "RFC 8693 §4.1");
    assert_eq!(Some("ferrotask"), token["client_id"].as_str());
    assert_eq!(Some("Practitioner/d-1"), token["fhirUser"].as_str());
    assert_eq!(
        Some("user/composition-*.r user/aql-*.s"),
        token["scope"].as_str(),
        "the read-only ceiling"
    );
    assert!(
        token["exp"].as_i64().is_some_and(|exp| exp <= asserted_exp),
        "the token never outlives the assertion"
    );
    server.stop().await;
}

/// One refusal case: its name, the client, the assertion, the extra
/// parameters and the refusal expected.
type Case = (
    &'static str,
    &'static str,
    String,
    Vec<(&'static str, &'static str)>,
    &'static str,
);

/// Returns the refusal cases of an assertion's claims.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn claim_cases(server: &Server) -> Vec<Case> {
    let typed =
        |sub: &str, change: fn(&mut Value)| server.assertion(sub, "user-assertion+jwt", change);
    vec![
        (
            "unknown issuer",
            "other",
            typed(PROFESSIONAL, |c| c["iss"] = json!("other")),
            vec![],
            "invalid_request: the client is not a trusted assertion issuer",
        ),
        (
            "wrong aud",
            "ferrotask",
            typed(PROFESSIONAL, |c| c["aud"] = json!(ISSUER)),
            vec![],
            "invalid_grant: the assertion's aud is not this token endpoint",
        ),
        (
            "another iss",
            "ferrotask",
            typed(PROFESSIONAL, |c| c["iss"] = json!("other")),
            vec![],
            "invalid_grant: the assertion's iss is not the client",
        ),
        (
            "subject outside the set",
            "ferrotask",
            typed("nurse-1", |_| {}),
            vec![],
            "invalid_grant: the subject is outside the issuer's subjects",
        ),
        (
            "a patient",
            "ferrotask",
            typed("hp-patient", |_| {}),
            vec![],
            "invalid_grant: the subject holds no live grant of a professional",
        ),
        (
            "no grant",
            "ferrotask",
            typed("hp-unknown", |_| {}),
            vec![],
            "invalid_grant: the subject holds no live grant of a professional",
        ),
        (
            "too long",
            "ferrotask",
            typed(PROFESSIONAL, |c| {
                let iat = c["iat"].as_i64().unwrap_or_default();
                c["exp"] = json!(iat + 400);
            }),
            vec![],
            "invalid_grant: the assertion lives longer than the issuer allows",
        ),
        (
            "expired",
            "ferrotask",
            typed(PROFESSIONAL, |c| {
                let iat = c["iat"].as_i64().unwrap_or_default();
                c["iat"] = json!(iat - 300);
                c["exp"] = json!(iat - 200);
            }),
            vec![],
            "invalid_grant: the assertion has expired",
        ),
        (
            "no jti",
            "ferrotask",
            typed(PROFESSIONAL, |c| c["jti"] = Value::Null),
            vec![],
            "invalid_grant: the assertion names no jti",
        ),
    ]
}

/// Returns the refusal cases of a request's shape around a valid assertion.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn request_cases(server: &Server) -> Vec<Case> {
    let typed =
        |sub: &str, change: fn(&mut Value)| server.assertion(sub, "user-assertion+jwt", change);
    vec![
        (
            "a client assertion type",
            "ferrotask",
            server.assertion(PROFESSIONAL, "JWT", |_| {}),
            vec![],
            "invalid_request: the subject_token is not typed user-assertion+jwt",
        ),
        (
            "an actor token",
            "ferrotask",
            typed(PROFESSIONAL, |_| {}),
            vec![("actor_token", "x"), ("actor_token_type", JWT)],
            "invalid_request: an actor token is not taken",
        ),
        (
            "a write scope",
            "ferrotask",
            typed(PROFESSIONAL, |_| {}),
            vec![("scope", "user/composition-*.cru")],
            "invalid_scope: a requested scope is wider than the exchange allows",
        ),
        (
            "offline access",
            "ferrotask",
            typed(PROFESSIONAL, |_| {}),
            vec![("scope", "user/composition-*.r offline_access")],
            "invalid_scope: a requested scope is wider than the exchange allows",
        ),
        (
            "another target",
            "ferrotask",
            typed(PROFESSIONAL, |_| {}),
            vec![("resource", FHIR)],
            "invalid_target: the target is not one of the issuer's audiences",
        ),
    ]
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_assertion_breaking_a_rule_is_refused() {
    let server = Server::start(&issuer_table()).await;
    server
        .grant(PROFESSIONAL, "Practitioner/d-1", "user/Observation.rs")
        .await;
    server
        .grant("hp-patient", "Patient/p-1", "user/Observation.rs")
        .await;
    server
        .grant("nurse-1", "Practitioner/n-1", "user/Observation.rs")
        .await;
    for (case, client, assertion, extra, error) in claim_cases(&server)
        .into_iter()
        .chain(request_cases(&server))
    {
        let answer = server.exchange(client, &assertion, &extra).await;
        assert_refused(&answer, error, case);
    }
    let forged = AssertionKey::from_pem(
        &std::fs::read(ec_key(server.keys.dir.path(), "forger.pem")).expect("reads"),
        Some(crate::support::jws_algorithm(Algorithm::ES384)),
        Some(String::from("client-1")),
    )
    .expect("a key");
    let now = jiff::Timestamp::now().as_second();
    let forgery = forged
        .sign(
            "user-assertion+jwt",
            &json!({"iss": "ferrotask", "sub": PROFESSIONAL, "aud": TOKEN_URL, "iat": now, "exp": now + 60, "jti": unique()}),
        )
        .expect("signs");
    let answer = server.exchange("ferrotask", &forgery, &[]).await;
    assert_refused(
        &answer,
        "invalid_grant: the assertion does not verify",
        "a forged signature",
    );
    server.stop().await;
}

#[tokio::test]
async fn an_assertion_is_used_once() {
    let server = Server::start(&issuer_table()).await;
    server
        .grant(PROFESSIONAL, "PractitionerRole/r-1", "user/Observation.rs")
        .await;
    let assertion = server.assertion(PROFESSIONAL, "user-assertion+jwt", |_| {});
    let (status, body) = server.exchange("ferrotask", &assertion, &[]).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let replay = server.exchange("ferrotask", &assertion, &[]).await;
    assert_refused(
        &replay,
        "invalid_grant: the assertion was used before",
        "a replayed jti",
    );
    server.stop().await;
}

#[tokio::test]
async fn without_a_trusted_issuer_the_exchange_takes_no_assertion() {
    let server = Server::start("").await;
    server
        .grant(PROFESSIONAL, "Practitioner/d-1", "user/Observation.rs")
        .await;
    let assertion = server.assertion(PROFESSIONAL, "user-assertion+jwt", |_| {});
    let answer = server.exchange("ferrotask", &assertion, &[]).await;
    assert_refused(
        &answer,
        "invalid_request: the subject_token_type is not an access token",
        "the feature is off",
    );
    assert_eq!(
        Some("the subject_token_type is not an access token"),
        answer.1["error_description"].as_str(),
        "the exchange answers as it does without the feature"
    );
    server.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_ml_dsa_65_assertion_of_a_professional_is_exchanged() {
    let server =
        Server::start_signing(&issuer_table(), Some((ml_dsa_key, JwsAlgorithm::MlDsa65))).await;
    server
        .grant(PROFESSIONAL, "Practitioner/d-1", "user/Observation.rs")
        .await;
    let assertion = server.assertion(PROFESSIONAL, "user-assertion+jwt", |_| {});
    let header = crate::support::claims(&format!(
        "x.{}",
        assertion.split('.').next().expect("a header")
    ));
    assert_eq!(Some("ML-DSA-65"), header["alg"].as_str(), "RFC 9964 §5");
    assert_eq!(Some("user-1"), header["kid"].as_str());
    let (status, body) = server.exchange("ferrotask", &assertion, &[]).await;
    assert_eq!(StatusCode::OK, status, "an AKP key verifies it: {body}");
    let token = crate::support::claims(body["access_token"].as_str().expect("a token"));
    assert_eq!(Some(PROFESSIONAL), token["sub"].as_str());
    assert_eq!(json!({"sub": "ferrotask"}), token["act"], "RFC 8693 §4.1");
    server.stop().await;
}

#[tokio::test]
async fn an_assertion_signed_outside_the_assertion_algorithms_is_refused() {
    for algorithm in [
        JwsAlgorithm::Rs256,
        JwsAlgorithm::Rs512,
        JwsAlgorithm::Ps384,
        JwsAlgorithm::Ps512,
    ] {
        let server = Server::start_signing(&issuer_table(), Some((rsa_key, algorithm))).await;
        server
            .grant(PROFESSIONAL, "Practitioner/d-1", "user/Observation.rs")
            .await;
        let assertion = server.assertion(PROFESSIONAL, "user-assertion+jwt", |_| {});
        let answer = server.exchange("ferrotask", &assertion, &[]).await;
        assert_refused(
            &answer,
            "invalid_grant: the assertion's algorithm is not admitted",
            &format!("RFC 8725 §3.1: {algorithm:?}"),
        );
        server.stop().await;
    }
}

// NOTE: docs/architecture.md §13.6 item 15, nobody asks the provider at an exchange, so
// the roles count for `role_access_lifetime` from when it last named them.
#[tokio::test]
async fn a_professional_s_roles_count_twelve_hours_at_an_exchange() {
    let server = Server::start(&issuer_table()).await;
    server
        .grant("hp-1", "Practitioner/d-1", "openid user/Observation.rs")
        .await;
    let url = secrecy::ExposeSecret::expose_secret(&server.smart.database.url);
    let mut connection = sqlx::PgConnection::connect(url).await.expect("connects");
    for (hours, expected) in [(11, StatusCode::OK), (13, StatusCode::BAD_REQUEST)] {
        sqlx::query(
            "UPDATE authorization_grant SET roles = '{clinician}', \
             confirmed_at = now() - make_interval(hours => $1)",
        )
        .bind(hours)
        .execute(&mut connection)
        .await
        .expect("the grant moves");
        let assertion = server.assertion("hp-1", "user-assertion+jwt", |_| {});
        let (status, body) = server.exchange("ferrotask", &assertion, &[]).await;
        assert_eq!(expected, status, "after {hours} hours: {body}");
    }
    server.stop().await;
}

// NOTE: SMART App Launch 2.2.0, Scopes and Launch Context, Scopes for requesting FHIR
// Resources: v1 `write` is `cud`, and a query narrows a scope and grants nothing.
#[tokio::test]
async fn only_a_professional_whose_grant_reads_is_exchanged() {
    let server = Server::start(&issuer_table()).await;
    for (subject, held, reads) in [
        ("hp-v1-write", "user/Observation.write", false),
        (
            "hp-query",
            "user/Observation.cud?category=laboratory",
            false,
        ),
        ("hp-v1-read", "user/Observation.read", true),
        ("hp-all", "user/Observation.cruds", true),
    ] {
        server.grant(subject, "Practitioner/d-1", held).await;
        let assertion = server.assertion(subject, "user-assertion+jwt", |_| {});
        let answer = server.exchange("ferrotask", &assertion, &[]).await;
        if reads {
            assert_eq!(StatusCode::OK, answer.0, "{held}: {}", answer.1);
        } else {
            assert_refused(
                &answer,
                "invalid_grant: the subject holds no live grant of a professional",
                held,
            );
        }
    }
    server.stop().await;
}
