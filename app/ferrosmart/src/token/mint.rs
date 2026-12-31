// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The RFC 9068 access token and the OpenID Connect ID Token, signed,
//! recorded and answered.

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

use ferrohealth_smart::assurance::AssuranceLevel;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::clients::Client;
use crate::server::AppState;

use super::sender::Confirmation;
use super::{Issued, Refusal, TokenResponse, server_error};

/// The claims of an RFC 9068 access token.
#[derive(Debug, Serialize)]
struct AccessClaims<'a> {
    /// The issuer.
    iss: &'a str,
    /// The subject.
    sub: &'a str,
    /// The resource server.
    aud: &'a str,
    /// The expiry.
    exp: i64,
    /// The issue time.
    iat: i64,
    /// The token's id.
    jti: &'a str,
    /// The client (RFC 8693 §4.3).
    client_id: &'a str,
    /// The scope granted.
    scope: &'a str,
    /// The person as a FHIR resource, when the grant names one.
    #[serde(rename = "fhirUser", skip_serializing_if = "Option::is_none")]
    fhir_user: Option<&'a str>,
    /// The patient of an EHR launch's context (13.6 item 2).
    #[serde(skip_serializing_if = "Option::is_none")]
    patient: Option<&'a str>,
    /// The encounter of an EHR launch's context.
    #[serde(skip_serializing_if = "Option::is_none")]
    encounter: Option<&'a str>,
    /// The openEHR EHR of an EHR launch's context.
    #[serde(rename = "ehrId", skip_serializing_if = "Option::is_none")]
    ehr_id: Option<&'a str>,
    /// The person's roles FerroSMART maps from the upstream identity
    /// provider (RFC 9068 §2.2.3.1, from RFC 7643 §4.1.2), in a user flow
    /// alone.
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    roles: &'a [String],
    /// When the person logged in (RFC 9068 §2.2.1).
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_time: Option<i64>,
    /// The eIDAS level of the login (RFC 9068 §2.2.1).
    #[serde(skip_serializing_if = "Option::is_none")]
    acr: Option<&'static str>,
    /// The key and the certificate the token is bound to (RFC 9449 §6.1,
    /// RFC 8705 §3.1).
    #[serde(skip_serializing_if = "Confirmation::is_empty")]
    cnf: &'a Confirmation,
    /// The party acting for the subject (RFC 8693 §4.1), under a delegated
    /// exchange alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    act: Option<Act<'a>>,
}

/// The current actor of a delegated token (RFC 8693 §4.1), named by its
/// client id at this issuer.
#[derive(Debug, Serialize)]
struct Act<'a> {
    /// The acting client.
    sub: &'a str,
}

/// The person's login a token is issued on, which every token issued on it
/// repeats (RFC 9470 §6.1).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Authentication {
    /// When the person logged in, in seconds since the epoch.
    pub(crate) auth_time: Option<i64>,
    /// The eIDAS level the login reached.
    pub(crate) acr: Option<AssuranceLevel>,
}

impl Authentication {
    /// Returns the login `grant` was given on.
    pub(crate) const fn of(grant: &crate::store::grant::GrantRecord) -> Self {
        Self {
            auth_time: grant.auth_time,
            acr: grant.acr,
        }
    }
}

/// What an access token grants, and what else the token response carries.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Grant<'a> {
    /// The token's `sub`.
    pub(crate) subject: &'a str,
    /// The resource server.
    pub(crate) audience: &'a str,
    /// The scope granted.
    pub(crate) scope: &'a str,
    /// The person's `fhirUser`, written into the token and the ID Token.
    pub(crate) fhir_user: Option<&'a str>,
    /// The SHA-256 of the authorization code the token answers.
    pub(crate) code_hash: Option<&'a str>,
    /// The `token_type` the grant's profile fixes.
    pub(crate) token_type: &'static str,
    /// The longest lifetime the grant's profile allows, below
    /// `access_token_lifetime`; none when the setting alone decides.
    pub(crate) longest: Option<std::time::Duration>,
    /// What the ID Token says beside `sub` and `fhirUser`, when `openid` is
    /// granted.
    pub(crate) identity: Option<Identity<'a>>,
    /// The grant the token is issued under, when a person gave one.
    pub(crate) under: Option<&'a str>,
    /// The launch context parameters the response carries.
    pub(crate) context: &'a Map<String, Value>,
    /// The person's mapped roles; none for a client credentials token,
    /// which no person holds.
    pub(crate) roles: &'a [String],
    /// The person's login; none for a client credentials token.
    pub(crate) login: Option<Authentication>,
    /// What the token is bound to.
    pub(crate) confirmation: &'a Confirmation,
    /// The client acting for the subject, written as the token's `act`; none
    /// but under the exchange of a trusted issuer's assertion or for an onward
    /// exchange the operator allows (13.29).
    pub(crate) actor: Option<&'a str>,
}

/// What an ID Token carries of the login (OpenID Connect Core 1.0 §2,
/// §5.1).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Identity<'a> {
    /// The client's `nonce`, when it sent one.
    pub(crate) nonce: Option<&'a str>,
    /// When the person logged in.
    pub(crate) auth_time: i64,
    /// The standard claims the granted `profile` and `email` pass on.
    pub(crate) person: &'a crate::store::PersonClaims,
}

/// Signs, records and answers an access token for `client` under `grant`.
///
/// The client credentials grant's `sub` is the client id: "the value of
/// 'sub' SHOULD correspond to an identifier the authorization server uses
/// to indicate the client application" (RFC 9068 §2.2). The registry fixes
/// every `client_id` by configuration, so a client cannot choose a person's
/// `sub` (RFC 9068 §5); a person's `sub` is pairwise per upstream issuer
/// (13.6 item 9). The person's `fhirUser` rides in the access token beside
/// the RFC 9068 set (13.6 item 2).
pub(crate) fn mint(state: &AppState, client: &Client, grant: Grant<'_>) -> Result<Issued, Refusal> {
    let settings = state.settings();
    let lifetime = grant
        .longest
        .map_or(settings.access_token_lifetime, |longest| {
            longest.min(settings.access_token_lifetime)
        })
        .as_secs();
    let issued_at = jiff::Timestamp::now().as_second();
    let expires_at = issued_at.saturating_add_unsigned(lifetime);
    let jti = random_id().map_err(|error| server_error("no token id could be drawn", &error))?;
    let auth_time = grant.login.and_then(|login| login.auth_time);
    let acr = grant
        .login
        .and_then(|login| login.acr)
        .map(crate::assurance::uri);
    let claims = AccessClaims {
        iss: &settings.issuer,
        sub: grant.subject,
        aud: grant.audience,
        exp: expires_at,
        iat: issued_at,
        jti: &jti,
        client_id: &client.client_id,
        scope: grant.scope,
        fhir_user: grant.fhir_user,
        patient: grant.context.get("patient").and_then(Value::as_str),
        encounter: grant.context.get("encounter").and_then(Value::as_str),
        ehr_id: grant.context.get("ehrId").and_then(Value::as_str),
        roles: grant.roles,
        auth_time,
        acr,
        cnf: grant.confirmation,
        act: grant.actor.map(|sub| Act { sub }),
    };
    let ring = |algorithm| {
        settings.keys.ring(algorithm).ok_or_else(|| {
            server_error(
                "no key signs the algorithm",
                &crate::signing::SigningError::NoActive,
            )
        })
    };
    // NOTE: RFC 9068 §2.1, typ at+jwt, signed with the algorithm its resource server
    // verifies; the client's registration chooses only the ID Token's (OIDC Core §2).
    let access_token = ring(settings.token_algorithm(grant.audience))?
        .current()
        .sign("at+jwt", &claims)
        .map_err(|error| server_error("the access token could not be signed", &error))?;
    let id_token = match grant.identity {
        Some(identity) => {
            let claims = IdClaims {
                iss: &settings.issuer,
                sub: grant.subject,
                aud: &client.client_id,
                exp: expires_at,
                iat: issued_at,
                auth_time: identity.auth_time,
                acr,
                nonce: identity.nonce,
                fhir_user: grant.fhir_user,
                person: identity.person,
            };
            // NOTE: SMART App Launch 2.2.0, Scopes for requesting identity data, "The
            // EHR SHALL support Signing ID Tokens with RSA SHA-256"; typ JWT.
            Some(
                ring(client.id_token_signed_response_alg)?
                    .current()
                    .sign("JWT", &claims)
                    .map_err(|error| server_error("the ID token could not be signed", &error))?,
            )
        }
        None => None,
    };
    Ok(Issued {
        response: TokenResponse {
            access_token,
            // NOTE: RFC 9449 §5, a DPoP-bound token's token_type is DPoP.
            token_type: if grant.confirmation.jkt.is_some() {
                "DPoP"
            } else {
                grant.token_type
            },
            expires_in: lifetime,
            scope: grant.scope.to_owned(),
            id_token,
            refresh_token: None,
            issued_token_type: None,
            context: grant.context.clone(),
        },
        client_id: client.client_id.clone(),
        jti,
        audience: grant.audience.to_owned(),
        person: grant.under.map(|_| grant.subject.to_owned()),
        subject: grant.subject.to_owned(),
        iat: issued_at,
        exp: expires_at,
        code_hash: grant.code_hash.map(str::to_owned),
        grant_id: grant.under.map(str::to_owned),
        actor: grant.actor.map(str::to_owned),
        roles: grant.actor.map(|_| grant.roles.to_vec()),
    })
}

/// The claims of an ID Token (OpenID Connect Core 1.0 §2).
#[derive(Debug, Serialize)]
struct IdClaims<'a> {
    /// The issuer.
    iss: &'a str,
    /// The person.
    sub: &'a str,
    /// The client.
    aud: &'a str,
    /// The expiry.
    exp: i64,
    /// The issue time.
    iat: i64,
    /// When the person logged in.
    auth_time: i64,
    /// The eIDAS level of the login (OpenID Connect Core 1.0 §2).
    #[serde(skip_serializing_if = "Option::is_none")]
    acr: Option<&'static str>,
    /// The client's `nonce`, when it sent one.
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<&'a str>,
    /// The person as a FHIR resource (SMART App Launch 2.2.0, Scopes for
    /// requesting identity data).
    #[serde(rename = "fhirUser", skip_serializing_if = "Option::is_none")]
    fhir_user: Option<&'a str>,
    /// The person's standard claims, as the granted scope passes them on
    /// (OpenID Connect Core 1.0 §5.4).
    #[serde(flatten)]
    person: &'a crate::store::PersonClaims,
}

/// Returns 128 random bits, base64url without padding.
fn random_id() -> Result<String, aws_lc_rs::error::Unspecified> {
    use base64::Engine as _;
    let mut bytes = [0_u8; 16];
    aws_lc_rs::rand::fill(&mut bytes)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}
