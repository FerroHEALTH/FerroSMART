// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The token exchange of a trusted assertion issuer's assertion of a
//! professional (RFC 8693 §2.1; `docs/architecture.md` §13.35).
//!
//! A product that acts for a clinician who holds no token it can exchange,
//! such as a CDS Service called by a CDS Hooks client, signs a short JWT
//! naming the clinician and sends it as the `subject_token` of the JWT type
//! with no actor token. The client must be a configured trusted issuer; the
//! assertion must verify with its registered keys, name this server's token
//! endpoint, live at most the issuer's lifetime, carry a `jti` used once and
//! a `sub` within the issuer's subjects; and the subject must hold a live
//! grant of their own as a `Practitioner` or `PractitionerRole`. The issued
//! token names the subject, carries `act` naming the issuer, grants no
//! scope beyond the issuer's ceiling, the client's and the reads of the
//! subject's own grant, and never outlives the assertion. Patients and
//! their proxies are never exchanged this way. No specification governs
//! the assertion: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

use std::time::Duration;

use serde_json::{Map, Value};

use crate::clients::{Client, ClientKeys};
use crate::config::assertion_issuer::AssertionIssuer;
use crate::config::settings::{base_named, same_url};
use crate::discovery::TOKEN_ROUTE;
use crate::form::Params;
use crate::server::AppState;
use crate::store::grant::GrantRecord;

use super::exchange::EXCHANGE_LIFETIME;
use super::mint::{Authentication, Grant, mint};
use super::sender::Confirmation;
use super::{Issued, Refusal, server_error};

/// The token type of a JWT (RFC 8693 §3), the `subject_token_type` of an
/// assertion.
pub const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";

/// The `typ` an assertion of a user carries (RFC 8725 §3.11), so no client
/// assertion or access token is ever read as one.
pub const USER_ASSERTION_TYPE: &str = "user-assertion+jwt";

/// The clock skew an assertion's `iat` and `exp` are read with.
const LEEWAY_SECONDS: i64 = 60;

/// The `fhirUser` resource types of a professional: the clinicians a
/// trusted issuer may act for.
const PROFESSIONAL_TYPES: [&str; 2] = ["Practitioner", "PractitionerRole"];

/// Returns the token the trusted issuer `client` obtains for the
/// professional its assertion in `form` names, bound as `confirmation`
/// says, recording the outcome either way.
pub(super) async fn exchange(
    state: &AppState,
    client: &Client,
    confirmation: &Confirmation,
    form: &Params,
) -> Result<Issued, Refusal> {
    let mut subject = None;
    let outcome = issue(state, client, confirmation, form, &mut subject).await;
    match &outcome {
        Ok(issued) => tracing::info!(
            target: "ferrosmart::audit",
            event = "token.exchange.assertion",
            client_id = %client.client_id,
            sub = subject.as_deref().unwrap_or_default(),
            scope = %issued.response.scope,
            issued_jti = %issued.jti,
            "a trusted issuer's assertion was exchanged"
        ),
        Err(refusal) => tracing::info!(
            target: "ferrosmart::audit",
            event = "token.exchange.assertion",
            client_id = %client.client_id,
            sub = subject.as_deref().unwrap_or_default(),
            error = refusal.error,
            reason = refusal.description,
            "a trusted issuer's assertion was refused"
        ),
    }
    outcome
}

/// Returns the issued token, writing the assertion's `sub` into `subject`
/// once it verified.
async fn issue(
    state: &AppState,
    client: &Client,
    confirmation: &Confirmation,
    form: &Params,
    subject: &mut Option<String>,
) -> Result<Issued, Refusal> {
    let settings = state.settings();
    let issuer = settings
        .assertion_issuers
        .get(&client.client_id)
        .ok_or(Refusal::request(
            "the client is not a trusted assertion issuer",
        ))?;
    super::exchange::no_actor_for_an_access_token(form)?;
    let token = form
        .get("subject_token")
        .ok_or(Refusal::request("the request carries no subject_token"))?;
    let claims = verified(state, client, token).await?;
    let (sub, expires) = checked(state, issuer, &claims).await?;
    *subject = Some(sub.clone());
    let grant = own_grant(state, &sub).await?;
    let scope = scope(issuer, client, &grant, form.get("scope"))?;
    let base = target(issuer, client, form)?;
    let now = jiff::Timestamp::now().as_second();
    let left = u64::try_from(expires.saturating_sub(now))
        .ok()
        .filter(|seconds| *seconds > 0)
        .ok_or(invalid_grant("the assertion has expired"))?;
    let context = Map::new();
    let token = mint(
        state,
        client,
        Grant {
            subject: &sub,
            audience: base,
            scope: &scope,
            fhir_user: grant.fhir_user.as_deref(),
            roles: &grant.roles,
            login: Some(Authentication::of(&grant)),
            code_hash: None,
            token_type: "Bearer",
            // NOTE: RFC 8693 §2.2.1 leaves the lifetime to the server; the token never
            // outlives the assertion it was exchanged for.
            longest: Some(EXCHANGE_LIFETIME.min(Duration::from_secs(left))),
            identity: None,
            under: Some(&grant.id),
            context: &context,
            confirmation,
            actor: Some(&client.client_id),
        },
    )?;
    Ok(token.exchanged())
}

/// The `invalid_grant` refusal (RFC 6749 §5.2) of an assertion that is no
/// valid grant.
const fn invalid_grant(description: &'static str) -> Refusal {
    Refusal {
        error: "invalid_grant",
        description,
    }
}

/// Returns the claims of `token` once it reads as an assertion of `client`
/// and its signature verifies with the client's registered keys.
async fn verified(
    state: &AppState,
    client: &Client,
    token: &str,
) -> Result<Map<String, Value>, Refusal> {
    let malformed = Refusal::request("the subject_token is not a signed assertion");
    let jws =
        ferrohealth_smart::jws::compact::decode(token).map_err(|_unread| malformed.clone())?;
    let header = jws.header();
    if header.typ.as_deref() != Some(USER_ASSERTION_TYPE) {
        return Err(Refusal::request(
            "the subject_token is not typed user-assertion+jwt",
        ));
    }
    // NOTE: RFC 8725 §3.1, the client key ring that signs client assertions signs
    // these too, so a user assertion admits only the algorithms they do.
    if !super::assertion::ALGORITHMS.contains(&header.alg) {
        return Err(invalid_grant("the assertion's algorithm is not admitted"));
    }
    let kid = header.kid.as_deref().ok_or(malformed)?;
    // NOTE: RFC 7515 §4.1.2, a jku names where the key is; only the client's
    // registered JWK Set URL is read.
    if let Some(jku) = header.jku.as_deref() {
        let listed = matches!(&client.keys, Some(ClientKeys::Uri(url)) if url.as_str() == jku);
        if !listed {
            return Err(invalid_grant("the assertion's jku is not the client's"));
        }
    }
    let key = super::assertion::key_of(state, client, kid, header.alg)
        .await
        .map_err(|_unmatched| invalid_grant("no key of the client verifies the assertion"))?;
    jws.verify_claims(&key)
        .map_err(|_refused| invalid_grant("the assertion does not verify"))
}

/// Checks the claims of a verified assertion of `issuer`, returning its
/// `sub` and its `exp` once its `jti` is recorded.
async fn checked(
    state: &AppState,
    issuer: &AssertionIssuer,
    claims: &Map<String, Value>,
) -> Result<(String, i64), Refusal> {
    let text = |name| {
        claims
            .get(name)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
    };
    if text("iss") != Some(issuer.client_id.as_str()) {
        return Err(invalid_grant("the assertion's iss is not the client"));
    }
    // NOTE: RFC 7519 §4.1.3, the assertion names this server's token endpoint as its
    // sole audience, so no other server accepts it and it is accepted nowhere else.
    let token_url = state.settings().endpoint(TOKEN_ROUTE);
    let audience = match claims.get("aud") {
        Some(Value::String(one)) => Some(one.as_str()),
        Some(Value::Array(items)) if items.len() == 1 => items.first().and_then(Value::as_str),
        _ => None,
    };
    if audience != Some(token_url.as_str()) {
        return Err(invalid_grant(
            "the assertion's aud is not this token endpoint",
        ));
    }
    let number = |name| claims.get(name).and_then(Value::as_i64);
    let (Some(iat), Some(exp)) = (number("iat"), number("exp")) else {
        return Err(invalid_grant("the assertion names no iat or exp"));
    };
    let now = jiff::Timestamp::now().as_second();
    if exp.saturating_add(LEEWAY_SECONDS) <= now {
        return Err(invalid_grant("the assertion has expired"));
    }
    if iat > now.saturating_add(LEEWAY_SECONDS) {
        return Err(invalid_grant("the assertion is dated in the future"));
    }
    let longest = i64::try_from(issuer.max_assertion_lifetime.as_secs()).unwrap_or(i64::MAX);
    if exp.saturating_sub(iat) > longest {
        return Err(invalid_grant(
            "the assertion lives longer than the issuer allows",
        ));
    }
    let sub = text("sub").ok_or(invalid_grant("the assertion names no sub"))?;
    let jti = text("jti").ok_or(invalid_grant("the assertion names no jti"))?;
    let fresh = state
        .store()
        .first_use(&format!("{} user-assertion", issuer.client_id), jti, exp)
        .await
        .map_err(|error| server_error("the assertion record cannot be written", &error))?;
    if !fresh {
        return Err(invalid_grant("the assertion was used before"));
    }
    if !issuer.admits(sub) {
        return Err(invalid_grant(
            "the subject is outside the issuer's subjects",
        ));
    }
    Ok((sub.to_owned(), exp))
}

/// Returns the newest live grant `subject` holds as a professional, their
/// roles confirmed within `role_access_lifetime`: a
/// `fhirUser` naming a `Practitioner` or `PractitionerRole`, and clinical
/// scopes that are all `user/` with a read among them.
async fn own_grant(state: &AppState, subject: &str) -> Result<GrantRecord, Refusal> {
    let grants = state
        .store()
        .live_grant_records(subject)
        .await
        .map_err(|error| server_error("the subject's grants cannot be read", &error))?;
    let lifetime = state.settings().role_access_lifetime.as_secs();
    let now = jiff::Timestamp::now().as_second();
    // NOTE: docs/architecture.md §13.6 item 15, nobody asks the provider here, so the
    // roles count only as long as they do where it cannot be asked.
    let stands = |grant: &GrantRecord| professional(grant) && grant.stands_unasked(lifetime, now);
    grants.into_iter().find(stands).ok_or(invalid_grant(
        "the subject holds no live grant of a professional",
    ))
}

/// Returns whether `grant` is a professional's own access.
fn professional(grant: &GrantRecord) -> bool {
    // NOTE: SMART App Launch 2.2.0, Scopes for requesting identity data: `fhirUser` is a
    // relative or absolute reference ending in `<type>/<id>`.
    let named = grant.fhir_user.as_deref().is_some_and(|fhir_user| {
        let mut parts = fhir_user.rsplit('/');
        matches!(
            (parts.next(), parts.next()),
            (Some(id), Some(kind)) if !id.is_empty() && PROFESSIONAL_TYPES.contains(&kind)
        )
    });
    let clinical: Vec<&str> = grant
        .scope
        .split(' ')
        .filter(|scope| {
            ["patient/", "user/", "system/"]
                .iter()
                .any(|c| scope.starts_with(c))
        })
        .collect();
    let reads = clinical.iter().any(|scope| {
        scope.rsplit_once('.').is_some_and(|(_, permissions)| {
            matches!(permissions, "read" | "*") || permissions.contains('r')
        })
    });
    named && reads && clinical.iter().all(|scope| scope.starts_with("user/"))
}

/// Returns the scope of the issued token: the `requested` scopes, or those
/// of the issuer's ceiling the client admits when none is named, each
/// within the issuer's ceiling and the client's scopes.
fn scope(
    issuer: &AssertionIssuer,
    client: &Client,
    grant: &GrantRecord,
    requested: Option<&str>,
) -> Result<String, Refusal> {
    let invalid = |description| Refusal {
        error: "invalid_scope",
        description,
    };
    if !professional(grant) {
        return Err(invalid("the subject's grant reads nothing"));
    }
    let asked: Vec<&str> = match requested {
        Some(requested) => requested
            .split(' ')
            .filter(|scope| !scope.is_empty())
            .collect(),
        None => issuer
            .scopes
            .iter()
            .map(String::as_str)
            .filter(|scope| crate::scopes::admits(&client.scopes, scope))
            .collect(),
    };
    super::exchange::within(asked, &issuer.scopes, &client.scopes)
}

/// Returns the openEHR base the issued token is for: the one the request
/// names as `resource` or `audience`, or the issuer's only one, within the
/// issuer's audiences and the bases the client serves.
fn target<'a>(
    issuer: &'a AssertionIssuer,
    client: &Client,
    form: &Params,
) -> Result<&'a str, Refusal> {
    let refused = |description| Refusal {
        error: "invalid_target",
        description,
    };
    let named: Vec<&str> = [form.get("resource"), form.get("audience")]
        .into_iter()
        .flatten()
        .collect();
    let base = match (named.first(), issuer.audiences.as_slice()) {
        (Some(first), _) => {
            if named.iter().any(|other| !same_url(other, first)) {
                return Err(refused("the request names more than one target"));
            }
            base_named(&issuer.audiences, first)
                .ok_or(refused("the target is not one of the issuer's audiences"))?
        }
        (None, [only]) => only.as_str(),
        (None, _) => return Err(refused("the request names no target")),
    };
    if !client.reaches(base) {
        return Err(refused("the client does not serve the target"));
    }
    Ok(base)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    fn grant(fhir_user: Option<&str>, scope: &str) -> GrantRecord {
        GrantRecord {
            id: String::from("g-1"),
            client_id: String::from("epd"),
            subject: String::from("hp-1"),
            fhir_user: fhir_user.map(str::to_owned),
            audience: String::from("https://fhir.example.org"),
            scope: scope.to_owned(),
            context: json!({}),
            access: None,
            roles: Vec::new(),
            auth_time: None,
            acr: None,
            dpop_jkt: None,
            upstream_login: None,
            upstream_provider: None,
            own_patient: false,
            confirmed_at: 0,
        }
    }

    #[test]
    fn only_a_practitioner_s_reading_grant_is_a_professional_s() {
        for fhir_user in [
            "Practitioner/d-1",
            "https://fhir.example.org/PractitionerRole/r-1",
        ] {
            assert!(
                professional(&grant(Some(fhir_user), "openid user/Observation.rs")),
                "{fhir_user}"
            );
        }
        for (fhir_user, scope) in [
            (Some("Patient/p-1"), "user/Observation.rs"),
            (Some("RelatedPerson/r-1"), "user/Observation.rs"),
            (Some("Person/x-1"), "user/Observation.rs"),
            (None, "user/Observation.rs"),
            (Some("Practitioner/d-1"), "patient/Observation.rs"),
            (Some("Practitioner/d-1"), "user/Observation.c"),
            (Some("Practitioner/d-1"), "openid fhirUser"),
        ] {
            assert!(
                !professional(&grant(fhir_user, scope)),
                "{fhir_user:?} {scope}"
            );
        }
    }
}
