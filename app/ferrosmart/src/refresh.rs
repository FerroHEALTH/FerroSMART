// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The refresh token grant (RFC 6749 §6; SMART App Launch 2.2.0, Refresh
//! access token).
//!
//! A refresh rotates the token: the one presented is used up and a new one
//! issued under the same grant, with the grant's whole scope (OAuth 2.1
//! draft §4.3.3). A confidential client whose tokens are sender-constrained
//! keeps its token instead, its idle time started again (FAPI 2.0 Security
//! Profile §5.3.2.1). A token presented again after its rotation revokes the
//! grant with every token under it, the replay detection of RFC 9700
//! §4.14.2, except that the same client presenting it again within
//! [`crate::store::grant::REPEAT_WINDOW`], while its successor is unused,
//! gets the same successor back: a retried or racing request is not a
//! replay. A refresh token lapses after its idle time, `refresh_idle` for
//! `offline_access` and `online_access`'s shorter `online_idle`, and an
//! `online_access` one with the person's upstream login
//! (`docs/architecture.md` §13.6 item 7). A refresh that names a
//! `resource` gets a token for that resource server alone, its own
//! audience or the FHIR base paired with it, with the scopes its kind
//! takes (RFC 8707 §2.2, `docs/architecture.md` §13.6 item 11). A grant
//! never holds more than its client's ceiling allows now, and one that rests
//! on its person's roles stands only while they hold them
//! (`docs/architecture.md` §13.6 item 15).

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

mod roles;
pub(crate) mod turns;

use serde_json::{Map, Value};

use crate::audit::{Event, Happening};
use crate::authorize::{random, sha256};
use crate::clients::{AuthMethod, Client, GrantType};
use crate::config::settings::{Settings, same_url};
use crate::form::Params;
use crate::server::AppState;
use crate::store::Code;
use crate::store::Transaction;
use crate::store::authorization::Redemption;
use crate::store::grant::{Access, GrantRecord, IdleUntil, NewGrant, Rotation, Successor};
use crate::token::grants::admitted;
use crate::token::mint::{Authentication, Grant, mint};
use crate::token::sender::{Confirmation, Presented};
use crate::token::{Issued, Refusal, server_error};
use crate::upstream::again::UpstreamLogin;

/// The `invalid_grant` refusal: "The provided authorization grant ... or
/// refresh token is invalid, expired, revoked, ... or was issued to another
/// client" (RFC 6749 §5.2).
const fn invalid(description: &'static str) -> Refusal {
    Refusal {
        error: "invalid_grant",
        description,
    }
}

/// Answers a refresh token request.
pub(crate) async fn refresh(
    state: &AppState,
    headers: &http::HeaderMap,
    form: &Params,
    from: std::net::IpAddr,
    presented: &Presented,
) -> Result<Issued, Refusal> {
    let (client, confirmation) =
        admitted(state, headers, form, presented, GrantType::RefreshToken).await?;
    let token = form
        .get("refresh_token")
        .ok_or(Refusal::request("the request carries no refresh_token"))?;
    let hash = sha256(token);
    let Requested {
        scope,
        target,
        asks,
        record,
    } = requested(state, &client, form, &hash, presented).await?;
    let answer = match (&record, &asks) {
        (Some(grant), _) => roles::opened(state, grant, from).await?,
        (None, Some(provider)) => roles::asked(state, provider, token).await?,
        (None, None) => roles::Answer::Stands(None),
    };
    let redeeming = Redeeming {
        client: &client,
        presented: token,
        hash: &hash,
        scope: &scope,
        from,
        rotates: rotates(&client, &confirmation),
    };
    let (grant, successor, scope) = redeem(state, redeeming, answer).await?;
    let context = grant.context.as_object().cloned().unwrap_or_default();
    let fhir_user = grant
        .fhir_user
        .as_deref()
        .filter(|_| holds(&scope, "fhirUser"));
    let mut issued = mint(
        state,
        &client,
        Grant {
            subject: &grant.subject,
            audience: target.as_deref().unwrap_or(&grant.audience),
            scope: &scope,
            fhir_user,
            code_hash: None,
            token_type: "bearer",
            longest: None,
            identity: None,
            under: Some(&grant.id),
            confirmation: &confirmation,
            actor: None,
            context: &context,
            roles: &grant.roles,
            login: Some(Authentication::of(&grant)),
        },
    )?;
    // NOTE: SMART App Launch 2.2.0, Refresh access token, Response: the launch
    // context MAY be included, and is, as the original response carried it.
    issued.response.refresh_token = successor;
    Ok(issued)
}

/// Returns whether a refresh rotates `client`'s token: always for a public
/// client, and never for a confidential one whose tokens `confirmation`
/// sender-constrains.
fn rotates(client: &Client, confirmation: &Confirmation) -> bool {
    // NOTE: FAPI 2.0 Security Profile §5.3.2.1 and its Note 1: no rotation for a
    // confidential client with sender-constrained tokens; RFC 9700 §2.2.2 for a public one.
    client.auth_method == AuthMethod::None || confirmation.is_empty()
}

/// A refresh token to redeem.
struct Redeeming<'a> {
    /// The client that sent it.
    client: &'a Client,
    /// The refresh token.
    presented: &'a str,
    /// Its SHA-256.
    hash: &'a str,
    /// The scope the request asks for.
    scope: &'a str,
    /// Where the request came from.
    from: std::net::IpAddr,
    /// Whether the token is rotated, or kept.
    rotates: bool,
}

/// Redeems a refresh token in one transaction committed with its record, and
/// returns the grant it is under, the successor to answer, or none when the
/// token is kept, and the scope asked for that is left after `answer`.
///
/// A refresh that is left no scope is refused before the token is used, so
/// the app can ask for the rest with it. One that goes on though the provider
/// gave no answer leaves a record of its own.
async fn redeem(
    state: &AppState,
    redeeming: Redeeming<'_>,
    answer: roles::Answer,
) -> Result<(Box<GrantRecord>, Option<String>, String), Refusal> {
    let Redeeming {
        client,
        presented,
        hash,
        scope,
        from,
        rotates,
    } = redeeming;
    let salt = random().map_err(|error| server_error("no refresh token could be drawn", &error))?;
    let successor = derived(presented, &salt);
    let successor_hash = sha256(&successor);
    let settings = state.settings();
    let silent = matches!(answer, roles::Answer::Silent);
    let mut tx = state
        .store()
        .begin()
        .await
        .map_err(|error| server_error("the refresh token cannot be redeemed", &error))?;
    let rotation = tx
        .rotate(
            hash,
            &client.client_id,
            rotates.then_some(Successor {
                hash: &successor_hash,
                salt: &salt,
            }),
            idle_until(settings),
        )
        .await
        .map_err(|error| server_error("the refresh token cannot be redeemed", &error))?;
    let endpoint = settings.endpoint_url(crate::discovery::TOKEN_ROUTE);
    let happening = |event, subject, grant_id: &str| Happening {
        event,
        issuer: &settings.issuer,
        client_id: Some(&client.client_id),
        subject,
        from,
        endpoint: &endpoint,
        details: vec![("grant", grant_id.to_owned())],
    };
    match rotation {
        Rotation::Rotated(grant) | Rotation::Kept(grant) => {
            let (event, successor) = if rotates {
                (Event::RefreshRotated, Some(successor))
            } else {
                (Event::RefreshKept, None)
            };
            let (id, subject) = (grant.id.clone(), grant.subject.clone());
            let record = roles::record_of(&grant).map(str::to_owned);
            let next = successor.as_deref().unwrap_or(presented);
            let standing =
                roles::standing(state, client, &mut tx, grant, answer, (presented, next)).await?;
            let roles::Standing::Holds(grant) = standing else {
                tx.revoke_grant(&id)
                    .await
                    .map_err(|error| server_error("the grant cannot be ended", &error))?;
                let mut ended = happening(Event::RefreshEnded, Some(subject.as_str()), &id);
                ended
                    .details
                    .extend(record.map(|record| ("record", record)));
                commit(state, tx, &ended).await?;
                return Err(invalid("the access was withdrawn"));
            };
            let scope = still(scope, &grant.scope)?;
            if silent {
                let stood = happening(Event::RefreshUnanswered, Some(subject.as_str()), &id);
                unanswered(state, &mut tx, stood, &grant).await?;
            }
            commit(state, tx, &happening(event, Some(subject.as_str()), &id)).await?;
            Ok((grant, successor, scope))
        }
        // NOTE: our own design (docs/architecture.md §13.6 item 11): a retry or a
        // race within the window gets the successor the first answer carried.
        Rotation::Repeated { grant, salt } => {
            let scope = still(scope, &grant.scope)?;
            if silent {
                let subject = Some(grant.subject.as_str());
                let stood = happening(Event::RefreshUnanswered, subject, &grant.id);
                unanswered(state, &mut tx, stood, &grant).await?;
            }
            commit(
                state,
                tx,
                &happening(
                    Event::RefreshRepeated,
                    Some(grant.subject.as_str()),
                    &grant.id,
                ),
            )
            .await?;
            Ok((grant, Some(derived(presented, &salt)), scope))
        }
        Rotation::Reused { grant_id } => {
            commit(state, tx, &happening(Event::RefreshReused, None, &grant_id)).await?;
            Err(invalid("the refresh token was used before"))
        }
        // NOTE: an invalid or foreign token changes nothing, so the transaction
        // is dropped and its request is recorded as the ITI-71 refusal alone.
        Rotation::OtherClient | Rotation::Invalid => Err(invalid("the refresh token is not valid")),
    }
}

/// Returns when a refresh token issued now lapses unused.
fn idle_until(settings: &Settings) -> IdleUntil {
    let now = jiff::Timestamp::now().as_second();
    IdleUntil {
        offline: now.saturating_add_unsigned(settings.refresh_idle.as_secs()),
        online: now.saturating_add_unsigned(settings.online_idle.as_secs()),
        role_lifetime: settings.role_access_lifetime.as_secs(),
    }
}

/// Writes `stood`, that the access of `grant` stands though its provider gave
/// no answer, in `tx`, naming the provider.
async fn unanswered(
    state: &AppState,
    tx: &mut Transaction,
    mut stood: Happening<'_>,
    grant: &GrantRecord,
) -> Result<(), Refusal> {
    let provider = grant.upstream_provider.clone();
    stood
        .details
        .extend(provider.map(|provider| ("provider", provider)));
    state
        .audit()
        .add_happening(tx, &stood)
        .await
        .map_err(|error| server_error("the refresh could not be recorded", &error))
}

/// What a refresh request asks for.
#[derive(Debug)]
struct Requested {
    /// The scope.
    scope: String,
    /// The resource server its `resource` names.
    target: Option<String>,
    /// The provider that is asked about the grant's person, if any.
    asks: Option<String>,
    /// The grant whose record server is asked whether its person may still open
    /// the record, if any.
    record: Option<GrantRecord>,
}

/// Returns the scopes of `scope` the grant still holds in `granted`, once
/// the client's ceiling and the person's roles were read again.
fn still(scope: &str, granted: &str) -> Result<String, Refusal> {
    let left: Vec<&str> = scope
        .split(' ')
        .filter(|wanted| holds(granted, wanted))
        .collect();
    if left.is_empty() && !scope.is_empty() {
        return Err(Refusal {
            error: "invalid_scope",
            description: "the access to the scope was withdrawn",
        });
    }
    Ok(left.join(" "))
}

/// Returns the scope and the audience a refresh request asks for: the
/// grant's scope narrowed by its `scope`, and the resource its `resource`
/// names with the scope its kind takes. An unknown token asks for nothing,
/// and the rotation refuses it.
async fn requested(
    state: &AppState,
    client: &Client,
    form: &Params,
    hash: &str,
    presented: &Presented,
) -> Result<Requested, Refusal> {
    // NOTE: SMART App Launch 2.2.0, Refresh access token, Request: a scope names no
    // permission the grant lacks; it is checked before the token is used up.
    let granted = state
        .store()
        .refresh_token(hash)
        .await
        .map_err(|error| server_error("the refresh token cannot be read", &error))?
        .filter(|record| record.grant.client_id == client.client_id);
    // NOTE: RFC 9449 §5, a public client's refresh token is used with a proof of
    // the key it was bound to; this is checked before the token is used up.
    if let Some(bound) = granted
        .as_ref()
        .and_then(|record| record.grant.dpop_jkt.as_deref())
        && presented.jkt.as_deref() != Some(bound)
    {
        return Err(invalid("the refresh token is bound to another DPoP key"));
    }
    let asks = granted
        .as_ref()
        .filter(|record| record.active && record.grant.upstream_login.is_some())
        .and_then(|record| record.grant.upstream_provider.clone());
    let record = granted
        .as_ref()
        .filter(|record| record.active && record.grant.asks_record)
        .map(|record| record.grant.clone());
    let granted = granted.map(|record| (record.grant.scope, record.grant.audience));
    let mut scope = match (&granted, form.get("scope")) {
        (Some((granted, _)), Some(requested)) => narrowed(granted, requested)?,
        (Some((granted, _)), None) => granted.clone(),
        (None, _) => String::new(),
    };
    // NOTE: RFC 8707 §2.2, a refresh request's `resource` names the token's target,
    // which the grant's policy limits; it is checked before the token is used up.
    let target = match (&granted, form.get("resource")) {
        (Some((_, audience)), Some(named)) => {
            let target = reachable(state, audience, named)?;
            scope = for_kind(&scope, state.settings().openehr_resources.contains(&target))?;
            Some(target)
        }
        _ => None,
    };
    // NOTE: RFC 8707 §2, the token's aud must be a base the client's `resources`
    // lists now, so a base taken off its list is refused from the next refresh.
    if let Some((_, audience)) = &granted
        && !client.may_name(
            &state.settings().issuer,
            target.as_deref().unwrap_or(audience),
        )
    {
        return Err(Refusal {
            error: "invalid_target",
            description: "the client may not name this resource server",
        });
    }
    Ok(Requested {
        scope,
        target,
        asks,
        record,
    })
}

/// What redeeming a code opens: the grant every token of the launch is
/// issued under, the launch context the responses carry, and the first
/// refresh token when the grant has one.
#[derive(Debug)]
pub(crate) struct Opened {
    /// The grant's id.
    pub(crate) grant_id: String,
    /// The launch context parameters.
    pub(crate) context: Map<String, Value>,
    /// The first refresh token.
    pub(crate) refresh_token: Option<String>,
}

/// Redeems the code `code`, sent as `value`, for `client`, and
/// records the grant it opens, with its first refresh token when the person
/// granted `offline_access` or `online_access` and the client registered the
/// `refresh_token` grant.
///
/// Returns none when another request redeemed the code before, and refuses a
/// code whose access was withdrawn as one that is unknown.
///
/// `offline_access` wins over `online_access` when both are granted; an
/// `online_access` grant needs the upstream session the person logged in
/// under, and gets no refresh token without one (`docs/architecture.md`
/// §13.6 item 7).
pub(crate) async fn open(
    state: &AppState,
    client: &Client,
    (value, code): (&str, &Code),
    presented: &Presented,
) -> Result<Option<Opened>, Refusal> {
    let settings = state.settings();
    let context = launch_parameters(state, code)?;
    let refreshes = client.grant_types.contains(&GrantType::RefreshToken);
    let access = if !refreshes {
        None
    } else if holds(&code.scope, "offline_access") {
        Some(Access::Offline)
    } else if holds(&code.scope, "online_access") && code.upstream_session.is_some() {
        Some(Access::Online)
    } else {
        None
    };
    let grant_id = random().map_err(|error| server_error("no grant id could be drawn", &error))?;
    let context_value = Value::Object(context.clone());
    let refresh = match access {
        Some(access) => {
            let token = random()
                .map_err(|error| server_error("no refresh token could be drawn", &error))?;
            let upstream_login = resealed(code, value, &token)?;
            let unasked = !code.roles.is_empty() && upstream_login.is_none();
            let expires = first_lapse(settings, access, unasked);
            Some((token, expires, upstream_login))
        }
        None => None,
    };
    let refresh_key = presented.refresh_key(client);
    let opening = NewGrant {
        id: &grant_id,
        client_id: &client.client_id,
        subject: &code.subject,
        fhir_user: code
            .fhir_user
            .as_deref()
            .filter(|_| holds(&code.scope, "fhirUser")),
        audience: &code.audience,
        scope: &code.scope,
        context: &context_value,
        auth_time: Some(code.auth_time),
        access,
        upstream_session: code
            .upstream_session
            .as_deref()
            .filter(|_| access == Some(Access::Online)),
        basis: code.basis.as_deref(),
        roles: &code.roles,
        acr: code.acr,
        dpop_jkt: refresh_key.as_deref(),
        person_claims: holds(&code.scope, "openid").then_some(&code.person_claims),
        upstream_login: refresh.as_ref().and_then(|(_, _, login)| login.as_deref()),
        upstream_provider: code.upstream_provider.as_deref(),
        own_patient: code.own_patient,
        asks_record: code.asks_record,
    };
    let first = refresh
        .as_ref()
        .map(|(token, expires, _)| (sha256(token), *expires));
    let redemption = state
        .store()
        .redeem(
            &sha256(value),
            &opening,
            first
                .as_ref()
                .map(|(hash, expires)| (hash.as_str(), *expires)),
        )
        .await
        .map_err(|error| server_error("the code could not be redeemed", &error))?;
    match redemption {
        Redemption::Opened => {}
        Redemption::Used => return Ok(None),
        Redemption::Withdrawn => return Err(invalid("the code is unknown or expired")),
    }
    tracing::info!(
        target: "ferrosmart::audit",
        event = "grant.opened",
        client_id = %client.client_id,
        grant = %grant_id,
        access = access.map_or("none", Access::as_str),
        "a grant was opened"
    );
    Ok(Some(Opened {
        grant_id,
        context,
        refresh_token: refresh.map(|(token, _, _)| token),
    }))
}

/// Returns the parameters the token responses of the code `code` carry: the
/// deployment's style and the launch context.
fn launch_parameters(state: &AppState, code: &Code) -> Result<Map<String, Value>, Refusal> {
    let branding = &state.settings().branding;
    let mut context = Map::new();
    if !branding.smart_style_url.is_empty() {
        context.insert(
            String::from("smart_style_url"),
            Value::String(branding.smart_style_url.clone()),
        );
    }
    // NOTE: SMART App Launch 2.2.0, Launch context arrives with your access_token:
    // an EHR launch's context joins the response (docs/architecture.md §13.6 item 3).
    if let Some(launch) = &code.launch_context {
        match serde_json::to_value(launch) {
            Ok(Value::Object(members)) => context.extend(members),
            Ok(_) => {
                return Err(Refusal {
                    error: "server_error",
                    description: "the launch context is no JSON object",
                });
            }
            Err(error) => {
                return Err(server_error(
                    "the launch context could not be written",
                    &error,
                ));
            }
        }
    }
    Ok(context)
}

/// Returns what the provider is asked again with, which `code` holds sealed
/// with its `value`, sealed with the grant's first refresh token `token`;
/// none when the code holds none.
fn resealed(code: &Code, value: &str, token: &str) -> Result<Option<String>, Refusal> {
    code.upstream_login
        .as_deref()
        .and_then(|sealed| UpstreamLogin::unsealed(sealed, value))
        .map(|login| login.sealed(token))
        .transpose()
        .map_err(|error| server_error("the grant could not be recorded", &error))
}

/// Returns when the first refresh token of a grant with `access` lapses, in
/// seconds since the epoch: unused, or sooner when the grant rests on roles
/// `unasked`, that no provider can be asked about.
fn first_lapse(settings: &Settings, access: Access, unasked: bool) -> i64 {
    let idle = match access {
        Access::Offline => settings.refresh_idle,
        Access::Online => settings.online_idle,
    };
    let lifetime = if unasked {
        idle.min(settings.role_access_lifetime)
    } else {
        idle
    };
    jiff::Timestamp::now()
        .as_second()
        .saturating_add_unsigned(lifetime.as_secs())
}

/// Returns the successor of the refresh token `presented` drawn with
/// `salt`: the SHA-256 of both, so only a holder of the presented token can
/// derive it again, and the store, which keeps the salt beside the presented
/// token's hash, cannot.
fn derived(presented: &str, salt: &str) -> String {
    sha256(&format!("{presented}.{salt}"))
}

/// Returns whether the space-separated `scope` holds `wanted`.
fn holds(scope: &str, wanted: &str) -> bool {
    scope.split(' ').any(|held| held == wanted)
}

/// Returns the scopes of `requested` the grant's `granted` scope holds, in
/// the grant's order, refusing a request that names any other ("no new
/// permissions can be obtained at refresh time", SMART App Launch 2.2.0,
/// Refresh access token, Request; "MUST NOT include any scope not
/// originally granted", OAuth 2.1 draft §4.3.1).
fn narrowed(granted: &str, requested: &str) -> Result<String, Refusal> {
    let requested: Vec<&str> = requested.split(' ').filter(|s| !s.is_empty()).collect();
    let held: Vec<&str> = granted.split(' ').filter(|s| !s.is_empty()).collect();
    if requested.is_empty() || requested.iter().any(|scope| !held.contains(scope)) {
        return Err(Refusal {
            error: "invalid_scope",
            description: "the scope names a permission the grant does not hold",
        });
    }
    Ok(held
        .into_iter()
        .filter(|scope| requested.contains(scope))
        .collect::<Vec<_>>()
        .join(" "))
}

/// Returns the resource server `named` when the grant for `audience` may
/// reach it: the grant's own audience, or the FHIR base paired with it
/// (`docs/architecture.md` §13.6 item 11). Any other is `invalid_target`
/// (RFC 8707 §2).
fn reachable(state: &AppState, audience: &str, named: &str) -> Result<String, Refusal> {
    let paired = state
        .settings()
        .pairings
        .get(audience)
        .map(|pairing| pairing.fhir_base.as_str());
    [Some(audience), paired]
        .into_iter()
        .flatten()
        .find(|base| same_url(base, named))
        .map(str::to_owned)
        .ok_or(Refusal {
            error: "invalid_target",
            description: "the grant does not reach the resource",
        })
}

/// Returns the scopes of `scope` a resource server of one kind takes: every
/// scope but the clinical scopes of the other kind's grammar. A clinical
/// scope of the `template-`, `composition-` or `aql-` family is openEHR's
/// (SMART on openEHR draft, Resource Scopes); any other is FHIR's (SMART
/// App Launch 2.2.0, Scopes for requesting FHIR Resources). A scope
/// left empty is `invalid_scope` (RFC 6749 §5.2).
fn for_kind(scope: &str, openehr: bool) -> Result<String, Refusal> {
    let taken: Vec<&str> = scope
        .split(' ')
        .filter(|held| !held.is_empty())
        .filter(|held| clinical_kind(held).is_none_or(|kind| kind == openehr))
        .collect();
    if taken.is_empty() {
        return Err(Refusal {
            error: "invalid_scope",
            description: "the grant holds no scope the resource takes",
        });
    }
    Ok(taken.join(" "))
}

/// Returns whether the clinical scope `scope` is openEHR's, or `None` for a
/// scope that names no resource.
fn clinical_kind(scope: &str) -> Option<bool> {
    let (context, rest) = scope.split_once('/')?;
    if !matches!(context, "patient" | "user" | "system") {
        return None;
    }
    let (resource, _) = rest.rsplit_once('.')?;
    Some(
        ["template-", "composition-", "aql-"]
            .iter()
            .any(|family| resource.starts_with(family)),
    )
}

/// Commits `tx` with the record of `happening`, or refuses the request as
/// the server's failure.
async fn commit(
    state: &AppState,
    tx: Transaction,
    happening: &Happening<'_>,
) -> Result<(), Refusal> {
    state
        .audit()
        .commit_happening(tx, happening)
        .await
        .map_err(|error| server_error("the refresh could not be recorded", &error))
}
