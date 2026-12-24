// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! What a grant still holds at a refresh (`docs/architecture.md` §13.6 item
//! 15): no more than the client's ceiling allows now, and no more than its
//! person's roles give.
//!
//! A scope taken off the client's registration leaves its grants at their next
//! refresh, and a grant that may last no more ends there.
//!
//! The provider is asked where it can be, inside the transaction that holds
//! the refresh token, so two refreshes at once ask once. A role it names no
//! more takes its scopes with it, and the grant ends with the last role or
//! with the login. A provider that cannot be asked, or that says nothing of
//! roles, leaves the grant `role_access_lifetime` from when it was made. A
//! grant of a person with no role, such as a patient's own, is left as SMART
//! App Launch 2.2.0 has it. No specification governs this: our own design.

use tokio::sync::SemaphorePermit;
use tokio::time::timeout;

use crate::clients::Client;
use crate::scopes::admits;
use crate::server::AppState;
use crate::store::Transaction;
use crate::store::grant::{Access, GrantRecord};
use crate::token::{Refusal, server_error};
use crate::upstream::UPSTREAM_TIMEOUT;
use crate::upstream::again::{Answer, UpstreamLogin, lasts, still_granted, still_held};

/// What is left of a grant.
#[derive(Debug)]
pub(super) enum Standing {
    /// It stands, with the roles and the scope its person still holds.
    Holds(Box<GrantRecord>),
    /// It ends.
    Ended,
}

/// Waits for a turn to ask a provider, of which there are fewer than
/// connections to the store, so a provider that hangs never takes them all.
pub(super) async fn turn(state: &AppState) -> Result<SemaphorePermit<'_>, Refusal> {
    let turn = timeout(UPSTREAM_TIMEOUT, state.asking().acquire())
        .await
        .map_err(|elapsed| server_error(UNANSWERED, &elapsed))?;
    turn.map_err(|closed| server_error(UNANSWERED, &closed))
}

/// The refusal of a refresh whose provider gave no answer, which leaves the
/// refresh token unused for another try.
const UNANSWERED: &str = "the identity provider could not be asked";

/// Returns what is left of `grant`, whose refresh token `presented` is
/// redeemed in `tx`, and records it there, what the provider is asked with
/// next sealed with `next`, the refresh token that is live from now on.
///
/// # Errors
/// Returns the server's [`Refusal`] when the provider or the store fails.
pub(super) async fn standing(
    state: &AppState,
    client: &Client,
    tx: &mut Transaction,
    grant: Box<GrantRecord>,
    (presented, next): (&str, &str),
) -> Result<Standing, Refusal> {
    let allowed = grant
        .scope
        .split(' ')
        .filter(|scope| admits(&client.scopes, scope))
        .collect::<Vec<_>>()
        .join(" ");
    // NOTE: SMART App Launch 2.2.0, Scopes for requesting a refresh token: only
    // `offline_access` lasts without the person, so `online_access` left keeps no such grant.
    let lasting = match grant.access {
        Some(Access::Offline) => allowed.split(' ').any(|scope| scope == "offline_access"),
        Some(Access::Online) | None => lasts(&allowed),
    };
    if !lasting {
        return Ok(Standing::Ended);
    }
    if grant.roles.is_empty() {
        if allowed == grant.scope {
            return Ok(Standing::Holds(grant));
        }
        return hold(tx, grant, (Vec::new(), allowed), None).await;
    }
    let settings = state.settings();
    let kept = grant
        .upstream_login
        .as_deref()
        .and_then(|sealed| UpstreamLogin::unsealed(sealed, presented));
    let table = kept
        .as_ref()
        .and_then(|login| settings.provider_roles.get(login.provider()))
        .unwrap_or(&settings.roles);
    let answer = match &kept {
        Some(login) => timeout(UPSTREAM_TIMEOUT, login.ask(state.providers()))
            .await
            .map_err(|elapsed| server_error(UNANSWERED, &elapsed))?
            .map_err(|error| server_error(UNANSWERED, &error))?,
        None => None,
    };
    let (now, login) = match answer {
        Some(Answer::Ended) => return Ok(Standing::Ended),
        Some(Answer::Stands { roles, login }) => (roles, Some(login)),
        None => (None, kept),
    };
    let until = grant
        .created_at
        .saturating_add_unsigned(settings.role_access_lifetime.as_secs());
    if now.is_none() && until <= jiff::Timestamp::now().as_second() {
        return Ok(Standing::Ended);
    }
    let roles = still_held(&grant.roles, now.as_deref(), table);
    if roles.is_empty() {
        return Ok(Standing::Ended);
    }
    let scope = still_granted(&allowed, &grant.roles, &roles, table);
    let upstream_login = login
        .map(|login| login.sealed(next))
        .transpose()
        .map_err(|error| server_error("the refresh could not be recorded", &error))?;
    hold(tx, grant, (roles, scope), upstream_login).await
}

/// Records in `tx` that `grant` holds `roles` and `scope` from now on, with
/// what the provider is asked with next, sealed.
async fn hold(
    tx: &mut Transaction,
    grant: Box<GrantRecord>,
    (roles, scope): (Vec<String>, String),
    upstream_login: Option<String>,
) -> Result<Standing, Refusal> {
    tx.hold(&grant.id, &roles, &scope, upstream_login.as_deref())
        .await
        .map_err(|error| server_error("the refresh could not be recorded", &error))?;
    Ok(Standing::Holds(Box::new(GrantRecord {
        scope,
        roles,
        upstream_login,
        ..*grant
    })))
}
