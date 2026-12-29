// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! What a grant still holds at a refresh (`docs/architecture.md` §13.6 item
//! 15): no more than the client's ceiling allows now, and no more than its
//! person's roles give.
//!
//! A scope taken off the client's registration leaves its grants at their next
//! refresh, and a grant that may last no more ends there.
//!
//! The provider is asked where it can be, while the refresh token is held, so
//! two refreshes at once ask one after the other and each with the token the
//! provider gave last. A role it names no more takes its scopes with it, and
//! the grant ends with the last role or with the login. A provider that cannot
//! be asked, or an answer with neither an ID Token nor a role, leaves the grant
//! `role_access_lifetime` from when its roles were last confirmed. A
//! grant of a person with no role, such as a patient's own, is left as SMART
//! App Launch 2.2.0 has it. No specification governs this: our own design.

use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::authorize::sha256;
use crate::clients::Client;
use crate::config::role::RoleTable;
use crate::scopes::admits;
use crate::server::AppState;
use crate::store::grant::{Access, GrantRecord};
use crate::store::{Store, Transaction};
use crate::token::{Refusal, server_error};
use crate::upstream::again::{Renewal, UpstreamLogin, lasts, still_granted, still_held};
use crate::upstream::{Providers, UPSTREAM_TIMEOUT};

/// What is left of a grant.
#[derive(Debug)]
pub(super) enum Standing {
    /// It stands, with the roles and the scope its person still holds.
    Holds(Box<GrantRecord>),
    /// It ends.
    Ended,
}

/// What the provider said of the person of a grant.
#[derive(Debug)]
pub(super) enum Answer {
    /// The login stands, with the roles they hold now; none when the provider
    /// was not asked or named none.
    Stands(Option<Vec<String>>),
    /// The login ended at the provider.
    Ended,
}

/// The refusal of a refresh whose provider gave no answer, which leaves the
/// refresh token unused for another try.
const UNANSWERED: &str = "the identity provider could not be asked";

/// The refusal of a refresh the store failed before the token was used.
const UNREAD: &str = "the refresh token cannot be redeemed";

/// Asks the provider `name` about the person whose grant the refresh token
/// `presented` is under.
///
/// It runs to its end though the app hangs up: a provider that spends its
/// refresh token at each use has given the next one by then.
///
/// # Errors
/// Returns the server's [`Refusal`] when the provider or the store fails.
pub(super) async fn asked(
    state: &AppState,
    name: &str,
    presented: &str,
) -> Result<Answer, Refusal> {
    let Some(turns) = state.asking(name) else {
        return Ok(Answer::Stands(None));
    };
    let asking = Asking {
        store: state.store().clone(),
        providers: state.shared_providers(),
        turns,
        presented: presented.to_owned(),
    };
    tokio::spawn(asking.run())
        .await
        .map_err(|stopped| server_error(UNANSWERED, &stopped))?
}

/// One question to a provider, which owns what it needs.
struct Asking {
    /// The store.
    store: Store,
    /// The providers.
    providers: Arc<Providers>,
    /// The turns of the provider asked.
    turns: Arc<Semaphore>,
    /// The refresh token presented.
    presented: String,
}

impl Asking {
    /// Renews the person's login at the provider, keeps what it is asked with
    /// next, and only then reads who the person is now.
    async fn run(self) -> Result<Answer, Refusal> {
        let turn = timeout(UPSTREAM_TIMEOUT, self.turns.acquire())
            .await
            .map_err(|elapsed| server_error(UNANSWERED, &elapsed))?
            .map_err(|closed| server_error(UNANSWERED, &closed))?;
        let held = self
            .store
            .hold_refresh(&sha256(&self.presented))
            .await
            .map_err(|error| server_error(UNREAD, &error))?;
        // NOTE: a token that is live no more is refused, or repeated, where it is
        // redeemed; nobody is asked about it.
        let Some(held) = held else {
            return Ok(Answer::Stands(None));
        };
        let sealed = held.grant.upstream_login.as_deref();
        let Some(login) = sealed.and_then(|it| UpstreamLogin::unsealed(it, &self.presented)) else {
            return Ok(Answer::Stands(None));
        };
        let renewal = timeout(UPSTREAM_TIMEOUT, login.renew(&self.providers))
            .await
            .map_err(|elapsed| server_error(UNANSWERED, &elapsed))?
            .map_err(|error| server_error(UNANSWERED, &error))?;
        let (next, renewed) = match renewal {
            Renewal::Stands { next, renewed } => (next, renewed),
            Renewal::Ended => return Ok(Answer::Ended),
            Renewal::Unaskable => return Ok(Answer::Stands(None)),
        };
        if let Some(next) = next {
            let sealed = next
                .sealed(&self.presented)
                .map_err(|error| server_error(UNREAD, &error))?;
            held.keep(&sealed)
                .await
                .map_err(|error| server_error(UNREAD, &error))?;
        } else {
            drop(held);
        }
        drop(turn);
        let roles = timeout(UPSTREAM_TIMEOUT, login.roles_now(&self.providers, &renewed))
            .await
            .map_err(|elapsed| server_error(UNANSWERED, &elapsed))?
            .map_err(|error| server_error(UNANSWERED, &error))?;
        Ok(Answer::Stands(roles))
    }
}

/// Returns what is left of `grant` after `answer`, whose refresh token
/// `presented` is redeemed in `tx`, and records it there, what the provider is
/// asked with next sealed with `next`, the refresh token that is live from now
/// on.
///
/// # Errors
/// Returns the server's [`Refusal`] when the store fails.
pub(super) async fn standing(
    state: &AppState,
    client: &Client,
    tx: &mut Transaction,
    grant: Box<GrantRecord>,
    answer: Answer,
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
    let Answer::Stands(now) = answer else {
        return Ok(Standing::Ended);
    };
    if !lasting {
        return Ok(Standing::Ended);
    }
    if grant.roles.is_empty() {
        if allowed == grant.scope {
            return Ok(Standing::Holds(grant));
        }
        return hold(tx, grant, (Vec::new(), allowed), None, false).await;
    }
    let settings = state.settings();
    let lifetime = settings.role_access_lifetime.as_secs();
    if now.is_none() && !grant.stands_unasked(lifetime, jiff::Timestamp::now().as_second()) {
        return Ok(Standing::Ended);
    }
    // NOTE: docs/architecture.md §13.6 item 5, a role counts from the providers it names
    // alone, and from none the configuration names no more.
    let nothing = RoleTable::new();
    let table = grant
        .upstream_provider
        .as_ref()
        .and_then(|name| settings.provider_roles.get(name))
        .unwrap_or(&nothing);
    let roles = still_held(&grant.roles, now.as_deref(), table);
    if roles.is_empty() {
        return Ok(Standing::Ended);
    }
    let scope = still_granted(&allowed, &roles, table, grant.own_patient);
    let upstream_login = grant
        .upstream_login
        .as_deref()
        .and_then(|sealed| UpstreamLogin::unsealed(sealed, presented))
        .map(|login| login.sealed(next))
        .transpose()
        .map_err(|error| server_error("the refresh could not be recorded", &error))?;
    hold(tx, grant, (roles, scope), upstream_login, now.is_some()).await
}

/// Records in `tx` that `grant` holds `roles` and `scope` from now on, with
/// what the provider is asked with next, sealed; `confirmed` when it named
/// the roles.
async fn hold(
    tx: &mut Transaction,
    grant: Box<GrantRecord>,
    (roles, scope): (Vec<String>, String),
    upstream_login: Option<String>,
    confirmed: bool,
) -> Result<Standing, Refusal> {
    tx.hold(
        &grant.id,
        &roles,
        &scope,
        upstream_login.as_deref(),
        confirmed,
    )
    .await
    .map_err(|error| server_error("the refresh could not be recorded", &error))?;
    Ok(Standing::Holds(Box::new(GrantRecord {
        scope,
        roles,
        upstream_login,
        ..*grant
    })))
}
