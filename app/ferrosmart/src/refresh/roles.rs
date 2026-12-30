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
//! the grant ends with the last role, with the login, or with an answer about
//! another person. A provider that cannot be asked or gives no answer, or an
//! answer with neither an ID Token nor a role, leaves the grant
//! `role_access_lifetime` from when its roles were last confirmed. An answer
//! that cannot be read or does not check gives no access and ends none. A
//! grant of a person with no role, such as a patient's own, is left as SMART
//! App Launch 2.2.0 has it.
//! A grant that rests on the record server's word is asked about there: a
//! refusal ends it, and no answer gives no token and ends nothing.
//!
//! RFC 6749 §5.2 has `invalid_grant` alone say that a refresh token is over,
//! RFC 9700 §4.14.2 leaves its life to the server, and SMART App Launch 2.2.0
//! lets `offline_access` last as long as the server will allow. None says what
//! a silent provider means: our own design.

use std::net::IpAddr;
use std::sync::Arc;

use ferrohealth_server::run::chain;
use ferrohealth_smart::oidc::OidcError;
use tokio::time::timeout;

use super::turns::Turns;
use crate::authorize::sha256;
use crate::clients::Client;
use crate::config::role::RoleTable;
use crate::picker::representative;
use crate::picker::send::Person;
use crate::scopes::admits;
use crate::server::AppState;
use crate::store::grant::{Access, GrantRecord};
use crate::store::{Store, Transaction};
use crate::token::mint::Authentication;
use crate::token::{Refusal, server_error};
use crate::upstream::again::{Renewal, RolesNow, UpstreamLogin, lasts, still_granted, still_held};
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
    /// The provider gave no answer.
    Silent,
    /// The login ended at the provider, or its answer is about another person.
    Ended,
}

/// Why a question to the provider got no answer about the person.
enum Unheard {
    /// It gave none.
    Silent,
    /// It gave one about another person.
    Another,
    /// The refresh is refused, and its token left unused for another try.
    Refused(Refusal),
}

impl Unheard {
    /// Returns what `error`, which is no silence, means for the grant.
    fn of(error: &OidcError) -> Self {
        match error {
            // NOTE: OpenID Connect Core 1.0 §5.3.2 and §12.2: the `sub` of a UserInfo
            // Response and of a refreshed ID Token is the login's.
            OidcError::RefreshedSubject | OidcError::UserInfoSubject => {
                tracing::error!(error = %chain(error), "the identity provider answered about another person");
                Self::Another
            }
            // NOTE: our own design, any other failure (a refusal of FerroSMART's own request, a
            // page in place of the answer, a key set that lags, a clock) says nothing about the person.
            _ => Self::Refused(server_error(UNASKED, error)),
        }
    }
}

/// The refusal of a refresh whose provider gave no usable answer about the
/// person, though it is no silence.
const UNASKED: &str = "the identity provider gave no usable answer";

/// The refusal of a refresh the store failed before the token was used.
const UNREAD: &str = "the refresh token cannot be redeemed";

/// Asks the provider `name` about the person whose grant the refresh token
/// `presented` is under.
///
/// It runs to its end though the app hangs up: a provider that spends its
/// refresh token at each use has given the next one by then.
///
/// # Errors
/// Returns the server's [`Refusal`] when the provider refuses FerroSMART or
/// gives an answer that cannot be used, or the store fails.
pub(super) async fn asked(
    state: &AppState,
    name: &str,
    presented: &str,
) -> Result<Answer, Refusal> {
    let Some(turns) = state.asking(name) else {
        return Ok(Answer::Stands(None));
    };
    let asking = Asking {
        name: name.to_owned(),
        store: state.store().clone(),
        providers: state.shared_providers(),
        turns,
        presented: presented.to_owned(),
    };
    tokio::spawn(asking.run())
        .await
        .map_err(|stopped| server_error(UNASKED, &stopped))?
}

/// The refusal of a refresh whose record server gave no answer, or none that
/// says whether the person may open the record.
const UNOPENED: &str = "the record server gave no usable answer";

/// Returns the key of the record that `grant` rests on, the `ehrId` of its
/// launch context, when its record server decides on it.
pub(super) fn record_of(grant: &GrantRecord) -> Option<&str> {
    let ehr_id = grant.context.get("ehrId").and_then(|id| id.as_str());
    ehr_id.filter(|_| grant.asks_record)
}

/// Asks the record server, as the person of `grant`, whether they may still
/// open its record (`docs/architecture.md` §13.6 item 16). A site that no
/// longer says its server decides gives such a grant no ground.
///
/// # Errors
/// Returns the server's [`Refusal`] when the record server gives no usable
/// answer: no token now, and the grant stays.
pub(super) async fn opened(
    state: &AppState,
    grant: &GrantRecord,
    from: IpAddr,
) -> Result<Answer, Refusal> {
    let decides = &state.settings().representative_scopes;
    let Some(ehr_id) = record_of(grant).filter(|_| decides.contains_key(&grant.audience)) else {
        return Ok(Answer::Ended);
    };
    let person = Person {
        subject: &grant.subject,
        fhir_user: grant.fhir_user.as_deref(),
        roles: &grant.roles,
        client_id: Some(&grant.client_id),
        display_name: None,
        login: Authentication::of(grant),
    };
    let asked = representative::opens(state, &person, from, &grant.audience, ehr_id);
    match Box::pin(asked).await {
        Ok(true) => Ok(Answer::Stands(None)),
        Ok(false) => Ok(Answer::Ended),
        Err(error) => Err(server_error(UNOPENED, &error)),
    }
}

/// One question to a provider, which owns what it needs.
struct Asking {
    /// The provider's name.
    name: String,
    /// The store.
    store: Store,
    /// The providers.
    providers: Arc<Providers>,
    /// The turns of the provider asked.
    turns: Arc<Turns>,
    /// The refresh token presented.
    presented: String,
}

impl Asking {
    /// Asks the provider when it is this refresh's turn, and tells the other
    /// refreshes whether it answered.
    async fn run(self) -> Result<Answer, Refusal> {
        match self.ask().await {
            Ok(None) => Ok(Answer::Stands(None)),
            Ok(Some(answer)) => {
                self.turns.heard(true);
                Ok(answer)
            }
            Err(Unheard::Silent) => Ok(Answer::Silent),
            Err(Unheard::Another) => Ok(Answer::Ended),
            Err(Unheard::Refused(refusal)) => Err(refusal),
        }
    }

    /// Renews the person's login at the provider, keeps what it is asked with
    /// next, and only then reads who the person is now; none when nobody is
    /// asked.
    async fn ask(&self) -> Result<Option<Answer>, Unheard> {
        let refused =
            |why, error: &dyn std::error::Error| Unheard::Refused(server_error(why, error));
        // NOTE: docs/architecture.md §13.6 item 15, our own design: no turn in time is a
        // silence, so a slow provider stops nobody.
        let turn = timeout(UPSTREAM_TIMEOUT, self.turns.next())
            .await
            .map_err(|_elapsed| Unheard::Silent)?
            .map_err(|closed| refused(UNASKED, &closed))?
            .ok_or(Unheard::Silent)?;
        let held = self
            .store
            .hold_refresh(&sha256(&self.presented))
            .await
            .map_err(|error| refused(UNREAD, &error))?;
        // NOTE: a token that is live no more is refused, or repeated, where it is
        // redeemed; nobody is asked about it.
        let Some(held) = held else {
            return Ok(None);
        };
        let sealed = held.grant.upstream_login.as_deref();
        let Some(login) = sealed.and_then(|it| UpstreamLogin::unsealed(it, &self.presented)) else {
            return Ok(None);
        };
        let before = held.grant.roles.clone();
        let (next, renewed) = match self.reply(login.renew(&self.providers)).await? {
            Renewal::Stands { next, renewed } => (next, renewed),
            Renewal::Ended => return Ok(Some(Answer::Ended)),
            Renewal::Unaskable => return Ok(None),
        };
        if let Some(next) = next {
            let sealed = next
                .sealed(&self.presented)
                .map_err(|error| refused(UNREAD, &error))?;
            held.keep(&sealed)
                .await
                .map_err(|error| refused(UNREAD, &error))?;
        } else {
            drop(held);
        }
        let _probe = turn.let_go();
        let now = login.roles_now(&self.providers, &renewed, &before);
        match self.reply(now).await? {
            RolesNow::Held(roles) => Ok(Some(Answer::Stands(Some(roles)))),
            RolesNow::Unsaid => Ok(Some(Answer::Stands(None))),
            RolesNow::Unsettled(error) => Err(refused(UNASKED, &error)),
        }
    }

    /// Returns what the provider answers to `question`, and marks it silent
    /// when it gives no answer in time, or heard when its answer is of no use.
    /// The log line names the provider alone.
    async fn reply<T>(
        &self,
        question: impl Future<Output = Result<T, OidcError>>,
    ) -> Result<T, Unheard> {
        let error = match timeout(UPSTREAM_TIMEOUT, question).await {
            Ok(Ok(said)) => return Ok(said),
            Ok(Err(error)) if !error.is_unanswered() => {
                self.turns.heard(true);
                return Err(Unheard::of(&error));
            }
            Ok(Err(error)) => chain(&error),
            Err(elapsed) => chain(&elapsed),
        };
        self.turns.heard(false);
        tracing::warn!(provider = %self.name, error = %error, "the identity provider gave no answer about a person");
        Err(Unheard::Silent)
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
    let settings = state.settings();
    // NOTE: docs/architecture.md §13.6 item 16, who the person is was read at the launch: the
    // grant keeps a `fhirUser` only for an app that asked for it.
    let represented = settings
        .representative_scopes
        .get(&grant.audience)
        .filter(|_| grant.asks_record);
    let allowed = grant
        .scope
        .split(' ')
        .filter(|scope| admits(&client.scopes, scope))
        .filter(|scope| {
            !scope.starts_with("patient/") || represented.is_none_or(|scopes| admits(scopes, scope))
        })
        .collect::<Vec<_>>()
        .join(" ");
    // NOTE: SMART App Launch 2.2.0, Scopes for requesting a refresh token: only
    // `offline_access` lasts without the person, so `online_access` left keeps no such grant.
    let lasting = match grant.access {
        Some(Access::Offline) => allowed.split(' ').any(|scope| scope == "offline_access"),
        Some(Access::Online) | None => lasts(&allowed),
    };
    let now = match answer {
        Answer::Stands(now) => now,
        Answer::Silent => None,
        Answer::Ended => return Ok(Standing::Ended),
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
