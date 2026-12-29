// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The consents people chose to remember (`docs/architecture.md` §13.6
//! item 6, §13.9).

use sqlx::Row as _;

use crate::store::grant::{Access, HOLDS_LIVE_ACCESS};
use crate::store::{Store, StoreError, Transaction};

impl Store {
    /// Returns the scopes `subject` chose to remember for `client_id` at
    /// the resource server `audience`.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails.
    pub async fn remembered(
        &self,
        subject: &str,
        client_id: &str,
        audience: &str,
    ) -> Result<Option<String>, StoreError> {
        let row = sqlx::query(
            "SELECT scope FROM consent WHERE subject = $1 AND client_id = $2 AND audience = $3",
        )
        .bind(subject)
        .bind(client_id)
        .bind(audience)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| row.try_get("scope").map_err(StoreError::from))
            .transpose()
    }

    /// Returns every consent `subject` remembered: the client, and what it
    /// was given at one resource server.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails.
    pub async fn consents(&self, subject: &str) -> Result<Vec<(String, Given)>, StoreError> {
        let rows = sqlx::query(
            "SELECT client_id, audience, scope FROM consent WHERE subject = $1 \
             ORDER BY client_id, audience",
        )
        .bind(subject)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let given = Given {
                    audience: row.try_get("audience")?,
                    scope: row.try_get("scope")?,
                };
                Ok((row.try_get("client_id")?, given))
            })
            .collect()
    }

    /// Returns each client that holds live access to `subject`'s data: a
    /// grant not revoked with a refresh token neither used, revoked nor
    /// lapsed, or with an access token neither revoked nor expired.
    ///
    /// Each app carries what every such grant gave it, the longest refresh
    /// access among those that can still refresh, and whether any of them was
    /// issued with no page on its registration, and on its first-party mark.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails, or
    /// [`StoreError::Corrupt`] for an access the server never writes.
    pub async fn connected_apps(&self, subject: &str) -> Result<Vec<ConnectedApp>, StoreError> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT g.client_id, g.audience, g.scope, g.access, \
             COALESCE(g.basis IN ('administrative', 'first-party'), false) AS organisation, \
             COALESCE(g.basis = 'first-party', false) AS first_party, \
             EXISTS (SELECT 1 FROM refresh_token r WHERE r.grant_id = g.id \
               AND r.used_at IS NULL AND r.revoked_at IS NULL AND r.expires_at > now()) \
               AS refreshable \
             FROM authorization_grant g \
             WHERE g.subject = $1 AND {HOLDS_LIVE_ACCESS} \
             ORDER BY g.client_id, g.created_at DESC",
        )))
        .bind(subject)
        .fetch_all(&self.pool)
        .await?;
        let mut apps: Vec<ConnectedApp> = Vec::new();
        for row in &rows {
            let client_id: String = row.try_get("client_id")?;
            let given = Given {
                audience: row.try_get("audience")?,
                scope: row.try_get("scope")?,
            };
            let access = if row.try_get("refreshable")? {
                match row.try_get::<Option<String>, _>("access")?.as_deref() {
                    Some("offline") => Some(Access::Offline),
                    Some("online") => Some(Access::Online),
                    None => None,
                    Some(_) => return Err(StoreError::Corrupt { client_id }),
                }
            } else {
                None
            };
            let organisation: bool = row.try_get("organisation")?;
            let first_party: bool = row.try_get("first_party")?;
            match apps.last_mut() {
                Some(app) if app.client_id == client_id => {
                    app.given.push(given);
                    // NOTE: SMART App Launch 2.2.0, Scopes and Launch Context: offline_access
                    // outlives the session, so it says how long the app stays connected.
                    if app.access != Some(Access::Offline) {
                        app.access = access.or(app.access);
                    }
                    app.organisation |= organisation;
                    app.first_party |= first_party;
                }
                _ => apps.push(ConnectedApp {
                    client_id,
                    given: vec![given],
                    access,
                    organisation,
                    first_party,
                }),
            }
        }
        Ok(apps)
    }
}

/// What a person or their organisation gave an app at one resource server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Given {
    /// The resource server.
    pub audience: String,
    /// The scopes, separated by spaces.
    pub scope: String,
}

/// An app that holds live access to a person's data, as
/// [`Store::connected_apps`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedApp {
    /// The client.
    pub client_id: String,
    /// What each of its live grants gave it, newest first.
    pub given: Vec<Given>,
    /// The refresh access it holds, if any.
    pub access: Option<Access>,
    /// Whether it holds access on its registration, the organisation's
    /// administrative consent, with no page.
    pub organisation: bool,
    /// Whether that registration marks it first party.
    pub first_party: bool,
}

/// What disconnecting an app from a person ended
/// ([`Transaction::revoke_consent`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Disconnected {
    /// Whether a remembered consent was forgotten.
    pub remembered: bool,
    /// How many grants were revoked, with their tokens.
    pub grants: u64,
}

impl Transaction {
    /// Remembers that `subject` gave `client_id` the scopes `scope` at the
    /// resource server `audience`.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn remember(
        &mut self,
        subject: &str,
        client_id: &str,
        audience: &str,
        scope: &str,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO consent (subject, client_id, audience, scope) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (subject, client_id, audience) DO UPDATE SET scope = $4, granted_at = now()",
        )
        .bind(subject)
        .bind(client_id)
        .bind(audience)
        .bind(scope)
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Disconnects `client_id` from `subject`: ends every code the client
    /// has not redeemed, forgets the consent they remembered for it, if any,
    /// and revokes every grant, refresh token and access token issued to the
    /// client about them, whatever basis
    /// issued it (SMART App Launch 2.2.0, Conformance,
    /// `management_endpoint`). The client's registration is left as it
    /// stands.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails; nothing is
    /// changed then.
    pub async fn revoke_consent(
        &mut self,
        subject: &str,
        client_id: &str,
    ) -> Result<Disconnected, StoreError> {
        // NOTE: no specification governs this: our own design, the codes go first, so a
        // redemption that holds one commits its grant before the grants are read.
        sqlx::query(
            "DELETE FROM authorization_code \
             WHERE subject = $1 AND client_id = $2 AND redeemed_at IS NULL",
        )
        .bind(subject)
        .bind(client_id)
        .execute(&mut *self.tx)
        .await?;
        let forgotten = sqlx::query("DELETE FROM consent WHERE subject = $1 AND client_id = $2")
            .bind(subject)
            .bind(client_id)
            .execute(&mut *self.tx)
            .await?;
        sqlx::query(
            "UPDATE refresh_token SET revoked_at = now() WHERE revoked_at IS NULL AND grant_id IN \
             (SELECT id FROM authorization_grant WHERE subject = $1 AND client_id = $2)",
        )
        .bind(subject)
        .bind(client_id)
        .execute(&mut *self.tx)
        .await?;
        sqlx::query(
            "UPDATE access_token SET revoked_at = now() \
             WHERE subject = $1 AND client_id = $2 AND revoked_at IS NULL",
        )
        .bind(subject)
        .bind(client_id)
        .execute(&mut *self.tx)
        .await?;
        let grants = sqlx::query(
            "UPDATE authorization_grant SET revoked_at = now(), upstream_login = NULL \
             WHERE subject = $1 AND client_id = $2 AND revoked_at IS NULL",
        )
        .bind(subject)
        .bind(client_id)
        .execute(&mut *self.tx)
        .await?;
        Ok(Disconnected {
            remembered: forgotten.rows_affected() == 1,
            grants: grants.rows_affected(),
        })
    }
}
