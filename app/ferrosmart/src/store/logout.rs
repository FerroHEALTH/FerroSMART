// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The logouts a person is asked to confirm at the end-session endpoint
//! (OpenID Connect RP-Initiated Logout 1.0 §2), and the end of a person's
//! online grants once they confirm.
//!
//! A pending logout lives as long as an authorization request does and is
//! taken once, when the person decides or when the browser comes back from
//! the upstream provider. No specification governs the storage: our own
//! design.

use sqlx::Row as _;

use crate::store::grant::HOLDS_LIVE_ACCESS;
use crate::store::{Store, StoreError, Transaction};

/// A logout waiting for the person's answer.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingLogout {
    /// Its id, the value of the browser's logout cookie.
    pub id: String,
    /// The client that asked, when the request named one.
    pub client_id: Option<String>,
    /// The person the ID Token hint names, by their FerroSMART `sub`.
    pub subject: Option<String>,
    /// The registered `post_logout_redirect_uri` the browser goes back to.
    pub redirect_uri: Option<String>,
    /// The client's `state`, sent back with the redirect.
    pub state: Option<String>,
    /// The `state` sent to the upstream provider's end-session endpoint.
    pub upstream_state: String,
    /// The `[[ferrosmart.upstream]]` provider whose logout follows, when
    /// one is known.
    pub upstream_provider: Option<String>,
    /// When it lapses, in seconds since the epoch.
    pub expires_at: i64,
}

impl std::fmt::Debug for PendingLogout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingLogout")
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// Reads a `pending_logout` row.
fn read(row: &sqlx::postgres::PgRow) -> Result<PendingLogout, StoreError> {
    Ok(PendingLogout {
        id: row.try_get("id")?,
        client_id: row.try_get("client_id")?,
        subject: row.try_get("subject")?,
        redirect_uri: row.try_get("redirect_uri")?,
        state: row.try_get("state")?,
        upstream_state: row.try_get("upstream_state")?,
        upstream_provider: row.try_get("upstream_provider")?,
        expires_at: row.try_get("expires_at")?,
    })
}

/// The columns [`read`] takes, as a literal the statements are built of.
macro_rules! columns {
    () => {
        "id, client_id, subject, redirect_uri, state, upstream_state, upstream_provider, \
         extract(epoch FROM expires_at)::bigint AS expires_at"
    };
}

impl Store {
    /// Records `logout` until the person answers.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn begin_logout(&self, logout: &PendingLogout) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO pending_logout (id, client_id, subject, redirect_uri, state, \
             upstream_state, upstream_provider, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, to_timestamp($8))",
        )
        .bind(&logout.id)
        .bind(&logout.client_id)
        .bind(&logout.subject)
        .bind(&logout.redirect_uri)
        .bind(&logout.state)
        .bind(&logout.upstream_state)
        .bind(&logout.upstream_provider)
        .bind(logout.expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Returns the live pending logout `id`, if any.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn pending_logout(&self, id: &str) -> Result<Option<PendingLogout>, StoreError> {
        let row = sqlx::query(concat!(
            "SELECT ",
            columns!(),
            " FROM pending_logout WHERE id = $1 AND expires_at > now()"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(read).transpose()
    }

    /// Returns the issuer of the upstream provider the person `subject` last
    /// logged in at, of the sessions their grants were issued under.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn person_issuer(&self, subject: &str) -> Result<Option<String>, StoreError> {
        Ok(sqlx::query_scalar(
            "SELECT s.issuer FROM authorization_grant g JOIN upstream_session s \
             ON s.id = g.upstream_session WHERE g.subject = $1 \
             ORDER BY s.last_seen DESC LIMIT 1",
        )
        .bind(subject)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Takes the live pending logout `id` whose upstream `state` is
    /// `upstream_state`, so it is answered once.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn take_logout(
        &self,
        id: &str,
        upstream_state: &str,
    ) -> Result<Option<PendingLogout>, StoreError> {
        let row = sqlx::query(concat!(
            "DELETE FROM pending_logout WHERE id = $1 AND upstream_state = $2 \
             AND expires_at > now() RETURNING ",
            columns!()
        ))
        .bind(id)
        .bind(upstream_state)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(read).transpose()
    }

    /// Returns each client that holds live access to `subject`'s data, by
    /// `client_id`, with whether a logout ends all of it: every live grant
    /// it holds is an `online_access` one, which [`Transaction::log_out_person`]
    /// revokes.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails.
    pub async fn logout_apps(&self, subject: &str) -> Result<Vec<(String, bool)>, StoreError> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT g.client_id, bool_and(g.access IS NOT DISTINCT FROM 'online') AS stops \
             FROM authorization_grant g WHERE g.subject = $1 AND {HOLDS_LIVE_ACCESS} \
             GROUP BY g.client_id ORDER BY g.client_id"
        )))
        .bind(subject)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| Ok((row.try_get("client_id")?, row.try_get("stops")?)))
            .collect()
    }
}

impl Transaction {
    /// Ends every live login session of the person `subject` and what no app
    /// has collected in them, and returns the sessions ended.
    ///
    /// The sessions are those a grant, a code or a request of theirs names,
    /// and those of a login still being completed, which the issuer and the
    /// subject of its ID Token tell. With them go the requests nobody
    /// answered and the codes no client redeemed.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub(super) async fn end_logins(&mut self, subject: &str) -> Result<Vec<String>, StoreError> {
        let begun: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT s.id, s.issuer, s.subject FROM upstream_session s \
             JOIN pending_authorization p ON p.upstream_session = s.id \
             WHERE s.ended_at IS NULL",
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let theirs: Vec<String> = begun
            .into_iter()
            .filter(|(_, issuer, person)| crate::upstream::pairwise(issuer, person) == subject)
            .map(|(id, _, _)| id)
            .collect();
        // NOTE: no specification governs this: our own design, the order of `log_out`:
        // sessions by their id, requests, codes, so two logouts take their locks in one order.
        // A redemption takes a key share of the session, which NO KEY UPDATE lets through.
        let ended: Vec<String> = sqlx::query_scalar(
            "WITH held AS (SELECT id FROM upstream_session WHERE ended_at IS NULL AND id IN \
             (SELECT upstream_session FROM authorization_grant WHERE subject = $1 \
              UNION SELECT upstream_session FROM authorization_code WHERE subject = $1 \
              UNION SELECT upstream_session FROM pending_authorization WHERE subject = $1 \
              UNION SELECT unnest($2::text[])) ORDER BY id FOR NO KEY UPDATE) \
             UPDATE upstream_session SET ended_at = now() \
             WHERE id IN (SELECT id FROM held) RETURNING id",
        )
        .bind(subject)
        .bind(&theirs)
        .fetch_all(&mut *self.tx)
        .await?;
        // NOTE: no specification governs this: our own design, a redemption that holds a
        // code commits its grant before a caller reads the grants.
        sqlx::query(
            "DELETE FROM pending_authorization WHERE subject = $1 OR upstream_session = ANY($2)",
        )
        .bind(subject)
        .bind(&ended)
        .execute(&mut *self.tx)
        .await?;
        sqlx::query(
            "DELETE FROM authorization_code WHERE redeemed_at IS NULL \
             AND (subject = $1 OR upstream_session = ANY($2))",
        )
        .bind(subject)
        .bind(&ended)
        .execute(&mut *self.tx)
        .await?;
        Ok(ended)
    }

    /// Ends the person `subject`'s live `online_access` grants, their login
    /// sessions, their unanswered requests and their unredeemed codes, a login
    /// still being completed included, and returns the grants ended (OpenID
    /// Connect RP-Initiated Logout 1.0 §2: "the OP MUST log out the End-User").
    ///
    /// An `offline_access` grant outlives the login, as it does a
    /// back-channel logout (`docs/architecture.md` §13.6 item 7).
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn log_out_person(&mut self, subject: &str) -> Result<Vec<String>, StoreError> {
        self.end_logins(subject).await?;
        let grants: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM authorization_grant WHERE subject = $1 AND access = 'online' \
             AND revoked_at IS NULL ORDER BY id",
        )
        .bind(subject)
        .fetch_all(&mut *self.tx)
        .await?;
        for grant in &grants {
            super::grant::revoke_in(&mut self.tx, grant).await?;
        }
        Ok(grants)
    }

    /// Takes the pending logout `id`, so a second confirmation finds none.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn take_pending_logout(
        &mut self,
        id: &str,
    ) -> Result<Option<PendingLogout>, StoreError> {
        let row = sqlx::query(concat!(
            "DELETE FROM pending_logout WHERE id = $1 AND expires_at > now() RETURNING ",
            columns!()
        ))
        .bind(id)
        .fetch_optional(&mut *self.tx)
        .await?;
        row.as_ref().map(read).transpose()
    }
}
