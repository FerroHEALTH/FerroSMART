// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The admin API's reads and writes of the client registry
//! (`docs/architecture.md` §13.8).
//!
//! Every write runs in an audited [`Transaction`]. No specification governs
//! the registry's storage: our own design.

use sqlx::Row as _;

use crate::clients::Client;
use crate::store::grant::HOLDS_LIVE_ACCESS;
use crate::store::{
    CLIENT_COLUMNS, RegisteredBy, Store, StoreError, Transaction, read_client, write_client,
};

/// A client as the registry holds it, disabled or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    /// The client.
    pub client: Client,
    /// Who registered it.
    pub by: RegisteredBy,
    /// When it was disabled, in seconds since the epoch; none while it is
    /// enabled.
    pub disabled_at: Option<i64>,
    /// When it was registered, in seconds since the epoch.
    pub added_at: i64,
    /// When its registration last changed, in seconds since the epoch.
    pub changed_at: i64,
}

/// A client as the registry lists it, with how many live grants it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The client.
    pub registered: Registered,
    /// Its grants that still hold a live token.
    pub live_grants: i64,
}

/// What disabling a client ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ended {
    /// The grants revoked, each with its refresh tokens.
    pub grants: u64,
    /// The access tokens revoked, with or without a grant.
    pub access_tokens: u64,
    /// The remembered consents forgotten.
    pub consents: u64,
}

/// The query of every registered client's row, with the `extra` columns.
fn select(extra: &str, filter: &str) -> String {
    format!(
        "SELECT {CLIENT_COLUMNS}, extract(epoch FROM disabled_at)::bigint AS disabled_at, \
         extract(epoch FROM created_at)::bigint AS registered_at, \
         extract(epoch FROM updated_at)::bigint AS changed_at{extra} \
         FROM client {filter}"
    )
}

/// Reads a `client` row with its disabled, registered and changed times.
fn read_registered(row: &sqlx::postgres::PgRow) -> Result<Registered, StoreError> {
    let client = read_client(row)?;
    Ok(Registered {
        disabled_at: row.try_get("disabled_at")?,
        added_at: row.try_get("registered_at")?,
        changed_at: row.try_get("changed_at")?,
        by: RegisteredBy::of(&client),
        client,
    })
}

impl Store {
    /// Returns every registered client, disabled ones included, by id.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails and
    /// [`StoreError::Corrupt`] for a row the server never writes.
    pub async fn registered(&self) -> Result<Vec<Registered>, StoreError> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(select("", "ORDER BY client_id")))
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(read_registered).collect()
    }

    /// Returns every registered client as [`Store::registered`] does, each
    /// with how many live grants it holds.
    ///
    /// # Errors
    /// As [`Store::registered`].
    pub async fn listed(&self) -> Result<Vec<Listed>, StoreError> {
        let live = format!(
            ", (SELECT count(*) FROM authorization_grant g \
             WHERE g.client_id = client.client_id AND {HOLDS_LIVE_ACCESS}) AS live_grants"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(select(&live, "ORDER BY client_id")))
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| {
                Ok(Listed {
                    registered: read_registered(row)?,
                    live_grants: row.try_get("live_grants")?,
                })
            })
            .collect()
    }

    /// Returns the client registered as `client_id`, disabled or not.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails and
    /// [`StoreError::Corrupt`] for a row the server never writes.
    pub async fn registered_client(
        &self,
        client_id: &str,
    ) -> Result<Option<Registered>, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(select("", "WHERE client_id = $1")))
            .bind(client_id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(read_registered).transpose()
    }
}

impl Store {
    /// Returns whether the enabled client `client_id` holds the registration
    /// access token whose SHA-256 is `hash`.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails.
    pub async fn holds_registration_token(
        &self,
        client_id: &str,
        hash: &str,
    ) -> Result<bool, StoreError> {
        let held: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM client WHERE client_id = $1 AND registration_token_hash = $2 \
             AND disabled_at IS NULL",
        )
        .bind(client_id)
        .bind(hash)
        .fetch_optional(&self.pool)
        .await?;
        Ok(held.is_some())
    }
}

impl Transaction {
    /// Returns the client registered as `client_id`, its row locked until
    /// the transaction ends, so two changes of one client queue.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails and
    /// [`StoreError::Corrupt`] for a row the server never writes.
    pub async fn lock_client(&mut self, client_id: &str) -> Result<Option<Registered>, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(select(
            "",
            "WHERE client_id = $1 FOR UPDATE",
        )))
        .bind(client_id)
        .fetch_optional(&mut *self.tx)
        .await?;
        row.as_ref().map(read_registered).transpose()
    }

    /// Registers `client`; `false` when its id is registered already, and
    /// nothing is written then.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails, a launch URL
    /// another client registers included.
    pub async fn create_client(&mut self, client: &Client) -> Result<bool, StoreError> {
        let claimed = sqlx::query(
            "INSERT INTO client (client_id, client_name, token_endpoint_auth_method, registered_by) VALUES ($1, $1, 'none', $2) \
             ON CONFLICT (client_id) DO NOTHING",
        )
        .bind(&client.client_id)
        .bind(RegisteredBy::of(client).as_str())
        .execute(&mut *self.tx)
        .await?;
        if claimed.rows_affected() == 0 {
            return Ok(false);
        }
        write_client(&mut self.tx, client).await?;
        Ok(true)
    }

    /// Writes `client` over its row, which keeps its disabled time.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails, a launch URL
    /// another client registers included.
    pub async fn update_client(&mut self, client: &Client) -> Result<(), StoreError> {
        write_client(&mut self.tx, client).await
    }

    /// Replaces the registration access token of `client_id` with the one
    /// whose SHA-256 is `hash` (RFC 7592 §3).
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn set_registration_token(
        &mut self,
        client_id: &str,
        hash: &str,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE client SET registration_token_hash = $2 WHERE client_id = $1")
            .bind(client_id)
            .bind(hash)
            .execute(&mut *self.tx)
            .await?;
        Ok(())
    }

    /// Deletes `client_id` once [`Transaction::disable_client`] ended
    /// everything it held (RFC 7592 §2.3).
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn delete_client(&mut self, client_id: &str) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM client WHERE client_id = $1")
            .bind(client_id)
            .execute(&mut *self.tx)
            .await?;
        Ok(())
    }

    /// Replaces the secret hash of `client_id` with `hash`.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn set_secret(
        &mut self,
        client_id: &str,
        hash: &crate::clients::SecretHash,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE client SET secret_hash = $2, updated_at = now() WHERE client_id = $1")
            .bind(client_id)
            .bind(hash.phc())
            .execute(&mut *self.tx)
            .await?;
        Ok(())
    }

    /// Disables `client_id`: no request finds it again, every grant and
    /// access token it holds is revoked with its refresh tokens, and its
    /// codes, launches, pending requests and remembered consents are
    /// dropped: all that was stored before this took the client's row.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn disable_client(&mut self, client_id: &str) -> Result<Ended, StoreError> {
        sqlx::query(
            "UPDATE client SET disabled_at = now(), updated_at = now() \
             WHERE client_id = $1 AND disabled_at IS NULL",
        )
        .bind(client_id)
        .execute(&mut *self.tx)
        .await?;
        // NOTE: no specification governs this: our own design, the requests and then the codes
        // go first, so an approval stores its code before the codes are read, and a redemption
        // that holds one commits its grant before the grants are read.
        sqlx::query("DELETE FROM pending_authorization WHERE client_id = $1")
            .bind(client_id)
            .execute(&mut *self.tx)
            .await?;
        sqlx::query("DELETE FROM authorization_code WHERE client_id = $1 AND redeemed_at IS NULL")
            .bind(client_id)
            .execute(&mut *self.tx)
            .await?;
        // NOTE: PostgreSQL 18, SELECT, The Locking Clause: a refresh token held while its
        // provider is asked is passed over, so nobody waits for the provider; it ends with
        // its grant below.
        sqlx::query(
            "UPDATE refresh_token SET revoked_at = now() WHERE token_hash IN \
             (SELECT token_hash FROM refresh_token WHERE revoked_at IS NULL AND grant_id IN \
              (SELECT id FROM authorization_grant WHERE client_id = $1) FOR UPDATE SKIP LOCKED)",
        )
        .bind(client_id)
        .execute(&mut *self.tx)
        .await?;
        let access_tokens = sqlx::query(
            "UPDATE access_token SET revoked_at = now() WHERE client_id = $1 AND revoked_at IS NULL",
        )
        .bind(client_id)
        .execute(&mut *self.tx)
        .await?
        .rows_affected();
        let grants = sqlx::query(
            "UPDATE authorization_grant SET revoked_at = now(), upstream_login = NULL \
             WHERE client_id = $1 AND revoked_at IS NULL",
        )
        .bind(client_id)
        .execute(&mut *self.tx)
        .await?
        .rows_affected();
        for statement in [
            "DELETE FROM launch WHERE client_id = $1 AND used_at IS NULL",
            "DELETE FROM pushed_request WHERE client_id = $1",
        ] {
            sqlx::query(statement)
                .bind(client_id)
                .execute(&mut *self.tx)
                .await?;
        }
        let consents = sqlx::query("DELETE FROM consent WHERE client_id = $1")
            .bind(client_id)
            .execute(&mut *self.tx)
            .await?
            .rows_affected();
        Ok(Ended {
            grants,
            access_tokens,
            consents,
        })
    }

    /// Enables the disabled client `client_id`; `false` when it was not
    /// disabled.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn enable_client(&mut self, client_id: &str) -> Result<bool, StoreError> {
        let enabled = sqlx::query(
            "UPDATE client SET disabled_at = NULL, updated_at = now() \
             WHERE client_id = $1 AND disabled_at IS NOT NULL",
        )
        .bind(client_id)
        .execute(&mut *self.tx)
        .await?;
        Ok(enabled.rows_affected() == 1)
    }
}
