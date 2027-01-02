// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! What was issued on a client's first-party mark (`docs/architecture.md`
//! §13.6 item 6).

use crate::store::{StoreError, Transaction};

impl Transaction {
    /// Returns whether the client of the request `id` is first-party, and
    /// keeps it so until the transaction ends; `None` for a request that is
    /// gone or names no client.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails.
    pub async fn hold_first_party(&mut self, id: &str) -> Result<Option<bool>, StoreError> {
        // NOTE: PostgreSQL 18, 13.3.2 Row-Level Locks: the shared lock waits for a change of
        // the client and reads what it left, and a clearing that comes later finds the code.
        let marked = sqlx::query_scalar(
            "SELECT first_party FROM client WHERE client_id = \
             (SELECT client_id FROM pending_authorization WHERE id = $1) FOR SHARE",
        )
        .bind(id)
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(marked)
    }

    /// Revokes every grant of `client_id` issued with no page on its
    /// first-party mark, with its access and refresh tokens, and drops its
    /// unredeemed codes of that basis: all that was stored before this
    /// transaction took the client's row ([`Self::lock_client`]). Returns the
    /// grants revoked.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn revoke_first_party(&mut self, client_id: &str) -> Result<u64, StoreError> {
        for statement in [
            "DELETE FROM authorization_code \
             WHERE client_id = $1 AND basis = 'first-party' AND redeemed_at IS NULL",
            // NOTE: PostgreSQL 18, SELECT, The Locking Clause: as a disabling, this passes a
            // token held at its provider over; it ends with its grant below.
            "UPDATE refresh_token SET revoked_at = now() WHERE token_hash IN \
             (SELECT token_hash FROM refresh_token WHERE revoked_at IS NULL AND grant_id IN \
              (SELECT id FROM authorization_grant WHERE client_id = $1 \
               AND basis = 'first-party') FOR UPDATE SKIP LOCKED)",
            "UPDATE access_token SET revoked_at = now() WHERE revoked_at IS NULL AND grant_id IN \
             (SELECT id FROM authorization_grant WHERE client_id = $1 AND basis = 'first-party')",
        ] {
            sqlx::query(statement)
                .bind(client_id)
                .execute(&mut *self.tx)
                .await?;
        }
        let revoked = sqlx::query(
            "UPDATE authorization_grant SET revoked_at = now(), upstream_login = NULL \
             WHERE client_id = $1 AND basis = 'first-party' AND revoked_at IS NULL",
        )
        .bind(client_id)
        .execute(&mut *self.tx)
        .await?;
        Ok(revoked.rows_affected())
    }
}
