// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! How the scopes and roles of the configuration are used, as the operator
//! console's Scopes and Roles pages count it (`docs/architecture.md`
//! §13.27).
//!
//! Counts alone: no subject, token or claim is read out. No specification
//! governs the reads: our own design.

use std::collections::BTreeMap;

use sqlx::Row as _;

use crate::store::grant::HOLDS_LIVE_ACCESS;
use crate::store::{Store, StoreError};

impl Store {
    /// Returns how many grants that hold live access hold each scope, by
    /// the scope as granted.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn grants_by_scope(&self) -> Result<BTreeMap<String, i64>, StoreError> {
        let counted = format!(
            "SELECT s.scope, count(*) AS grants FROM authorization_grant g, \
             unnest(string_to_array(g.scope, ' ')) AS s(scope) \
             WHERE s.scope <> '' AND {HOLDS_LIVE_ACCESS} GROUP BY s.scope"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(counted))
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| Ok((row.try_get("scope")?, row.try_get("grants")?)))
            .collect()
    }

    /// Returns how many people's newest grant carries each role.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn people_by_role(&self) -> Result<BTreeMap<String, i64>, StoreError> {
        let rows = sqlx::query(
            "SELECT r.role, count(*) AS people FROM ( \
               SELECT DISTINCT ON (subject) roles FROM authorization_grant \
               ORDER BY subject, created_at DESC) n, unnest(n.roles) AS r(role) \
             GROUP BY r.role",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| Ok((row.try_get("role")?, row.try_get("people")?)))
            .collect()
    }
}
