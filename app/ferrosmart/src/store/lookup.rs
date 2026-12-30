// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The lookups of a record number that opened no record, counted per person
//! (`docs/architecture.md` §13.6 item 16). No specification governs the
//! limit: our own design.

use std::time::Duration;

use super::{Store, StoreError};

/// The window the lookups of one person are counted over.
const WINDOW: Duration = Duration::from_hours(1);

/// How many of one person's lookups in an hour may open no record.
pub const MISSES: i64 = 10;

impl Store {
    /// Counts one lookup of `subject` before it is sent, and returns its id;
    /// none when they have no lookup left.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn begin_lookup(&self, subject: &str) -> Result<Option<i64>, StoreError> {
        let mut tx = self.pool.begin().await?;
        // Two lookups at once wait for each other, so neither misses the other's row.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('record_lookup:' || $1, 0))")
            .bind(subject)
            .execute(&mut *tx)
            .await?;
        let id = sqlx::query_scalar(
            "INSERT INTO record_lookup (subject) SELECT $1 WHERE \
             (SELECT count(*) FROM record_lookup WHERE subject = $1 \
              AND asked_at > now() - make_interval(secs => $2)) < $3 RETURNING id",
        )
        .bind(subject)
        .bind(WINDOW.as_secs_f64())
        .bind(MISSES)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Takes back the lookup `id`, which opened a record or got no answer.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn forget_lookup(&self, id: i64) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM record_lookup WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Deletes every lookup that no longer counts.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn sweep_lookups(&self) -> Result<(), StoreError> {
        sqlx::query(
            "DELETE FROM record_lookup WHERE asked_at <= now() - make_interval(secs => $1)",
        )
        .bind(WINDOW.as_secs_f64())
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
