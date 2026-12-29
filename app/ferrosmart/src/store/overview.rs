// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! What the operator console's overview counts, read from the store.
//!
//! The clients, the live grants, the sign-ins, token requests and EHR
//! launches the audit records hold, and the tokens issued per hour
//! (`docs/architecture.md` §13.27). No specification governs the counts:
//! our own design.

use sqlx::Row as _;

use crate::store::grant::HOLDS_LIVE_ACCESS;
use crate::store::{Store, StoreError};

/// How many hours [`Overview::issued_per_hour`] covers: thirty days.
pub const ISSUED_HOURS: usize = 720;

/// A count over the last 24 hours, beside the same 24 hours a week before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Window {
    /// The last 24 hours.
    pub last_24h: i64,
    /// The 24 hours that ended seven days ago.
    pub week_before: i64,
}

/// The counts of the overview.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Overview {
    /// Every registered client, disabled ones included.
    pub clients: i64,
    /// The disabled clients among them.
    pub disabled_clients: i64,
    /// The people who hold a live grant, each once.
    pub people: i64,
    /// The grants that hold live access.
    pub live_grants: i64,
    /// The live grants whose refresh tokens are issued with
    /// `offline_access`, which outlast the person's sign-out.
    pub offline_grants: i64,
    /// The logins at an upstream provider that succeeded.
    pub sign_ins: Window,
    /// The token requests answered with a token.
    pub tokens: Window,
    /// The token requests refused.
    pub refused: Window,
    /// The refreshes whose access stood though the identity provider gave no
    /// answer.
    pub unanswered: Window,
    /// The EHR launches registered in the last 24 hours.
    pub launches_24h: i64,
    /// The start of the first hour of [`Overview::issued_per_hour`], in
    /// seconds since the epoch.
    pub issued_from: i64,
    /// The tokens issued in each hour, oldest first, [`ISSUED_HOURS`] of
    /// them; the last is the hour now running.
    pub issued_per_hour: Vec<i64>,
}

impl Store {
    /// Returns the counts of the overview as the store holds them now.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn overview(&self) -> Result<Overview, StoreError> {
        // NOTE: PostgreSQL 18 §9.9.5: now() is the start of the transaction, so every
        // window below ends at one instant.
        let mut tx = self.pool.begin().await?;
        let clients = sqlx::query(
            "SELECT count(*) AS clients, \
             count(*) FILTER (WHERE disabled_at IS NOT NULL) AS disabled FROM client",
        )
        .fetch_one(&mut *tx)
        .await?;
        let grants = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) AS live, count(*) FILTER (WHERE g.access = 'offline') AS offline, \
             count(DISTINCT g.subject) AS people FROM authorization_grant g \
             WHERE {HOLDS_LIVE_ACCESS}"
        )))
        .fetch_one(&mut *tx)
        .await?;
        // NOTE: our own design, a token record's outcome `0` is BALP's success and
        // every other outcome a refusal (BALP 1.1.4 `IHE.IUA.71`).
        let records = sqlx::query(
            "SELECT \
             count(*) FILTER (WHERE kind = 'login' AND outcome = '0' AND recorded_at >= now() - interval '1 day') AS sign_ins, \
             count(*) FILTER (WHERE kind = 'login' AND outcome = '0' AND recorded_at < now() - interval '7 days') AS sign_ins_before, \
             count(*) FILTER (WHERE kind = 'token' AND outcome = '0' AND recorded_at >= now() - interval '1 day') AS tokens, \
             count(*) FILTER (WHERE kind = 'token' AND outcome = '0' AND recorded_at < now() - interval '7 days') AS tokens_before, \
             count(*) FILTER (WHERE kind = 'token' AND outcome <> '0' AND recorded_at >= now() - interval '1 day') AS refused, \
             count(*) FILTER (WHERE kind = 'token' AND outcome <> '0' AND recorded_at < now() - interval '7 days') AS refused_before, \
             count(*) FILTER (WHERE kind = 'refresh-unanswered' AND recorded_at >= now() - interval '1 day') AS unanswered, \
             count(*) FILTER (WHERE kind = 'refresh-unanswered' AND recorded_at < now() - interval '7 days') AS unanswered_before, \
             count(*) FILTER (WHERE kind = 'launch-registered' AND recorded_at >= now() - interval '1 day') AS launches \
             FROM audit_record \
             WHERE (recorded_at >= now() - interval '1 day' AND recorded_at <= now()) \
                OR (recorded_at >= now() - interval '8 days' AND recorded_at < now() - interval '7 days')",
        )
        .fetch_one(&mut *tx)
        .await?;
        let first: i64 = sqlx::query_scalar(
            "SELECT (extract(epoch FROM date_trunc('hour', now()) - interval '719 hours'))::bigint",
        )
        .fetch_one(&mut *tx)
        .await?;
        let hours = sqlx::query(
            "SELECT ((extract(epoch FROM date_trunc('hour', recorded_at))::bigint - $1::bigint) / 3600) AS hour, \
             count(*) AS n FROM audit_record \
             WHERE kind = 'token' AND outcome = '0' \
               AND recorded_at >= to_timestamp($1::bigint) AND recorded_at <= now() \
             GROUP BY 1",
        )
        .bind(first)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut issued_per_hour = vec![0; ISSUED_HOURS];
        for row in &hours {
            let hour: i64 = row.try_get("hour")?;
            // NOTE: our own design, every hour selected lies in the span, so none is lost.
            if let Some(slot) = usize::try_from(hour)
                .ok()
                .and_then(|hour| issued_per_hour.get_mut(hour))
            {
                *slot = row.try_get("n")?;
            }
        }
        Ok(Overview {
            clients: clients.try_get("clients")?,
            disabled_clients: clients.try_get("disabled")?,
            people: grants.try_get("people")?,
            live_grants: grants.try_get("live")?,
            offline_grants: grants.try_get("offline")?,
            sign_ins: Window {
                last_24h: records.try_get("sign_ins")?,
                week_before: records.try_get("sign_ins_before")?,
            },
            tokens: Window {
                last_24h: records.try_get("tokens")?,
                week_before: records.try_get("tokens_before")?,
            },
            refused: Window {
                last_24h: records.try_get("refused")?,
                week_before: records.try_get("refused_before")?,
            },
            unanswered: Window {
                last_24h: records.try_get("unanswered")?,
                week_before: records.try_get("unanswered_before")?,
            },
            launches_24h: records.try_get("launches")?,
            issued_from: first,
            issued_per_hour,
        })
    }
}
