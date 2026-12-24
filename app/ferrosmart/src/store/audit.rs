// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! FerroSMART's own audit records (`docs/architecture.md` §13.2): written in
//! the transaction of the action they record, read back by subject and time,
//! and the outbox the ITI-20 FHIR Feed delivers from.

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

use serde_json::Value;
use sqlx::Row as _;

use crate::store::{Store, StoreError};

/// One audit record to store.
#[derive(Debug, Clone)]
pub struct AuditRow {
    /// When the action ended, as RFC 3339.
    pub recorded_at: String,
    /// What was recorded, such as `token` or `login`.
    pub kind: &'static str,
    /// The `AuditEvent.outcome` code.
    pub outcome: &'static str,
    /// The person the record names, by their pairwise subject.
    pub subject: Option<String>,
    /// The client the record names.
    pub client_id: Option<String>,
    /// The `AuditEvent` as FHIR JSON.
    pub document: String,
}

/// One stored record as an export writes it.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredRecord {
    /// Its sequence number, which orders the records as they were stored.
    pub seq: i64,
    /// When its action ended, as RFC 3339 in UTC.
    pub recorded_at: String,
    /// The `AuditEvent` as FHIR JSON, on one line.
    pub document: String,
}

impl std::fmt::Debug for StoredRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredRecord")
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

/// Which records a reader asks for, newest first.
#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    /// Only the records naming this person.
    pub subject: Option<String>,
    /// Only the records naming this client.
    pub client: Option<String>,
    /// Only the records of these events, a comma-separated list such as
    /// `token` or `token,grant-revoked`.
    pub event: Option<String>,
    /// Only the records with this `AuditEvent.outcome` code.
    pub outcome: Option<String>,
    /// Only the records after this one in the order read, for the next
    /// page.
    pub after: Option<AuditCursor>,
    /// Only the records from this instant on, as RFC 3339.
    pub since: Option<String>,
    /// Only the records before this instant, as RFC 3339.
    pub until: Option<String>,
    /// The most records returned.
    pub limit: i64,
}

impl AuditQuery {
    /// Returns each filter the query names, with its value, in the order
    /// a link writes them.
    pub fn filters(&self) -> impl Iterator<Item = (&'static str, &str)> {
        [
            ("subject", &self.subject),
            ("client", &self.client),
            ("event", &self.event),
            ("outcome", &self.outcome),
            ("since", &self.since),
            ("until", &self.until),
        ]
        .into_iter()
        .filter_map(|(name, value)| value.as_deref().map(|value| (name, value)))
    }
}

/// Where a page of records ends: the last record's time, in microseconds
/// since the epoch, and its sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditCursor {
    /// The record's time, in microseconds since the epoch.
    pub micros: i64,
    /// The record's sequence number.
    pub seq: i64,
}

impl std::fmt::Display for AuditCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.micros, self.seq)
    }
}

impl std::str::FromStr for AuditCursor {
    type Err = std::num::ParseIntError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (micros, seq) = text.split_once('.').unwrap_or((text, ""));
        Ok(Self {
            micros: micros.parse()?,
            seq: seq.parse()?,
        })
    }
}

/// One page of records, newest first, with where the next page starts.
#[derive(Debug, Clone)]
pub struct AuditPage {
    /// The records, each an `AuditEvent`.
    pub records: Vec<Value>,
    /// Where the next page starts, when more records match.
    pub next: Option<AuditCursor>,
}

impl Store {
    /// Stores `row` alone: for an action that writes nothing else.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn record_audit(&self, row: &AuditRow) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        insert(&mut tx, row).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Returns the records `query` asks for, newest first, each an
    /// `AuditEvent`.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn audit_records(&self, query: &AuditQuery) -> Result<Vec<Value>, StoreError> {
        Ok(self.audit_page(query).await?.records)
    }

    /// Returns the page of records `query` asks for, newest first, and
    /// where the next page starts.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn audit_page(&self, query: &AuditQuery) -> Result<AuditPage, StoreError> {
        let statement = format!(
            "SELECT r.document, r.seq, (extract(epoch FROM r.recorded_at) * 1000000)::bigint AS micros \
             FROM audit_record r {FILTER} \
               AND ($7::bigint IS NULL OR (r.recorded_at, r.seq) < \
                 ('epoch'::timestamptz + $7::bigint * interval '1 microsecond', $8::bigint)) \
             ORDER BY r.recorded_at DESC, r.seq DESC LIMIT $9"
        );
        let rows = filtered(statement, query)
            .bind(query.after.map(|cursor| cursor.micros))
            .bind(query.after.map(|cursor| cursor.seq))
            .bind(query.limit.saturating_add(1))
            .fetch_all(&self.pool)
            .await?;
        let mut records = Vec::with_capacity(rows.len());
        let mut last = None;
        let mut more = false;
        for (index, row) in rows.iter().enumerate() {
            if i64::try_from(index).is_ok_and(|index| index >= query.limit) {
                more = true;
                break;
            }
            records.push(row.try_get::<Value, _>("document")?);
            last = Some(AuditCursor {
                micros: row.try_get("micros")?,
                seq: row.try_get("seq")?,
            });
        }
        Ok(AuditPage {
            records,
            next: last.filter(|_| more),
        })
    }

    /// Returns the records stored after the one numbered `seq`, oldest
    /// first, at most `limit`.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn audit_after(&self, seq: i64, limit: i64) -> Result<Vec<StoredRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT seq, document::text AS document, \
             to_char(recorded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS recorded \
             FROM audit_record WHERE seq > $1 ORDER BY seq LIMIT $2",
        )
        .bind(seq)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(StoredRecord {
                    seq: row.try_get("seq")?,
                    recorded_at: row.try_get("recorded")?,
                    document: row.try_get("document")?,
                })
            })
            .collect()
    }

    /// Returns the oldest record the feed has not delivered nor seen
    /// refused, with how many wait.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn oldest_undelivered(&self) -> Result<(Option<(i64, Value)>, i64), StoreError> {
        let oldest = sqlx::query(
            "SELECT seq, document FROM audit_record \
             WHERE delivered_at IS NULL AND refused_at IS NULL ORDER BY seq LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await?
        .map(|row| Ok::<_, sqlx::Error>((row.try_get("seq")?, row.try_get("document")?)))
        .transpose()?;
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_record WHERE delivered_at IS NULL AND refused_at IS NULL",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok((oldest, waiting))
    }

    /// Stamps the record `seq` delivered.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn audit_delivered(&self, seq: i64) -> Result<(), StoreError> {
        sqlx::query("UPDATE audit_record SET delivered_at = now() WHERE seq = $1")
            .bind(seq)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Stamps the record `seq` refused by the repository, keeping it for an
    /// operator.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn audit_refused(&self, seq: i64) -> Result<(), StoreError> {
        sqlx::query("UPDATE audit_record SET refused_at = now() WHERE seq = $1")
            .bind(seq)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Returns how many records the repository refused.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn audit_refused_count(&self) -> Result<i64, StoreError> {
        Ok(
            sqlx::query_scalar("SELECT count(*) FROM audit_record WHERE refused_at IS NOT NULL")
                .fetch_one(&self.pool)
                .await?,
        )
    }
}

/// Inserts `row` in `tx`.
pub(crate) async fn insert(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    row: &AuditRow,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO audit_record (recorded_at, kind, outcome, subject, client_id, document) \
         VALUES ($1::timestamptz, $2, $3, $4, $5, $6::jsonb)",
    )
    .bind(&row.recorded_at)
    .bind(row.kind)
    .bind(row.outcome)
    .bind(row.subject.as_deref())
    .bind(row.client_id.as_deref())
    .bind(&row.document)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// One record as the admin API lists it.
#[derive(Debug, Clone)]
pub struct AuditEntry {
    /// The record's sequence number, its id.
    pub seq: i64,
    /// When the action ended, in seconds since the epoch.
    pub recorded_at: i64,
    /// What was recorded, such as `token` or `login`.
    pub kind: String,
    /// The `AuditEvent.outcome` code.
    pub outcome: String,
    /// The person the record names, by their pairwise subject.
    pub subject: Option<String>,
    /// The client the record names.
    pub client_id: Option<String>,
    /// The name the client is registered under, while it is registered.
    pub client_name: Option<String>,
    /// The details FerroSMART wrote into the record, each a name and its
    /// value, in the order written.
    pub details: Vec<(String, String)>,
}

/// One page of records by position, newest first, with how many match.
#[derive(Debug, Clone)]
pub struct AuditWindow {
    /// How many records match, on every page.
    pub total: i64,
    /// The records of the page.
    pub entries: Vec<AuditEntry>,
}

/// One record with its `AuditEvent` and where the feed took it.
#[derive(Debug, Clone)]
pub struct AuditRecord {
    /// The record.
    pub entry: AuditEntry,
    /// The `AuditEvent`.
    pub document: Value,
    /// When the Audit Record Repository took it, in seconds since the epoch.
    pub delivered_at: Option<i64>,
    /// When the Audit Record Repository refused it, in seconds since the
    /// epoch.
    pub refused_at: Option<i64>,
}

/// The columns of an [`AuditEntry`], over `audit_record r` joined to
/// `client c`.
const ENTRY_COLUMNS: &str = "r.seq, floor(extract(epoch FROM r.recorded_at))::bigint AS recorded_at, \
     r.kind, r.outcome, r.subject, r.client_id, c.client_name, \
     COALESCE((SELECT jsonb_agg(jsonb_build_array(d.v->>'type', d.v->>'valueString') \
     ORDER BY e.n, d.m) FROM jsonb_array_elements(r.document->'entity') WITH ORDINALITY AS e(v, n), \
     jsonb_array_elements(e.v->'detail') WITH ORDINALITY AS d(v, m) \
     WHERE d.v->>'type' IS NOT NULL AND d.v->>'valueString' IS NOT NULL), '[]'::jsonb) \
     AS details";

/// Reads the [`AuditEntry`] of `row`.
fn entry(row: &sqlx::postgres::PgRow) -> Result<AuditEntry, sqlx::Error> {
    Ok(AuditEntry {
        seq: row.try_get("seq")?,
        recorded_at: row.try_get("recorded_at")?,
        kind: row.try_get("kind")?,
        outcome: row.try_get("outcome")?,
        subject: row.try_get("subject")?,
        client_id: row.try_get("client_id")?,
        client_name: row.try_get("client_name")?,
        details: row
            .try_get::<sqlx::types::Json<Vec<(String, String)>>, _>("details")?
            .0,
    })
}

impl Store {
    /// Returns the records `query` asks for from position `offset` on,
    /// newest first, with how many match. The cursor of `query` is not
    /// read.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn audit_window(
        &self,
        query: &AuditQuery,
        offset: i64,
    ) -> Result<AuditWindow, StoreError> {
        let counted = format!("SELECT count(*) AS total FROM audit_record r {FILTER}");
        let listed = format!(
            "SELECT {ENTRY_COLUMNS} FROM audit_record r \
             LEFT JOIN client c ON c.client_id = r.client_id {FILTER} \
             ORDER BY r.recorded_at DESC, r.seq DESC LIMIT $7 OFFSET $8"
        );
        let (total, rows) = tokio::try_join!(
            filtered(counted, query).fetch_one(&self.pool),
            filtered(listed, query)
                .bind(query.limit)
                .bind(offset)
                .fetch_all(&self.pool),
        )?;
        let entries = rows.iter().map(entry).collect::<Result<_, _>>()?;
        Ok(AuditWindow {
            total: total.try_get("total")?,
            entries,
        })
    }

    /// Returns the record `seq` with its `AuditEvent`, or none.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn audit_record(&self, seq: i64) -> Result<Option<AuditRecord>, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ENTRY_COLUMNS}, r.document, \
             floor(extract(epoch FROM r.delivered_at))::bigint AS delivered_at, \
             floor(extract(epoch FROM r.refused_at))::bigint AS refused_at \
             FROM audit_record r LEFT JOIN client c ON c.client_id = r.client_id \
             WHERE r.seq = $1"
        )))
        .bind(seq)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(AuditRecord {
            entry: entry(&row)?,
            document: row.try_get("document")?,
            delivered_at: row.try_get("delivered_at")?,
            refused_at: row.try_get("refused_at")?,
        }))
    }
}

/// The filters of an [`AuditQuery`] over `audit_record r`, its parameters
/// `$1` to `$6` as [`filtered`] binds them.
const FILTER: &str = "WHERE ($1::text IS NULL OR r.subject = $1) \
     AND ($2::timestamptz IS NULL OR r.recorded_at >= $2::timestamptz) \
     AND ($3::timestamptz IS NULL OR r.recorded_at < $3::timestamptz) \
     AND ($4::text IS NULL OR r.client_id = $4) \
     AND ($5::text[] IS NULL OR r.kind = ANY($5::text[])) \
     AND ($6::text IS NULL OR r.outcome = $6)";

/// Returns `statement` with the filters of `query` bound as [`FILTER`]
/// reads them.
fn filtered(
    statement: String,
    query: &AuditQuery,
) -> sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments> {
    sqlx::query(sqlx::AssertSqlSafe(statement))
        .bind(query.subject.as_deref())
        .bind(query.since.as_deref())
        .bind(query.until.as_deref())
        .bind(query.client.as_deref())
        .bind(
            query
                .event
                .as_deref()
                .map(|events| events.split(',').collect::<Vec<_>>()),
        )
        .bind(query.outcome.as_deref())
}
