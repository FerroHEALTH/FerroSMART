// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The grants, their refresh tokens and the upstream sessions an
//! `online_access` grant lives in (`docs/architecture.md` §13.9).
//!
//! A grant is what a person gave a client; every token issued under it
//! names it, so revoking the grant revokes them all in one transaction
//! (RFC 7009 §2.1). A refresh token is stored as its SHA-256.

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

use ferrohealth_smart::assurance::AssuranceLevel;
use serde_json::Value;
use sqlx::Row as _;

use crate::store::{Store, StoreError, Transaction};

/// How long a grant's refresh tokens may outlive the person's presence
/// (SMART App Launch 2.2.0, Scopes for requesting a refresh token).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// `offline_access`: refresh tokens last without the person.
    Offline,
    /// `online_access`: refresh tokens last while the person's upstream
    /// login does (`docs/architecture.md` §13.6 item 7).
    Online,
}

impl Access {
    /// Returns the access as the store writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Online => "online",
        }
    }
}

/// A grant to record.
#[derive(Debug, Clone, Copy)]
pub struct NewGrant<'a> {
    /// Its id, drawn at random.
    pub id: &'a str,
    /// The client it was given to.
    pub client_id: &'a str,
    /// The person's FerroSMART `sub`.
    pub subject: &'a str,
    /// The person's `fhirUser`, when granted.
    pub fhir_user: Option<&'a str>,
    /// The resource server its tokens are for.
    pub audience: &'a str,
    /// The scope granted.
    pub scope: &'a str,
    /// The launch context parameters of the token response, as one JSON
    /// object.
    pub context: &'a Value,
    /// When the person logged in, in seconds since the epoch.
    pub auth_time: Option<i64>,
    /// The refresh access granted, if any.
    pub access: Option<Access>,
    /// The upstream session of the login, which an `online_access` grant ends
    /// with.
    pub upstream_session: Option<&'a str>,
    /// What its consent rests on: `page`, `remembered`, `administrative` or
    /// `first-party`, which clearing a first-party mark revokes it by.
    pub basis: Option<&'a str>,
    /// The person's mapped roles, which every access token issued under
    /// the grant carries (RFC 9068 §2.2.3.1).
    pub roles: &'a [String],
    /// The eIDAS level the person's login reached.
    pub acr: Option<AssuranceLevel>,
    /// The `DPoP` key a public client's refresh tokens are bound to (RFC
    /// 9449 §5).
    pub dpop_jkt: Option<&'a str>,
    /// The standard claims the granted scope passes on, which the UserInfo
    /// Endpoint answers; none when `openid` is not granted.
    pub person_claims: Option<&'a crate::store::PersonClaims>,
    /// What the provider is asked again with at a refresh, sealed with the
    /// grant's refresh token.
    pub upstream_login: Option<&'a str>,
    /// The provider the person logged in at, by its name.
    pub upstream_provider: Option<&'a str>,
    /// Whether the patient of the launch is the person themselves.
    pub own_patient: bool,
    /// Whether the access rests on the record server's answer, asked again at
    /// every refresh (`docs/architecture.md` §13.6 item 16).
    pub asks_record: bool,
}

/// What introspection reads of a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRecord {
    /// Its id.
    pub id: String,
    /// The client it was given to.
    pub client_id: String,
    /// The person's FerroSMART `sub`.
    pub subject: String,
    /// The person's `fhirUser`, when granted.
    pub fhir_user: Option<String>,
    /// The resource server its tokens are for.
    pub audience: String,
    /// The scope granted.
    pub scope: String,
    /// The launch context parameters, one JSON object.
    pub context: Value,
    /// The refresh access granted, if any.
    pub access: Option<Access>,
    /// The person's mapped roles.
    pub roles: Vec<String>,
    /// When the person logged in, in seconds since the epoch.
    pub auth_time: Option<i64>,
    /// The eIDAS level their login reached.
    pub acr: Option<AssuranceLevel>,
    /// The `DPoP` key its refresh tokens are bound to (RFC 9449 §5).
    pub dpop_jkt: Option<String>,
    /// What the provider is asked again with, sealed with the live refresh
    /// token.
    pub upstream_login: Option<String>,
    /// The provider the person logged in at, by its name.
    pub upstream_provider: Option<String>,
    /// Whether the patient of the launch is the person themselves.
    pub own_patient: bool,
    /// Whether the access rests on the record server's answer, asked again at
    /// every refresh (`docs/architecture.md` §13.6 item 16).
    pub asks_record: bool,
    /// When the provider last named the person's roles, the login first, in
    /// seconds since the epoch.
    pub confirmed_at: i64,
}

impl GrantRecord {
    /// Returns whether the grant stands at `now` without asking about its
    /// person: they hold no role, or the provider named their roles within
    /// the last `lifetime` seconds.
    #[must_use]
    pub const fn stands_unasked(&self, lifetime: u64, now: i64) -> bool {
        self.roles.is_empty() || self.confirmed_at.saturating_add_unsigned(lifetime) > now
    }

    /// Returns when lasting access under the grant ends for want of an
    /// answer about the person's roles, `lifetime` seconds after they were
    /// last confirmed; none for a person with no role, or one the provider
    /// can be asked about.
    #[must_use]
    pub fn unasked_until(&self, lifetime: u64) -> Option<i64> {
        (!self.roles.is_empty() && self.upstream_login.is_none())
            .then(|| self.confirmed_at.saturating_add_unsigned(lifetime))
    }
}

/// The outcome of redeeming a refresh token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rotation {
    /// The token was live: it is used now, and its successor recorded.
    Rotated(Box<GrantRecord>),
    /// The token was live and is kept: its idle time starts again, and no
    /// successor is issued.
    Kept(Box<GrantRecord>),
    /// The token was rotated within [`REPEAT_WINDOW`] by the same client
    /// and its successor is still live: the request is a retry or a race,
    /// answered with the same successor, derived again with `salt`.
    Repeated {
        /// The grant the successor is under.
        grant: Box<GrantRecord>,
        /// The salt the successor was derived with.
        salt: String,
    },
    /// The token was rotated before: its grant is revoked now, with every
    /// token under it (RFC 9700 §4.14.2).
    Reused {
        /// The grant revoked.
        grant_id: String,
    },
    /// The token was issued to another client.
    OtherClient,
    /// The token is unknown, lapsed or revoked, or its grant or session
    /// ended.
    Invalid,
}

/// How long a rotated refresh token repeated by its client gets the same
/// successor.
///
/// Within it a repeat is a retry or a race, not a replay
/// (`docs/architecture.md` §13.6 item 11; no specification governs this: our
/// own design).
pub const REPEAT_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);

/// A refresh token's successor as the store records it.
#[derive(Debug, Clone, Copy)]
pub struct Successor<'a> {
    /// The successor's SHA-256.
    pub hash: &'a str,
    /// The salt it was derived from the presented token with.
    pub salt: &'a str,
}

/// When a refresh token issued now lapses unused, by the access of its
/// grant, in seconds since the epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdleUntil {
    /// For an `offline_access` grant.
    pub offline: i64,
    /// For an `online_access` grant.
    pub online: i64,
    /// How long, in seconds, a grant with roles lasts whose provider cannot
    /// be asked about them.
    pub role_lifetime: u64,
}

/// A recorded access token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessRecord {
    /// The client it was issued to.
    pub client_id: String,
    /// Its `sub`.
    pub subject: String,
    /// Its `aud`.
    pub audience: String,
    /// Its `scope`.
    pub scope: String,
    /// Its `iat`, in seconds since the epoch.
    pub issued_at: i64,
    /// Its `exp`, in seconds since the epoch.
    pub expires_at: i64,
    /// Whether it is unexpired and neither it nor its grant is revoked.
    pub active: bool,
    /// Whether the login it rests on is known and has not ended.
    pub signed_in: bool,
    /// The grant it was issued under; none for a client credentials token.
    pub grant: Option<GrantRecord>,
}

/// A recorded refresh token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshRecord {
    /// The grant it was issued under.
    pub grant: GrantRecord,
    /// When it lapses unused, in seconds since the epoch.
    pub expires_at: i64,
    /// Whether it can be redeemed now: unexpired, unused, neither it nor
    /// its grant revoked, and, for `online_access`, its session not ended.
    pub active: bool,
}

/// The grant columns a joined query reads, prefixed `g_`.
/// The condition under which the grant `g` still holds live access:
/// neither revoked nor without a live refresh or access token.
pub(crate) const HOLDS_LIVE_ACCESS: &str = "g.revoked_at IS NULL AND ( \
    EXISTS (SELECT 1 FROM refresh_token r WHERE r.grant_id = g.id \
      AND r.used_at IS NULL AND r.revoked_at IS NULL AND r.expires_at > now()) \
    OR EXISTS (SELECT 1 FROM access_token a WHERE a.grant_id = g.id \
      AND a.revoked_at IS NULL AND a.expires_at > now()))";

const GRANT_COLUMNS: &str = "g.id AS g_id, g.client_id AS g_client_id, g.subject AS g_subject, \
    g.fhir_user AS g_fhir_user, g.audience AS g_audience, g.scope AS g_scope, g.context AS g_context, \
    g.access AS g_access, g.roles AS g_roles, g.auth_time AS g_auth_time, g.acr AS g_acr, \
    g.dpop_jkt AS g_dpop_jkt, g.upstream_login AS g_upstream_login, \
    g.upstream_provider AS g_upstream_provider, g.own_patient AS g_own_patient, g.asks_record AS g_asks_record, \
    floor(extract(epoch FROM g.confirmed_at))::bigint AS g_confirmed";

/// Inserts the grant `grant` through `executor`, a pool or a transaction.
pub(super) async fn insert_grant<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    grant: &NewGrant<'_>,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO authorization_grant (id, client_id, subject, fhir_user, audience, scope, \
         context, auth_time, access, upstream_session, roles, basis, acr, dpop_jkt, person_claims, \
         upstream_login, upstream_provider, own_patient, asks_record) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, \
         $19)",
    )
    .bind(grant.id)
    .bind(grant.client_id)
    .bind(grant.subject)
    .bind(grant.fhir_user)
    .bind(grant.audience)
    .bind(grant.scope)
    .bind(grant.context)
    .bind(grant.auth_time)
    .bind(grant.access.map(Access::as_str))
    .bind(grant.upstream_session)
    .bind(grant.roles)
    .bind(grant.basis)
    .bind(grant.acr.map(AssuranceLevel::as_str))
    .bind(grant.dpop_jkt)
    .bind(grant.person_claims.map(sqlx::types::Json))
    .bind(grant.upstream_login)
    .bind(grant.upstream_provider)
    .bind(grant.own_patient)
    .bind(grant.asks_record)
    .execute(executor)
    .await?;
    Ok(())
}

/// Inserts the refresh token whose SHA-256 is `hash` under the grant
/// `grant_id` through `executor`, lapsing unused at `expires_at`.
pub(super) async fn insert_refresh<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    hash: &str,
    grant_id: &str,
    expires_at: i64,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO refresh_token (token_hash, grant_id, expires_at) \
         VALUES ($1, $2, to_timestamp($3))",
    )
    .bind(hash)
    .bind(grant_id)
    .bind(expires_at)
    .execute(executor)
    .await?;
    Ok(())
}

impl Store {
    /// Records the grant `grant`.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn create_grant(&self, grant: &NewGrant<'_>) -> Result<(), StoreError> {
        insert_grant(&self.pool, grant).await
    }

    /// Records the refresh token whose SHA-256 is `hash` under the grant
    /// `grant_id`, lapsing unused at `expires_at` (seconds since the epoch).
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn issue_refresh(
        &self,
        hash: &str,
        grant_id: &str,
        expires_at: i64,
    ) -> Result<(), StoreError> {
        insert_refresh(&self.pool, hash, grant_id, expires_at).await
    }

    /// Returns the standard claims the grant `grant_id` keeps for the
    /// UserInfo Endpoint, empty when it keeps none.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails.
    pub async fn person_claims(
        &self,
        grant_id: &str,
    ) -> Result<crate::store::PersonClaims, StoreError> {
        let claims: Option<Option<sqlx::types::Json<crate::store::PersonClaims>>> =
            sqlx::query_scalar("SELECT person_claims FROM authorization_grant WHERE id = $1")
                .bind(grant_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(claims.flatten().map_or_default(|claims| claims.0))
    }

    /// Returns the grants of `subject` that still hold live access, newest
    /// first: neither revoked nor without a live refresh or access token.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails and
    /// [`StoreError::Corrupt`] for a row the server never writes.
    pub async fn live_grant_records(&self, subject: &str) -> Result<Vec<GrantRecord>, StoreError> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {GRANT_COLUMNS} FROM authorization_grant g \
             WHERE g.subject = $1 AND {HOLDS_LIVE_ACCESS} ORDER BY g.created_at DESC, g.id"
        )))
        .bind(subject)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(read_grant).collect()
    }

    /// Returns the access token `jti`, with its grant.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails and
    /// [`StoreError::Corrupt`] for a row the server never writes.
    pub async fn access_token(&self, jti: &str) -> Result<Option<AccessRecord>, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT t.client_id, t.subject, t.audience, t.scope, \
             extract(epoch FROM t.issued_at)::bigint AS issued, \
             extract(epoch FROM t.expires_at)::bigint AS expires, \
             (t.revoked_at IS NULL AND t.expires_at > now() AND g.revoked_at IS NULL) AS active, \
             (s.id IS NOT NULL AND s.ended_at IS NULL) AS signed_in, \
             {GRANT_COLUMNS} \
             FROM access_token t LEFT JOIN authorization_grant g ON g.id = t.grant_id \
             LEFT JOIN upstream_session s ON s.id = g.upstream_session \
             WHERE t.jti = $1"
        )))
        .bind(jti)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let grant = match row.try_get::<Option<String>, _>("g_id")? {
            Some(_) => Some(read_grant(&row)?),
            None => None,
        };
        Ok(Some(AccessRecord {
            client_id: row.try_get("client_id")?,
            subject: row.try_get("subject")?,
            audience: row.try_get("audience")?,
            scope: row.try_get("scope")?,
            issued_at: row.try_get("issued")?,
            expires_at: row.try_get("expires")?,
            active: row.try_get("active")?,
            signed_in: row.try_get("signed_in")?,
            grant,
        }))
    }

    /// Returns the refresh token whose SHA-256 is `hash`, with its grant.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails and
    /// [`StoreError::Corrupt`] for a row the server never writes.
    pub async fn refresh_token(&self, hash: &str) -> Result<Option<RefreshRecord>, StoreError> {
        let row = with_grant(&self.pool, hash).await?;
        row.map(|row| {
            Ok(RefreshRecord {
                grant: read_grant(&row)?,
                expires_at: row.try_get("expires")?,
                active: row.try_get("active")?,
            })
        })
        .transpose()
    }

    /// Holds the refresh token whose SHA-256 is `hash` against every other
    /// use of it; none unless it is live.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails and
    /// [`StoreError::Corrupt`] for a row the server never writes.
    pub async fn hold_refresh(&self, hash: &str) -> Result<Option<Held>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let Some(row) = locked(&mut tx, hash).await? else {
            return Ok(None);
        };
        if !row.try_get::<bool, _>("active")? {
            return Ok(None);
        }
        let grant = read_grant(&row)?;
        Ok(Some(Held { tx, grant }))
    }

    /// Records the upstream login `session` of the person `subject` at the
    /// provider `issuer`, with the provider's session id `sid` when its ID
    /// Token carried one.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn begin_session(
        &self,
        session: &str,
        issuer: &str,
        subject: &str,
        sid: Option<&str>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO upstream_session (id, issuer, subject, sid) VALUES ($1, $2, $3, $4)",
        )
        .bind(session)
        .bind(issuer)
        .bind(subject)
        .bind(sid)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

/// The condition under which the refresh token `r` of grant `g`, in the
/// session `s`, can be redeemed.
const LIVE_REFRESH: &str = "r.revoked_at IS NULL AND r.used_at IS NULL AND r.expires_at > now() \
    AND g.revoked_at IS NULL \
    AND (g.access = 'offline' OR (g.access = 'online' AND s.id IS NOT NULL AND s.ended_at IS NULL))";

/// The condition under which the used refresh token `r` of grant `g`, in
/// the session `s`, is answered as a repeat: used less than `$2` seconds
/// ago, and its successor neither used nor revoked nor lapsed, in a grant
/// still live.
const REPEATABLE: &str = "r.used_at > now() - make_interval(secs => $2) \
    AND EXISTS (SELECT 1 FROM refresh_token n WHERE n.predecessor = r.token_hash \
    AND n.revoked_at IS NULL AND n.used_at IS NULL AND n.expires_at > now()) \
    AND g.revoked_at IS NULL \
    AND (g.access = 'offline' OR (g.access = 'online' AND s.id IS NOT NULL AND s.ended_at IS NULL))";

/// Reads the `g_` columns of a joined row.
fn read_grant(row: &sqlx::postgres::PgRow) -> Result<GrantRecord, StoreError> {
    let id: String = row.try_get("g_id")?;
    let context: Value = row.try_get("g_context")?;
    if !context.is_object() {
        return Err(StoreError::Corrupt { client_id: id });
    }
    let access = match row.try_get::<Option<String>, _>("g_access")?.as_deref() {
        Some("offline") => Some(Access::Offline),
        Some("online") => Some(Access::Online),
        None => None,
        Some(_) => return Err(StoreError::Corrupt { client_id: id }),
    };
    Ok(GrantRecord {
        access,
        client_id: row.try_get("g_client_id")?,
        subject: row.try_get("g_subject")?,
        fhir_user: row.try_get("g_fhir_user")?,
        audience: row.try_get("g_audience")?,
        scope: row.try_get("g_scope")?,
        context,
        roles: row.try_get("g_roles")?,
        auth_time: row.try_get("g_auth_time")?,
        acr: crate::store::read_level(row, "g_acr", &|| StoreError::Corrupt {
            client_id: id.clone(),
        })?,
        dpop_jkt: row.try_get("g_dpop_jkt")?,
        upstream_login: row.try_get("g_upstream_login")?,
        upstream_provider: row.try_get("g_upstream_provider")?,
        own_patient: row.try_get("g_own_patient")?,
        asks_record: row.try_get("g_asks_record")?,
        confirmed_at: row.try_get("g_confirmed")?,
        id,
    })
}

/// Revokes the refresh tokens of the grant `grant_id` inside `tx`.
pub(super) async fn revoke_refresh(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    grant_id: &str,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE refresh_token SET revoked_at = now() WHERE grant_id = $1 AND revoked_at IS NULL",
    )
    .bind(grant_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Reads the refresh token whose SHA-256 is `hash` through `executor`, joined
/// with its grant, as `expires`, `used`, `active` and the grant's columns.
async fn with_grant<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    hash: &str,
) -> Result<Option<sqlx::postgres::PgRow>, StoreError> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT extract(epoch FROM r.expires_at)::bigint AS expires, \
         r.used_at IS NOT NULL AS used, ({LIVE_REFRESH}) AS active, {GRANT_COLUMNS} \
         FROM refresh_token r JOIN authorization_grant g ON g.id = r.grant_id \
         LEFT JOIN upstream_session s ON s.id = g.upstream_session \
         WHERE r.token_hash = $1"
    )))
    .bind(hash)
    .fetch_optional(executor)
    .await?;
    Ok(row)
}

/// Locks the refresh token whose SHA-256 is `hash` in `tx`, and returns its
/// row as [`with_grant`] reads it.
async fn locked(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    hash: &str,
) -> Result<Option<sqlx::postgres::PgRow>, StoreError> {
    // NOTE: PostgreSQL 18, 13.2.1 Read Committed: a statement that waited for the lock
    // reads the grant as it was before, so the grant is read by the next one.
    sqlx::query("SELECT 1 FROM refresh_token WHERE token_hash = $1 FOR UPDATE")
        .bind(hash)
        .fetch_optional(&mut **tx)
        .await?;
    with_grant(&mut **tx, hash).await
}

/// A live refresh token held against every other use of it, while the
/// provider is asked about its person.
#[derive(Debug)]
pub struct Held {
    /// The transaction that holds the token's row.
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
    /// The grant the token is under.
    pub grant: GrantRecord,
}

impl Held {
    /// Records `upstream_login`, what the provider is asked with next,
    /// sealed, while the grant is live, and lets the token go.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn keep(mut self, upstream_login: &str) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE authorization_grant SET upstream_login = $2 \
             WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(&self.grant.id)
        .bind(upstream_login)
        .execute(&mut *self.tx)
        .await?;
        self.tx.commit().await?;
        Ok(())
    }
}

/// Revokes the grant `grant_id` with every token under it inside `tx`, and
/// returns whether the grant was live.
///
/// The refresh tokens go first and the grant last, the order a refresh
/// takes their locks in, so it waits for a refresh under way and then ends
/// what that one left.
pub(super) async fn revoke_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    grant_id: &str,
) -> Result<bool, StoreError> {
    revoke_refresh(tx, grant_id).await?;
    sqlx::query(
        "UPDATE access_token SET revoked_at = now() WHERE grant_id = $1 AND revoked_at IS NULL",
    )
    .bind(grant_id)
    .execute(&mut **tx)
    .await?;
    let revoked = sqlx::query(
        "UPDATE authorization_grant SET revoked_at = now(), upstream_login = NULL \
         WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(grant_id)
    .execute(&mut **tx)
    .await?;
    Ok(revoked.rows_affected() == 1)
}

impl Transaction {
    /// Ends the live upstream sessions of the provider `issuer` that a
    /// Logout Token names: the one whose `sid` is `sid`, or with no `sid`
    /// every session of the person `subject` there (OpenID Connect
    /// Back-Channel Logout 1.0 §2.4, §2.7). It drops the unanswered
    /// requests and the unredeemed codes of them, revokes the `online_access` grants in them with every
    /// token under them, and returns the ids of the sessions that ended.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails; nothing is
    /// changed then.
    pub async fn log_out(
        &mut self,
        issuer: &str,
        subject: Option<&str>,
        sid: Option<&str>,
    ) -> Result<Vec<String>, StoreError> {
        // NOTE: no specification governs this: our own design, the rows are locked by their
        // id, the order of every logout; a redemption's key share is let through.
        let ended: Vec<String> = sqlx::query_scalar(
            "WITH held AS (SELECT id FROM upstream_session WHERE issuer = $1 AND ended_at IS NULL \
             AND (($3::text IS NOT NULL AND sid = $3) OR ($3::text IS NULL AND subject = $2)) \
             ORDER BY id FOR NO KEY UPDATE) \
             UPDATE upstream_session SET ended_at = now() \
             WHERE id IN (SELECT id FROM held) RETURNING id",
        )
        .bind(issuer)
        .bind(subject)
        .bind(sid)
        .fetch_all(&mut *self.tx)
        .await?;
        // NOTE: no specification governs this: our own design, these go first, so a
        // redemption that holds a code commits its grant before the grants are read.
        sqlx::query("DELETE FROM pending_authorization WHERE upstream_session = ANY($1)")
            .bind(&ended)
            .execute(&mut *self.tx)
            .await?;
        sqlx::query(
            "DELETE FROM authorization_code WHERE redeemed_at IS NULL AND upstream_session = ANY($1)",
        )
        .bind(&ended)
        .execute(&mut *self.tx)
        .await?;
        let grants: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM authorization_grant WHERE access = 'online' AND revoked_at IS NULL \
             AND upstream_session = ANY($1)",
        )
        .bind(&ended)
        .fetch_all(&mut *self.tx)
        .await?;
        for grant in &grants {
            revoke_in(&mut self.tx, grant).await?;
        }
        Ok(ended)
    }

    /// Redeems the refresh token whose SHA-256 is `hash` for `client_id`,
    /// in one transaction that holds the token's row: a live token is
    /// marked used and its successor recorded under the same grant with the
    /// salt it was derived with, lapsing as `idle` says, or with no
    /// `successor` kept, lapsing as `idle` says from now; a token used within
    /// [`REPEAT_WINDOW`] whose successor is still live is a repeat; any
    /// other token used before revokes its grant (RFC 9700 §4.14.2; OAuth
    /// 2.1 draft §4.3.1).
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails; nothing is
    /// changed then, and [`StoreError::Corrupt`] for a row the server never
    /// writes.
    pub async fn rotate(
        &mut self,
        hash: &str,
        client_id: &str,
        successor: Option<Successor<'_>>,
        idle: IdleUntil,
    ) -> Result<Rotation, StoreError> {
        let Some(row) = locked(&mut self.tx, hash).await? else {
            return Ok(Rotation::Invalid);
        };
        let grant = read_grant(&row)?;
        if grant.client_id != client_id {
            return Ok(Rotation::OtherClient);
        }
        if row.try_get::<bool, _>("used")? {
            if let Some(salt) = self.repeatable(hash).await? {
                return Ok(Rotation::Repeated {
                    grant: Box::new(grant),
                    salt,
                });
            }
            revoke_in(&mut self.tx, &grant.id).await?;
            return Ok(Rotation::Reused { grant_id: grant.id });
        }
        let expires_at = match grant.access {
            Some(Access::Offline) => idle.offline,
            Some(Access::Online) => idle.online,
            None => return Ok(Rotation::Invalid),
        };
        let expires_at = grant
            .unasked_until(idle.role_lifetime)
            .map_or(expires_at, |until| expires_at.min(until));
        if !row.try_get::<bool, _>("active")? {
            return Ok(Rotation::Invalid);
        }
        let Some(successor) = successor else {
            sqlx::query(
                "UPDATE refresh_token SET expires_at = to_timestamp($2) WHERE token_hash = $1",
            )
            .bind(hash)
            .bind(expires_at)
            .execute(&mut *self.tx)
            .await?;
            return Ok(Rotation::Kept(Box::new(grant)));
        };
        sqlx::query(
            "UPDATE refresh_token SET used_at = now(), successor_salt = $2 WHERE token_hash = $1",
        )
        .bind(hash)
        .bind(successor.salt)
        .execute(&mut *self.tx)
        .await?;
        sqlx::query(
            "INSERT INTO refresh_token (token_hash, grant_id, predecessor, expires_at) \
             VALUES ($1, $2, $3, to_timestamp($4))",
        )
        .bind(successor.hash)
        .bind(&grant.id)
        .bind(hash)
        .bind(expires_at)
        .execute(&mut *self.tx)
        .await?;
        Ok(Rotation::Rotated(Box::new(grant)))
    }

    /// Records what the grant `grant_id` holds once its person was asked
    /// about again, while it is live: `roles`, `scope`, and what the provider is asked with next,
    /// sealed; `confirmed` when the provider named the roles.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn hold(
        &mut self,
        grant_id: &str,
        roles: &[String],
        scope: &str,
        upstream_login: Option<&str>,
        confirmed: bool,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE authorization_grant SET roles = $2, scope = $3, upstream_login = $4, \
             confirmed_at = CASE WHEN $5 THEN now() ELSE confirmed_at END \
             WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(grant_id)
        .bind(roles)
        .bind(scope)
        .bind(upstream_login)
        .bind(confirmed)
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Returns the successor salt of the used refresh token whose SHA-256 is
    /// `hash` when [`REPEATABLE`] holds for it.
    ///
    /// It runs after [`Self::rotate`] holds the token's row, as a statement
    /// of its own: a statement that waited for the lock sees under READ
    /// COMMITTED only what was committed when it began, so the successor a
    /// racing rotation just committed is read by a new statement alone
    /// (PostgreSQL 18, 13.2.1 Read Committed Isolation Level).
    async fn repeatable(&mut self, hash: &str) -> Result<Option<String>, StoreError> {
        let salt = sqlx::query_scalar::<_, Option<String>>(sqlx::AssertSqlSafe(format!(
            "SELECT r.successor_salt \
             FROM refresh_token r JOIN authorization_grant g ON g.id = r.grant_id \
             LEFT JOIN upstream_session s ON s.id = g.upstream_session \
             WHERE r.token_hash = $1 AND ({REPEATABLE})"
        )))
        .bind(hash)
        .bind(REPEAT_WINDOW.as_secs_f64())
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(salt.flatten())
    }
    /// Revokes the grant `grant_id` with every refresh and access token
    /// issued under it, in one transaction, and returns whether the grant
    /// was live.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails; nothing is
    /// changed then.
    pub async fn revoke_grant(&mut self, grant_id: &str) -> Result<bool, StoreError> {
        let revoked = revoke_in(&mut self.tx, grant_id).await?;
        Ok(revoked)
    }
    /// Ends the upstream session `session`, and returns whether it was
    /// live; the `online_access` grants in it refresh no more.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn end_session(&mut self, session: &str) -> Result<bool, StoreError> {
        let ended = sqlx::query(
            "UPDATE upstream_session SET ended_at = now() WHERE id = $1 AND ended_at IS NULL",
        )
        .bind(session)
        .execute(&mut *self.tx)
        .await?;
        Ok(ended.rows_affected() == 1)
    }
    /// Revokes the access token `jti` alone, and returns whether it was
    /// unrevoked.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn revoke_access_token(&mut self, jti: &str) -> Result<bool, StoreError> {
        let revoked = sqlx::query(
            "UPDATE access_token SET revoked_at = now() WHERE jti = $1 AND revoked_at IS NULL",
        )
        .bind(jti)
        .execute(&mut *self.tx)
        .await?;
        Ok(revoked.rows_affected() == 1)
    }
}
