// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The people, grants, tokens and upstream sessions across every person,
//! a page at a time by position, as the operator console lists them
//! (`docs/architecture.md` §13.27).
//!
//! A person is their FerroSMART subject: the subject of a grant or a
//! remembered consent. An upstream session names its person through the
//! grants made in it, never by the provider's own subject. No token, hash
//! or claim beyond these is read. No specification governs the reads: our
//! own design.

use sqlx::Row as _;
use sqlx::postgres::PgRow;

use crate::store::grant::HOLDS_LIVE_ACCESS;
use crate::store::{Store, StoreError};

/// One page by position, with how many rows match on every page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window<T> {
    /// How many rows match.
    pub total: i64,
    /// The rows of the page.
    pub rows: Vec<T>,
}

/// A page's size and its position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page {
    /// The most rows returned.
    pub limit: i64,
    /// How many rows come before the page.
    pub offset: i64,
}

/// A person FerroSMART knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// Their FerroSMART subject.
    pub subject: String,
    /// The issuer of the provider they last logged in at for a grant.
    pub issuer: Option<String>,
    /// The roles of their newest grant.
    pub roles: Vec<String>,
    /// The login level of their newest grant.
    pub acr: Option<String>,
    /// How many of their grants hold live access.
    pub grants: i64,
    /// How many consents they remembered.
    pub consents: i64,
    /// When an app was last authorized for them, in seconds since the epoch.
    pub authorized_at: Option<i64>,
}

/// A grant that holds live access, with its client's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRow {
    /// The grant's id.
    pub id: String,
    /// The person, by their FerroSMART subject.
    pub subject: String,
    /// The client.
    pub client_id: String,
    /// The name the client is registered under, while it is registered.
    pub client_name: Option<String>,
    /// `offline` or `online`, when its refresh tokens carry one.
    pub access: Option<String>,
    /// Its scope.
    pub scope: String,
    /// Whether its tokens are bound to a `DPoP` key.
    pub dpop: bool,
    /// When it was made, in seconds since the epoch.
    pub issued_at: i64,
}

/// An access token neither revoked nor expired, by its `jti`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessTokenRow {
    /// The token's `jti`.
    pub jti: String,
    /// The person, by their FerroSMART subject.
    pub subject: String,
    /// The client.
    pub client_id: String,
    /// The name the client is registered under, while it is registered.
    pub client_name: Option<String>,
    /// The grant it was issued under, none for a client's own token.
    pub grant_id: Option<String>,
    /// When it was issued, in seconds since the epoch.
    pub issued_at: i64,
    /// When it expires, in seconds since the epoch.
    pub expires_at: i64,
}

/// A grant's refresh token chain while a token of it is live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshRow {
    /// The grant's id.
    pub grant_id: String,
    /// The person, by their FerroSMART subject.
    pub subject: String,
    /// The client.
    pub client_id: String,
    /// The name the client is registered under, while it is registered.
    pub client_name: Option<String>,
    /// `offline` or `online`.
    pub access: Option<String>,
    /// When a token of the chain was last used, in seconds since the epoch.
    pub used_at: Option<i64>,
    /// When the live token expires, in seconds since the epoch.
    pub expires_at: i64,
    /// How many tokens of the chain were used.
    pub uses: i64,
}

/// A login session at an upstream provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRow {
    /// The person, by the FerroSMART subject of the first grant made in it.
    pub subject: Option<String>,
    /// The provider's issuer.
    pub issuer: String,
    /// The login level of its newest grant.
    pub acr: Option<String>,
    /// When it was last seen, in seconds since the epoch.
    pub seen_at: i64,
    /// When it ended, in seconds since the epoch.
    pub ended_at: Option<i64>,
    /// How many of its grants hold live access.
    pub grants: i64,
}

/// The people: the subjects of grants and remembered consents.
const PEOPLE: &str = "SELECT subject FROM authorization_grant UNION SELECT subject FROM consent";

/// A live access token.
const LIVE_ACCESS_TOKEN: &str = "a.revoked_at IS NULL AND a.expires_at > now()";

/// The newest live refresh token of the grant `g`, as `l`, which only a grant
/// with one meets.
const LIVE_REFRESH: &str = "JOIN LATERAL (SELECT r.expires_at FROM refresh_token r WHERE r.grant_id = g.id \
       AND r.used_at IS NULL AND r.revoked_at IS NULL AND r.expires_at > now() \
       ORDER BY r.issued_at DESC LIMIT 1) l ON true";

impl Store {
    /// Returns the rows `listed` selects for `page`, each read by `read`,
    /// with the count `counted` answers.
    async fn window<T>(
        &self,
        counted: &str,
        listed: &str,
        page: Page,
        read: fn(&PgRow) -> Result<T, sqlx::Error>,
    ) -> Result<Window<T>, StoreError> {
        let (total, rows) = tokio::try_join!(
            sqlx::query(sqlx::AssertSqlSafe(counted)).fetch_one(&self.pool),
            sqlx::query(sqlx::AssertSqlSafe(listed))
                .bind(page.limit)
                .bind(page.offset)
                .fetch_all(&self.pool),
        )?;
        Ok(Window {
            total: total.try_get(0)?,
            rows: rows.iter().map(read).collect::<Result<_, _>>()?,
        })
    }

    /// Returns a page of the people, the one an app was last authorized
    /// for first.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn people(&self, page: Page) -> Result<Window<Person>, StoreError> {
        let counted = format!("SELECT count(*) FROM ({PEOPLE}) p");
        let listed = format!(
            "SELECT p.subject, n.issuer, n.roles, n.acr, \
             floor(extract(epoch FROM n.created_at))::bigint AS authorized_at, \
             (SELECT count(*) FROM authorization_grant g WHERE g.subject = p.subject \
               AND {HOLDS_LIVE_ACCESS}) AS grants, \
             (SELECT count(*) FROM consent c WHERE c.subject = p.subject) AS consents \
             FROM ({PEOPLE}) p LEFT JOIN LATERAL (SELECT g.roles, g.acr, g.created_at, s.issuer \
               FROM authorization_grant g LEFT JOIN upstream_session s ON s.id = g.upstream_session \
               WHERE g.subject = p.subject ORDER BY g.created_at DESC LIMIT 1) n ON true \
             ORDER BY n.created_at DESC NULLS LAST, p.subject LIMIT $1 OFFSET $2"
        );
        self.window(&counted, &listed, page, |row| {
            Ok(Person {
                subject: row.try_get("subject")?,
                issuer: row.try_get("issuer")?,
                roles: row
                    .try_get::<Option<Vec<String>>, _>("roles")?
                    .unwrap_or_default(),
                acr: row.try_get("acr")?,
                grants: row.try_get("grants")?,
                consents: row.try_get("consents")?,
                authorized_at: row.try_get("authorized_at")?,
            })
        })
        .await
    }

    /// Returns a page of the grants that hold live access, newest first.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn grants_window(&self, page: Page) -> Result<Window<GrantRow>, StoreError> {
        let counted =
            format!("SELECT count(*) FROM authorization_grant g WHERE {HOLDS_LIVE_ACCESS}");
        let listed = format!(
            "SELECT g.id, g.subject, g.client_id, c.client_name, g.access, g.scope, \
             g.dpop_jkt IS NOT NULL AS dpop, \
             floor(extract(epoch FROM g.created_at))::bigint AS issued_at \
             FROM authorization_grant g LEFT JOIN client c ON c.client_id = g.client_id \
             WHERE {HOLDS_LIVE_ACCESS} ORDER BY g.created_at DESC, g.id LIMIT $1 OFFSET $2"
        );
        self.window(&counted, &listed, page, |row| {
            Ok(GrantRow {
                id: row.try_get("id")?,
                subject: row.try_get("subject")?,
                client_id: row.try_get("client_id")?,
                client_name: row.try_get("client_name")?,
                access: row.try_get("access")?,
                scope: row.try_get("scope")?,
                dpop: row.try_get("dpop")?,
                issued_at: row.try_get("issued_at")?,
            })
        })
        .await
    }

    /// Returns a page of the live access tokens, newest first.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn access_tokens_window(
        &self,
        page: Page,
    ) -> Result<Window<AccessTokenRow>, StoreError> {
        let counted = format!("SELECT count(*) FROM access_token a WHERE {LIVE_ACCESS_TOKEN}");
        let listed = format!(
            "SELECT a.jti, a.subject, a.client_id, c.client_name, a.grant_id, \
             floor(extract(epoch FROM a.issued_at))::bigint AS issued_at, \
             floor(extract(epoch FROM a.expires_at))::bigint AS expires_at \
             FROM access_token a LEFT JOIN client c ON c.client_id = a.client_id \
             WHERE {LIVE_ACCESS_TOKEN} ORDER BY a.issued_at DESC, a.jti LIMIT $1 OFFSET $2"
        );
        self.window(&counted, &listed, page, |row| {
            Ok(AccessTokenRow {
                jti: row.try_get("jti")?,
                subject: row.try_get("subject")?,
                client_id: row.try_get("client_id")?,
                client_name: row.try_get("client_name")?,
                grant_id: row.try_get("grant_id")?,
                issued_at: row.try_get("issued_at")?,
                expires_at: row.try_get("expires_at")?,
            })
        })
        .await
    }

    /// Returns a page of the grants with a live refresh token, the grant
    /// made last first.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn refresh_window(&self, page: Page) -> Result<Window<RefreshRow>, StoreError> {
        let counted = format!(
            "SELECT count(*) FROM authorization_grant g {LIVE_REFRESH} WHERE g.revoked_at IS NULL"
        );
        let listed = format!(
            "SELECT g.id, g.subject, g.client_id, c.client_name, g.access, \
             floor(extract(epoch FROM l.expires_at))::bigint AS expires_at, \
             (SELECT floor(extract(epoch FROM max(r.used_at)))::bigint FROM refresh_token r \
               WHERE r.grant_id = g.id) AS used_at, \
             (SELECT count(*) FROM refresh_token r WHERE r.grant_id = g.id \
               AND r.used_at IS NOT NULL) AS uses \
             FROM authorization_grant g LEFT JOIN client c ON c.client_id = g.client_id \
             {LIVE_REFRESH} WHERE g.revoked_at IS NULL \
             ORDER BY g.created_at DESC, g.id LIMIT $1 OFFSET $2"
        );
        self.window(&counted, &listed, page, |row| {
            Ok(RefreshRow {
                grant_id: row.try_get("id")?,
                subject: row.try_get("subject")?,
                client_id: row.try_get("client_id")?,
                client_name: row.try_get("client_name")?,
                access: row.try_get("access")?,
                used_at: row.try_get("used_at")?,
                expires_at: row.try_get("expires_at")?,
                uses: row.try_get("uses")?,
            })
        })
        .await
    }

    /// Returns a page of the upstream sessions, the one seen last first.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn sessions_window(&self, page: Page) -> Result<Window<SessionRow>, StoreError> {
        let listed = format!(
            "SELECT f.subject, s.issuer, n.acr, \
             floor(extract(epoch FROM s.last_seen))::bigint AS seen_at, \
             floor(extract(epoch FROM s.ended_at))::bigint AS ended_at, \
             (SELECT count(*) FROM authorization_grant g WHERE g.upstream_session = s.id \
               AND {HOLDS_LIVE_ACCESS}) AS grants \
             FROM upstream_session s \
             LEFT JOIN LATERAL (SELECT g.subject FROM authorization_grant g \
               WHERE g.upstream_session = s.id ORDER BY g.created_at LIMIT 1) f ON true \
             LEFT JOIN LATERAL (SELECT g.acr FROM authorization_grant g \
               WHERE g.upstream_session = s.id ORDER BY g.created_at DESC LIMIT 1) n ON true \
             ORDER BY s.last_seen DESC, s.id LIMIT $1 OFFSET $2"
        );
        self.window(
            "SELECT count(*) FROM upstream_session",
            &listed,
            page,
            |row| {
                Ok(SessionRow {
                    subject: row.try_get("subject")?,
                    issuer: row.try_get("issuer")?,
                    acr: row.try_get("acr")?,
                    seen_at: row.try_get("seen_at")?,
                    ended_at: row.try_get("ended_at")?,
                    grants: row.try_get("grants")?,
                })
            },
        )
        .await
    }
}
