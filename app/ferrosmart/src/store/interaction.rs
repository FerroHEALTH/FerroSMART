// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The screens of a pending authorization an external UI answers
//! (`docs/architecture.md` §13.34).
//!
//! Each challenge is kept as its SHA-256, bound to its request and used up by
//! its accept or reject; the verifier of that decision is kept the same way
//! and used once at the return. A row goes with its request. No
//! specification governs the storage: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

use sqlx::Row as _;

use crate::store::{Pending, Store, StoreError, Transaction};

/// The screen a challenge stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The upstream provider the person logs in at.
    Login,
    /// A fault that ends the request, which the UI shows in place of the
    /// built-in fault page.
    Error,
    /// The consent decision.
    Consent,
    /// The confirmation of a logout (OpenID Connect RP-Initiated Logout 1.0
    /// §2).
    Logout,
    /// The management page of the apps a person allowed.
    Manage,
}

impl Kind {
    /// The kind as the store and the interaction API name it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Error => "error",
            Self::Consent => "consent",
            Self::Logout => "logout",
            Self::Manage => "manage",
        }
    }
}

/// What the UI decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// The person chose the upstream provider to log in at.
    Login,
    /// The person allowed the request.
    Accept,
    /// The person declined it.
    Reject,
}

impl Choice {
    /// The choice as the store writes it.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Accept => "accept",
            Self::Reject => "reject",
        }
    }
}

/// A decision the UI sent for a challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// Accept or reject.
    pub choice: Choice,
    /// The resource scopes the person kept, space-separated; empty on a
    /// reject.
    pub scope: String,
    /// Whether the person asked to remember the consent.
    pub remember: bool,
    /// The UI's client, which the code's record names.
    pub interaction_client: String,
    /// The basis the code of an accept rests on: `page` when the person
    /// decided the consent in the UI, else the basis that answered it.
    pub basis: Option<String>,
    /// The upstream provider a login choice names.
    pub upstream: Option<String>,
}

/// A challenge the UI holds: its request, its kind and its detail.
#[derive(Debug, Clone, PartialEq)]
pub struct Challenged {
    /// The pending request.
    pub pending: Pending,
    /// The screen it stands for.
    pub kind: Kind,
    /// What an `error` challenge shows.
    pub detail: Option<serde_json::Value>,
}

/// The request a verifier returns to, each the value of its own cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A pending authorization.
    Authorization(String),
    /// A pending logout.
    Logout(String),
}

/// A live verifier: the request it returns to and the decision it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The request it returns to.
    pub target: Target,
    /// The decision.
    pub decision: Decision,
    /// What the challenge carried, such as the refusal a step-up's reject
    /// ends the request with.
    pub detail: Option<serde_json::Value>,
}

impl Store {
    /// Hands the request `pending_id` to the UI under the challenge whose
    /// SHA-256 is `challenge_hash`, replacing any challenge it had before.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn open_challenge(
        &self,
        pending_id: &str,
        challenge_hash: &str,
        (kind, detail): (Kind, Option<&serde_json::Value>),
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM interaction_challenge WHERE pending_id = $1")
            .bind(pending_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO interaction_challenge (challenge_hash, pending_id, kind, detail) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(challenge_hash)
        .bind(pending_id)
        .bind(kind.as_str())
        .bind(detail.map(sqlx::types::Json))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Returns the live request whose unused challenge has the SHA-256
    /// `challenge_hash`, with the challenge's kind and detail.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails, and
    /// [`StoreError::Corrupt`] for a kind the server never writes.
    pub async fn challenged(&self, challenge_hash: &str) -> Result<Option<Challenged>, StoreError> {
        let row = sqlx::query(
            "SELECT pending_id, kind, detail FROM interaction_challenge \
             WHERE challenge_hash = $1 AND used_at IS NULL AND pending_id IS NOT NULL",
        )
        .bind(challenge_hash)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let pending_id: String = row.try_get("pending_id")?;
        let kind = match row.try_get::<String, _>("kind")?.as_str() {
            "logout" => Kind::Logout,
            "manage" => Kind::Manage,
            "login" => Kind::Login,
            "error" => Kind::Error,
            "consent" => Kind::Consent,
            _ => {
                return Err(StoreError::Corrupt {
                    client_id: pending_id,
                });
            }
        };
        let detail = row
            .try_get::<Option<sqlx::types::Json<serde_json::Value>>, _>("detail")?
            .map(|detail| detail.0);
        Ok(self.pending(&pending_id).await?.map(|pending| Challenged {
            pending,
            kind,
            detail,
        }))
    }

    /// Hands the logout `logout_id` to the UI under the challenge whose
    /// SHA-256 is `challenge_hash`, replacing any challenge it had before.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn open_logout_challenge(
        &self,
        logout_id: &str,
        challenge_hash: &str,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM interaction_challenge WHERE pending_logout_id = $1")
            .bind(logout_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO interaction_challenge (challenge_hash, pending_logout_id, kind) \
             VALUES ($1, $2, 'logout')",
        )
        .bind(challenge_hash)
        .bind(logout_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Returns the live logout whose unused challenge has the SHA-256
    /// `challenge_hash`.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a query fails.
    pub async fn logout_challenged(
        &self,
        challenge_hash: &str,
    ) -> Result<Option<crate::store::logout::PendingLogout>, StoreError> {
        let id: Option<String> = sqlx::query_scalar(
            "SELECT pending_logout_id FROM interaction_challenge \
             WHERE challenge_hash = $1 AND used_at IS NULL AND pending_logout_id IS NOT NULL",
        )
        .bind(challenge_hash)
        .fetch_optional(&self.pool)
        .await?;
        match id {
            Some(id) => self.pending_logout(&id).await,
            None => Ok(None),
        }
    }

    /// Returns the unused, unexpired verifier whose SHA-256 is
    /// `verifier_hash`, while its request lives.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails, and
    /// [`StoreError::Corrupt`] for a row holding a decision the server never
    /// writes.
    pub async fn verified(&self, verifier_hash: &str) -> Result<Option<Verified>, StoreError> {
        let row = sqlx::query(
            "SELECT c.pending_id, c.pending_logout_id, c.decision, c.scope, c.remember, \
             c.interaction_client, c.basis, c.upstream, c.detail \
             FROM interaction_challenge c \
             LEFT JOIN pending_authorization p ON p.id = c.pending_id \
             LEFT JOIN pending_logout l ON l.id = c.pending_logout_id \
             WHERE c.verifier_hash = $1 AND c.verifier_used_at IS NULL \
             AND c.verifier_expires_at > now() \
             AND (p.expires_at > now() OR l.expires_at > now())",
        )
        .bind(verifier_hash)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let target = match (
            row.try_get::<Option<String>, _>("pending_id")?,
            row.try_get::<Option<String>, _>("pending_logout_id")?,
        ) {
            (Some(id), None) => Target::Authorization(id),
            (None, Some(id)) => Target::Logout(id),
            _ => {
                return Err(StoreError::Corrupt {
                    client_id: String::new(),
                });
            }
        };
        let choice = match row.try_get::<Option<String>, _>("decision")?.as_deref() {
            Some("login") => Choice::Login,
            Some("accept") => Choice::Accept,
            Some("reject") => Choice::Reject,
            _ => {
                return Err(StoreError::Corrupt {
                    client_id: String::new(),
                });
            }
        };
        let decision = Decision {
            choice,
            scope: row
                .try_get::<Option<String>, _>("scope")?
                .unwrap_or_default(),
            remember: row.try_get("remember")?,
            interaction_client: row
                .try_get::<Option<String>, _>("interaction_client")?
                .unwrap_or_default(),
            basis: row.try_get("basis")?,
            upstream: row.try_get("upstream")?,
        };
        let detail = row
            .try_get::<Option<sqlx::types::Json<serde_json::Value>>, _>("detail")?
            .map(|detail| detail.0);
        Ok(Some(Verified {
            target,
            decision,
            detail,
        }))
    }

    /// Uses up the verifier whose SHA-256 is `verifier_hash`, and returns
    /// whether it was still unused and unexpired.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn use_verifier(&self, verifier_hash: &str) -> Result<bool, StoreError> {
        let used = sqlx::query(
            "UPDATE interaction_challenge SET verifier_used_at = now() \
             WHERE verifier_hash = $1 AND verifier_used_at IS NULL AND verifier_expires_at > now()",
        )
        .bind(verifier_hash)
        .execute(&self.pool)
        .await?;
        Ok(used.rows_affected() == 1)
    }
}

impl Store {
    /// Keeps the request `id` only for the error challenge that ends it: its
    /// upstream `state` replaced by `state`, so no login answer finds it.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn seal(&self, id: &str, state: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE pending_authorization SET upstream_state = $2 WHERE id = $1")
            .bind(id)
            .bind(state)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

impl Transaction {
    /// Uses up the challenge whose SHA-256 is `challenge_hash` with
    /// `decision`, under the verifier whose SHA-256 is `verifier_hash`
    /// until `verifier_expires_at` (seconds since the epoch), and returns
    /// whether the challenge was still unused and its request live.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn decide(
        &mut self,
        challenge_hash: &str,
        decision: &Decision,
        verifier: (&str, i64),
    ) -> Result<bool, StoreError> {
        let (verifier_hash, verifier_expires_at) = verifier;
        let decided = sqlx::query(
            "UPDATE interaction_challenge c SET used_at = now(), interaction_client = $2, \
             decision = $3, scope = $4, remember = $5, verifier_hash = $6, \
             verifier_expires_at = to_timestamp($7), basis = $8, upstream = $9 \
             WHERE c.challenge_hash = $1 AND c.used_at IS NULL AND (EXISTS \
             (SELECT 1 FROM pending_authorization p WHERE p.id = c.pending_id AND p.expires_at > now()) \
             OR EXISTS (SELECT 1 FROM pending_logout l \
             WHERE l.id = c.pending_logout_id AND l.expires_at > now()))",
        )
        .bind(challenge_hash)
        .bind(&decision.interaction_client)
        .bind(decision.choice.as_str())
        .bind(&decision.scope)
        .bind(decision.remember)
        .bind(verifier_hash)
        .bind(verifier_expires_at)
        .bind(&decision.basis)
        .bind(&decision.upstream)
        .execute(&mut *self.tx)
        .await?;
        Ok(decided.rows_affected() == 1)
    }
}
