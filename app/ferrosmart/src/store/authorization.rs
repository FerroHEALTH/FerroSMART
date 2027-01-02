// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The authorization requests between the endpoint and the code, and the
//! codes they issue (`docs/architecture.md` §13.9).

use ferrohealth_smart::assurance::AssuranceLevel;
use sqlx::Row as _;
use sqlx::types::Json;

use crate::launch::context::Context;
use crate::store::grant::{NewGrant, insert_grant, insert_refresh, revoke_in, revoke_refresh};
use crate::store::{
    Asking, Code, Login, Pending, PersonClaims, Prompt, Purpose, Store, StoreError, Transaction,
};
use crate::upstream::again::UpstreamLogin;

/// The columns of a pending authorization, as [`read_pending`] reads them.
pub(super) const PENDING: &str = "SELECT id, client_id, redirect_uri, scope, state, nonce, code_challenge, \
    dpop_jkt, audience, upstream_state, upstream_nonce, upstream_verifier, form_token, subject, fhir_user, \
    display_name, offered_scope, auth_time, extract(epoch FROM expires_at)::bigint AS expires, purpose, \
    upstream_session, launch_context, roles, prompt, max_age, ui_locales, login_hint, reauthenticated, \
    upstream_provider, person_claims, purpose_of_use, asked_acr, acr, upstream_login FROM pending_authorization";

impl Store {
    /// Records the authorization request `pending` while its client is
    /// enabled, and returns whether it did; a request that names no client is
    /// recorded.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn begin_authorization(&self, pending: &Pending) -> Result<bool, StoreError> {
        // NOTE: PostgreSQL 18, 13.3.2 Row-Level Locks: the shared lock waits for a change of
        // the client, and a disabling that comes later finds this request.
        let recorded = sqlx::query(
            "INSERT INTO pending_authorization (id, client_id, redirect_uri, scope, state, nonce, \
             code_challenge, audience, upstream_state, upstream_nonce, upstream_verifier, form_token, \
             expires_at, purpose, launch_context, prompt, max_age, ui_locales, upstream_provider, asked_acr, \
             dpop_jkt, login_hint) \
             SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, to_timestamp($13), $14, $15, \
             $16, $17, $18, $19, $20, $21, $22 \
             WHERE $2 IS NULL OR EXISTS \
             (SELECT 1 FROM client WHERE client_id = $2 AND disabled_at IS NULL FOR SHARE)",
        )
        .bind(&pending.id)
        .bind(&pending.client_id)
        .bind(&pending.redirect_uri)
        .bind(&pending.scope)
        .bind(&pending.state)
        .bind(&pending.nonce)
        .bind(&pending.code_challenge)
        .bind(&pending.audience)
        .bind(&pending.upstream_state)
        .bind(&pending.upstream_nonce)
        .bind(&pending.upstream_verifier)
        .bind(&pending.form_token)
        .bind(pending.expires_at)
        .bind(pending.purpose.as_str())
        .bind(pending.launch_context.as_ref().map(Json))
        .bind(pending.asking.prompt.values())
        .bind(pending.asking.max_age)
        .bind(&pending.asking.ui_locales)
        .bind(&pending.upstream_provider)
        .bind(pending.asking.acr.map(AssuranceLevel::as_str))
        .bind(&pending.dpop_jkt)
        .bind(&pending.asking.login_hint)
        .execute(&self.pool)
        .await?;
        Ok(recorded.rows_affected() == 1)
    }

    /// Begins the upstream login of the request `id` again under the
    /// upstream `state`, `nonce` and PKCE `verifier`, as the authentication
    /// was older than the request's `max_age`, and marks it so.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn reauthenticate(
        &self,
        id: &str,
        state: &str,
        nonce: &str,
        verifier: &str,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE pending_authorization SET upstream_state = $2, upstream_nonce = $3, \
             upstream_verifier = $4, reauthenticated = true WHERE id = $1",
        )
        .bind(id)
        .bind(state)
        .bind(nonce)
        .bind(verifier)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Returns the request `id` to the chooser after a login too weak for it,
    /// under a fresh upstream `state`, `nonce` and PKCE `verifier`, so the
    /// earlier login's answer finds it no more.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn step_up(&self, id: &str, sign_in: [&str; 3]) -> Result<bool, StoreError> {
        let [state, nonce, verifier] = sign_in;
        let reset = sqlx::query(
            "UPDATE pending_authorization SET upstream_provider = NULL, upstream_state = $2, \
             upstream_nonce = $3, upstream_verifier = $4 \
             WHERE id = $1 AND expires_at > now()",
        )
        .bind(id)
        .bind(state)
        .bind(nonce)
        .bind(verifier)
        .execute(&self.pool)
        .await?;
        Ok(reset.rows_affected() == 1)
    }

    /// Sends the request `id` to the provider `provider` the person chose,
    /// under the upstream `state`, `nonce` and PKCE `verifier`, while no
    /// provider is chosen yet.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn choose_upstream(
        &self,
        id: &str,
        provider: &str,
        sign_in: [&str; 3],
    ) -> Result<bool, StoreError> {
        let [state, nonce, verifier] = sign_in;
        let chosen = sqlx::query(
            "UPDATE pending_authorization SET upstream_provider = $2, upstream_state = $3, \
             upstream_nonce = $4, upstream_verifier = $5 \
             WHERE id = $1 AND upstream_provider IS NULL AND expires_at > now()",
        )
        .bind(id)
        .bind(provider)
        .bind(state)
        .bind(nonce)
        .bind(verifier)
        .execute(&self.pool)
        .await?;
        Ok(chosen.rows_affected() == 1)
    }

    /// Returns the live authorization request `id`.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails.
    pub async fn pending(&self, id: &str) -> Result<Option<Pending>, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "{PENDING} WHERE id = $1 AND expires_at > now()"
        )))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| read_pending(&row)).transpose()
    }

    /// Returns the live authorization request whose upstream login carried
    /// `upstream_state`.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails.
    pub async fn pending_by_upstream(
        &self,
        upstream_state: &str,
    ) -> Result<Option<Pending>, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "{PENDING} WHERE upstream_state = $1 AND expires_at > now()"
        )))
        .bind(upstream_state)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| read_pending(&row)).transpose()
    }

    /// Has the pending request `id` name the person by `fhir_user`, the record
    /// in use of one whose account names a merged one.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn set_fhir_user(&self, id: &str, fhir_user: Option<&str>) -> Result<(), StoreError> {
        sqlx::query("UPDATE pending_authorization SET fhir_user = $2 WHERE id = $1")
            .bind(id)
            .bind(fhir_user)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Puts `context` in the launch context of the pending request `id`,
    /// as the patient picker chose it.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn set_launch_context(&self, id: &str, context: &Context) -> Result<(), StoreError> {
        sqlx::query("UPDATE pending_authorization SET launch_context = $2 WHERE id = $1")
            .bind(id)
            .bind(Json(context))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Keeps `code` as the purpose of use the picker declares for the
    /// pending request `id`, and returns whether it is the request's one: a
    /// request that kept another code is left as it is.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn keep_purpose_of_use(&self, id: &str, code: &str) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE pending_authorization SET purpose_of_use = $2 WHERE id = $1 \
             AND (purpose_of_use IS NULL OR purpose_of_use = $2)",
        )
        .bind(id)
        .bind(code)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Puts `context` in the launch context of the pending request `id` and
    /// narrows what the consent page offers to `offered`, as the picker
    /// chose a patient and no encounter.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn set_launch_context_offering(
        &self,
        id: &str,
        context: &Context,
        offered: &str,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE pending_authorization SET launch_context = $2, offered_scope = $3 WHERE id = $1",
        )
        .bind(id)
        .bind(Json(context))
        .bind(offered)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Records that the login of the live request `id` is the upstream
    /// session `session`, and returns whether the request still lives.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn within(&self, id: &str, session: &str) -> Result<bool, StoreError> {
        let named = sqlx::query(
            "UPDATE pending_authorization SET upstream_session = $2 \
             WHERE id = $1 AND expires_at > now()",
        )
        .bind(id)
        .bind(session)
        .execute(&self.pool)
        .await?;
        Ok(named.rows_affected() == 1)
    }

    /// Ends the live upstream session the request `id` was logged in under,
    /// if any.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn end_login(&self, id: &str) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE upstream_session SET ended_at = now() WHERE ended_at IS NULL \
             AND id = (SELECT upstream_session FROM pending_authorization WHERE id = $1)",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Records who logged in for the request `id` and what the consent
    /// page offers them, and returns whether the request still stands.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn logged_in(&self, id: &str, login: &Login) -> Result<bool, StoreError> {
        let recorded = sqlx::query(
            "UPDATE pending_authorization SET subject = $2, fhir_user = $3, display_name = $4, \
             offered_scope = $5, auth_time = $6, roles = $7, person_claims = $8, \
             acr = $9, upstream_login = $10 WHERE id = $1",
        )
        .bind(id)
        .bind(&login.subject)
        .bind(&login.fhir_user)
        .bind(&login.display_name)
        .bind(&login.offered_scope)
        .bind(login.auth_time)
        .bind(&login.roles)
        .bind(Json(&login.person_claims))
        .bind(login.acr.map(AssuranceLevel::as_str))
        .bind(login.ask_again.as_ref().map(Json))
        .execute(&self.pool)
        .await?;
        Ok(recorded.rows_affected() == 1)
    }

    /// Ends the request `id`, whatever its outcome, and returns it when it
    /// was still live, so it is decided once.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn finish(&self, id: &str) -> Result<Option<Pending>, StoreError> {
        end_request(&self.pool, id).await
    }

    /// Ends the live request `id` in a transaction that stays open, so the
    /// code its approval issues is stored in the same one. Dropped without a
    /// commit, the request still waits.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn take(&self, id: &str) -> Result<Option<Taken>, StoreError> {
        let mut tx = self.begin().await?;
        let pending = end_request(&mut *tx.tx, id).await?;
        Ok(pending.map(|pending| Taken { tx, pending }))
    }

    /// Returns the code whose SHA-256 is `hash`, with whether it was
    /// redeemed before, while it lives.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the query fails.
    pub async fn code(&self, hash: &str) -> Result<Option<(Code, bool)>, StoreError> {
        let row = sqlx::query(
            "SELECT client_id, redirect_uri, code_challenge, dpop_jkt, audience, subject, fhir_user, scope, \
             nonce, auth_time, extract(epoch FROM expires_at)::bigint AS expires, upstream_session, \
             redeemed_at IS NOT NULL AS redeemed, launch_context, roles, \
             basis, person_claims, acr, upstream_login, upstream_provider, own_patient, asks_record FROM authorization_code \
             WHERE code_hash = $1 AND expires_at > now()",
        )
        .bind(hash)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| -> Result<(Code, bool), StoreError> {
            Ok((
                Code {
                    client_id: row.try_get("client_id")?,
                    redirect_uri: row.try_get("redirect_uri")?,
                    code_challenge: row.try_get("code_challenge")?,
                    dpop_jkt: row.try_get("dpop_jkt")?,
                    audience: row.try_get("audience")?,
                    subject: row.try_get("subject")?,
                    fhir_user: row.try_get("fhir_user")?,
                    scope: row.try_get("scope")?,
                    nonce: row.try_get("nonce")?,
                    auth_time: row.try_get("auth_time")?,
                    expires_at: row.try_get("expires")?,
                    upstream_session: row.try_get("upstream_session")?,
                    launch_context: launch_context(&row)?,
                    basis: row.try_get("basis")?,
                    roles: row.try_get("roles")?,
                    person_claims: person_claims(&row)?,
                    acr: level(&row, "acr")?,
                    upstream_login: row.try_get("upstream_login")?,
                    upstream_provider: row.try_get("upstream_provider")?,
                    own_patient: row.try_get("own_patient")?,
                    asks_record: row.try_get("asks_record")?,
                },
                row.try_get("redeemed")?,
            ))
        })
        .transpose()
    }

    /// Redeems the code whose SHA-256 is `hash` and records the grant
    /// `grant` it opens, with its first refresh token when `refresh` gives
    /// the SHA-256 of one and when it lapses, all in one transaction.
    ///
    /// A code issued on a remembered consent is redeemed only while that
    /// consent stands, a code of a login session only while that session
    /// lasts, and any code only while its client is enabled.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails; the code is
    /// not redeemed then.
    pub async fn redeem(
        &self,
        hash: &str,
        grant: &NewGrant<'_>,
        refresh: Option<(&str, i64)>,
    ) -> Result<Redemption, StoreError> {
        let mut tx = self.pool.begin().await?;
        // NOTE: no specification governs this: our own design, the client is locked before the
        // code, the order of a disabling, which ends the code or finds its grant.
        if !super::enabled(&mut tx, grant.client_id).await? {
            return Ok(Redemption::Withdrawn);
        }
        // NOTE: no specification governs this: our own design, the code's row lock orders a
        // redemption and a withdrawal, so a withdrawal ends the code or sees its grant.
        let redeemed = sqlx::query(
            "UPDATE authorization_code c SET redeemed_at = now(), grant_id = $2 \
             WHERE c.code_hash = $1 AND c.redeemed_at IS NULL \
             AND (c.basis IS DISTINCT FROM 'remembered' OR EXISTS (SELECT 1 FROM consent k \
               WHERE k.subject = c.subject AND k.client_id = c.client_id \
               AND k.audience = c.audience)) \
             AND NOT EXISTS (SELECT 1 FROM upstream_session s \
               WHERE s.id = c.upstream_session AND s.ended_at IS NOT NULL)",
        )
        .bind(hash)
        .bind(grant.id)
        .execute(&mut *tx)
        .await?;
        if redeemed.rows_affected() == 0 {
            let used: Option<bool> = sqlx::query_scalar(
                "SELECT redeemed_at IS NOT NULL FROM authorization_code WHERE code_hash = $1",
            )
            .bind(hash)
            .fetch_optional(&mut *tx)
            .await?;
            return Ok(if used == Some(true) {
                Redemption::Used
            } else {
                Redemption::Withdrawn
            });
        }
        insert_grant(&mut *tx, grant).await?;
        if let Some((token, expires_at)) = refresh {
            insert_refresh(&mut *tx, token, grant.id, expires_at).await?;
        }
        tx.commit().await?;
        Ok(Redemption::Opened)
    }
}

/// A request that was live, ended in a transaction still open.
#[derive(Debug)]
pub struct Taken {
    /// The transaction the request ended in.
    pub tx: Transaction,
    /// The request.
    pub pending: Pending,
}

/// Ends the request `id` through `executor` and returns it when it was live.
async fn end_request<'e, E>(executor: E, id: &str) -> Result<Option<Pending>, StoreError>
where
    E: sqlx::PgExecutor<'e>,
{
    let row = sqlx::query(
        "DELETE FROM pending_authorization WHERE id = $1 AND expires_at > now() \
         RETURNING id, client_id, redirect_uri, scope, state, nonce, code_challenge, dpop_jkt, audience, \
         upstream_state, upstream_nonce, upstream_verifier, form_token, subject, fhir_user, \
         display_name, offered_scope, auth_time, extract(epoch FROM expires_at)::bigint AS expires, purpose, \
         upstream_session, launch_context, roles, prompt, max_age, ui_locales, login_hint, reauthenticated, \
         upstream_provider, person_claims, purpose_of_use, asked_acr, acr, upstream_login",
    )
    .bind(id)
    .fetch_optional(executor)
    .await?;
    row.map(|row| read_pending(&row)).transpose()
}

/// What became of a code presented for redemption ([`Store::redeem`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Redemption {
    /// This call redeemed it, and its grant is recorded.
    Opened,
    /// Another request redeemed it before.
    Used,
    /// It stands no more: the access it was issued for was withdrawn.
    Withdrawn,
}

impl Transaction {
    /// Records the authorization code `code`, by the SHA-256 `hash` of its
    /// value.
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when the statement fails.
    pub async fn issue_code(&mut self, hash: &str, code: &Code) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO authorization_code (code_hash, client_id, redirect_uri, code_challenge, \
             audience, subject, fhir_user, scope, nonce, auth_time, expires_at, upstream_session, \
             launch_context, roles, basis, person_claims, acr, dpop_jkt, upstream_login, \
             upstream_provider, own_patient, asks_record) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, to_timestamp($11), $12, $13, \
             $14, $15, $16, $17, $18, $19, $20, $21, $22)",
        )
        .bind(hash)
        .bind(&code.client_id)
        .bind(&code.redirect_uri)
        .bind(&code.code_challenge)
        .bind(&code.audience)
        .bind(&code.subject)
        .bind(&code.fhir_user)
        .bind(&code.scope)
        .bind(&code.nonce)
        .bind(code.auth_time)
        .bind(code.expires_at)
        .bind(&code.upstream_session)
        .bind(code.launch_context.as_ref().map(Json))
        .bind(&code.roles)
        .bind(&code.basis)
        .bind(Json(&code.person_claims))
        .bind(code.acr.map(AssuranceLevel::as_str))
        .bind(&code.dpop_jkt)
        .bind(&code.upstream_login)
        .bind(&code.upstream_provider)
        .bind(code.own_patient)
        .bind(code.asks_record)
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }
    /// Revokes the grant the code whose SHA-256 is `hash` opened, with every
    /// token under it, and returns how many access tokens the code gave ("SHOULD revoke (when possible) all access tokens and refresh
    /// tokens previously issued based on that authorization code", OAuth 2.1
    /// draft §4.1.3).
    ///
    /// # Errors
    /// Returns [`StoreError::Database`] when a statement fails.
    pub async fn revoke_code(&mut self, hash: &str) -> Result<u64, StoreError> {
        let opened: Option<Option<String>> =
            sqlx::query_scalar("SELECT grant_id FROM authorization_code WHERE code_hash = $1")
                .bind(hash)
                .fetch_optional(&mut *self.tx)
                .await?;
        let opened = opened.flatten();
        if let Some(grant_id) = &opened {
            revoke_refresh(&mut self.tx, grant_id).await?;
        }
        let done = sqlx::query(
            "UPDATE access_token SET revoked_at = now() WHERE code_hash = $1 AND revoked_at IS NULL",
        )
        .bind(hash)
        .execute(&mut *self.tx)
        .await?;
        if let Some(grant_id) = &opened {
            revoke_in(&mut self.tx, grant_id).await?;
        }
        Ok(done.rows_affected())
    }
}

/// Reads a pending authorization row.
pub(super) fn read_pending(row: &sqlx::postgres::PgRow) -> Result<Pending, StoreError> {
    let id: String = row.try_get("id")?;
    let purpose = match row.try_get::<String, _>("purpose")?.as_str() {
        "manage" => Purpose::Manage,
        "authorize" => Purpose::Authorize,
        _ => return Err(StoreError::Corrupt { client_id: id }),
    };
    Ok(Pending {
        id,
        client_id: row.try_get("client_id")?,
        redirect_uri: row.try_get("redirect_uri")?,
        scope: row.try_get("scope")?,
        state: row.try_get("state")?,
        nonce: row.try_get("nonce")?,
        code_challenge: row.try_get("code_challenge")?,
        dpop_jkt: row.try_get("dpop_jkt")?,
        audience: row.try_get("audience")?,
        upstream_state: row.try_get("upstream_state")?,
        upstream_nonce: row.try_get("upstream_nonce")?,
        upstream_verifier: row.try_get("upstream_verifier")?,
        upstream_provider: row.try_get("upstream_provider")?,
        form_token: row.try_get("form_token")?,
        subject: row.try_get("subject")?,
        fhir_user: row.try_get("fhir_user")?,
        display_name: row.try_get("display_name")?,
        offered_scope: row.try_get("offered_scope")?,
        auth_time: row.try_get("auth_time")?,
        expires_at: row.try_get("expires")?,
        purpose,
        upstream_session: row.try_get("upstream_session")?,
        launch_context: launch_context(row)?,
        roles: row.try_get("roles")?,
        person_claims: person_claims(row)?,
        purpose_of_use: row.try_get("purpose_of_use")?,
        acr: level(row, "acr")?,
        upstream_login: row
            .try_get::<Option<Json<UpstreamLogin>>, _>("upstream_login")?
            .map(|login| login.0),
        asking: Asking {
            prompt: Prompt::of(&row.try_get::<String, _>("prompt")?),
            max_age: row.try_get("max_age")?,
            ui_locales: row.try_get("ui_locales")?,
            login_hint: row.try_get("login_hint")?,
            reauthenticated: row.try_get("reauthenticated")?,
            acr: level(row, "asked_acr")?,
        },
    })
}

/// Reads the eIDAS level in `column` of `row`.
fn level(row: &sqlx::postgres::PgRow, column: &str) -> Result<Option<AssuranceLevel>, StoreError> {
    crate::store::read_level(row, column, &|| StoreError::Corrupt {
        client_id: String::new(),
    })
}

/// Reads the `person_claims` column of `row`, empty when null.
fn person_claims(row: &sqlx::postgres::PgRow) -> Result<PersonClaims, StoreError> {
    Ok(row
        .try_get::<Option<Json<PersonClaims>>, _>("person_claims")?
        .map_or_default(|claims| claims.0))
}

/// Reads the `launch_context` column of `row`.
fn launch_context(row: &sqlx::postgres::PgRow) -> Result<Option<Context>, StoreError> {
    Ok(row
        .try_get::<Option<Json<Context>>, _>("launch_context")?
        .map(|context| context.0))
}
