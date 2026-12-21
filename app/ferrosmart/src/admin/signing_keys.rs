// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `GET /admin/keys`: the signing key rings this replica signs with, one
//! per algorithm, and where each key stands in its rotation
//! (`docs/architecture.md` §13.11).
//!
//! Each public key comes with its state and its `alg`: `active` signs,
//! `next` is published ahead of the rotation that makes it sign, and
//! `retiring` stays published until the tokens it signed have expired.
//! The times come from the `signing_key` table every replica reads. The
//! private keys stay in the files the configuration names; the API never
//! carries one. No specification governs the endpoint: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "the admin API reads and writes JSON documents whose members take any JSON type"
)]

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use ferrohealth_smart::client::assertion::AssertionKey;
use serde_json::{Map, Value, json};

use super::document::instant;
use super::{AdminError, no_store};
use crate::server::AppState;
use crate::store::signing::{self, KeyRow, Schedule};

/// The route.
pub const KEYS_ROUTE: &str = "/admin/keys";

/// `GET /admin/keys`: every key of every ring, RS256's first, each ring's
/// active key, then its retiring and its next key, with the rotation
/// period and how long a key stays published after it stops signing.
pub(super) async fn keys(State(state): State<Arc<AppState>>) -> Result<Response, AdminError> {
    let signing = &state.settings().keys;
    let schedule = signing.schedule();
    let mut keys: Vec<Value> = Vec::new();
    for algorithm in signing.algorithms() {
        let Some(ring) = signing.ring(algorithm) else {
            continue;
        };
        let rows = state.store().signing_keys(algorithm.name()).await?;
        let hand_over = signing::hand_over(&rows, schedule);
        let listed = std::iter::once(("active", ring.current()))
            .chain(ring.retiring().map(|key| ("retiring", key)))
            .chain(ring.next().map(|key| ("next", key)));
        for (name, key) in listed {
            let row = rows.iter().find(|row| row.kid == key.kid());
            keys.push(entry(name, key, row, hand_over, schedule));
        }
    }
    Ok(no_store(
        Json(json!({
            "rotation_period": schedule.period.as_secs(),
            "retirement": schedule.retirement.as_secs(),
            "keys": keys,
        }))
        .into_response(),
    ))
}

/// Returns the entry of `key` in `state`, with the times of its `row`:
/// when it was published, began and stopped signing, and when it next
/// moves, `hand_over` for the active and the next key.
fn entry(
    state: &str,
    key: &AssertionKey,
    row: Option<&KeyRow>,
    hand_over: Option<i64>,
    schedule: &Schedule,
) -> Value {
    let mut entry = Map::new();
    entry.insert(String::from("state"), Value::from(state));
    entry.insert(String::from("jwk"), key.public_jwk());
    if let Some(row) = row {
        let mut at = |member: &str, seconds: Option<i64>| {
            if let Some(seconds) = seconds {
                entry.insert(member.to_owned(), Value::from(instant(seconds)));
            }
        };
        at("published_at", Some(row.published_at));
        at("active_at", row.active_at);
        at("retiring_at", row.retiring_at);
        match state {
            "active" => at("signs_until", hand_over),
            "next" => at("signs_from", hand_over),
            _ => at("retires_at", signing::retires(row, schedule)),
        }
    }
    Value::Object(entry)
}
