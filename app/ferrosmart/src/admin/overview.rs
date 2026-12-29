// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `GET /admin/overview`: what the operator console's overview counts,
//! read from the store in one call (`docs/architecture.md` §13.27).
//!
//! The answer holds counts and times alone, never a subject or a client.
//! The providers' state and the signing keys stay with
//! `GET /admin/upstreams` and `GET /admin/keys`. No specification governs
//! the endpoint: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "the admin API reads and writes JSON documents whose members take any JSON type"
)]

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use jiff::Timestamp;
use serde_json::{Value, json};

use super::{AdminError, no_store};
use crate::server::AppState;
use crate::store::overview::{ISSUED_HOURS, Overview, Window};

/// The route.
pub const OVERVIEW_ROUTE: &str = "/admin/overview";

/// The series of tokens issued: its name, how many hours each point
/// counts and how many points it has, ending with the hour now running.
const SERIES: [(&str, usize, usize); 3] = [("24h", 1, 24), ("7d", 4, 42), ("30d", 24, 30)];

/// `GET /admin/overview`: the counts.
pub(super) async fn overview(State(state): State<Arc<AppState>>) -> Result<Response, AdminError> {
    let overview = state.store().overview().await?;
    Ok(no_store(Json(document(&overview)).into_response()))
}

/// Returns the answer for `overview`.
fn document(overview: &Overview) -> Value {
    let window =
        |window: Window| json!({ "last_24h": window.last_24h, "week_before": window.week_before });
    let issued: Vec<Value> = SERIES
        .iter()
        .map(|&(period, step, points)| series(overview, period, step, points))
        .collect();
    json!({
        "clients": { "registered": overview.clients, "disabled": overview.disabled_clients },
        "people": overview.people,
        "grants": { "live": overview.live_grants, "offline": overview.offline_grants },
        "sign_ins": window(overview.sign_ins),
        "tokens": window(overview.tokens),
        "refused": window(overview.refused),
        "unanswered": window(overview.unanswered),
        "launches": { "last_24h": overview.launches_24h },
        "issued": issued,
    })
}

/// Returns the series `period` of `points` points of `step` hours each,
/// summed from the hours of `overview`, with the start of its first point.
fn series(overview: &Overview, period: &str, step: usize, points: usize) -> Value {
    let hours = step.saturating_mul(points).min(ISSUED_HOURS);
    let skipped = ISSUED_HOURS.saturating_sub(hours);
    let counts: Vec<i64> = overview
        .issued_per_hour
        .get(skipped..)
        .unwrap_or_default()
        .chunks(step)
        .map(|chunk| chunk.iter().sum())
        .collect();
    // NOTE: our own design, a start past jiff's range is no time, answered as null.
    let first = i64::try_from(skipped)
        .ok()
        .and_then(|skipped| skipped.checked_mul(3600))
        .and_then(|offset| overview.issued_from.checked_add(offset))
        .and_then(|second| Timestamp::from_second(second).ok())
        .map(|at| at.to_string());
    json!({ "period": period, "from": first, "step_hours": step, "counts": counts })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn overview(per_hour: impl Fn(usize) -> i64) -> Overview {
        Overview {
            issued_from: 1_800_000_000,
            issued_per_hour: (0..ISSUED_HOURS).map(per_hour).collect(),
            ..Overview::default()
        }
    }

    #[test]
    fn each_series_ends_with_the_hour_now_running() {
        let answer = document(&overview(|hour| i64::try_from(hour).unwrap_or(0)));
        let last = |index: usize| answer["issued"][index]["counts"].as_array().cloned();
        let day = last(0).expect("24h");
        assert_eq!(24, day.len());
        assert_eq!(Some(&json!(719)), day.last());
        let week = last(1).expect("7d");
        assert_eq!(42, week.len());
        assert_eq!(Some(&json!(716 + 717 + 718 + 719)), week.last());
        let month = last(2).expect("30d");
        assert_eq!(30, month.len());
        assert_eq!(Some(&json!((696..720).sum::<i64>())), month.last());
    }

    #[test]
    fn each_series_starts_where_its_first_point_counts_from() {
        let answer = document(&overview(|_| 1));
        let start = |index: usize| {
            answer["issued"][index]["from"]
                .as_str()
                .and_then(|text| text.parse::<Timestamp>().ok())
                .map(Timestamp::as_second)
        };
        let first = 1_800_000_000;
        assert_eq!(Some(first + 696 * 3600), start(0));
        assert_eq!(Some(first + 552 * 3600), start(1));
        assert_eq!(Some(first), start(2));
        assert_eq!(json!(4), answer["issued"][1]["step_hours"]);
    }
}
