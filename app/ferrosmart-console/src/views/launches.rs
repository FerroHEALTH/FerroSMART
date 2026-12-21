// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The EHR launches page's rows, read from the launch records of
//! FerroSMART's audit trail (`docs/architecture.md` 13.6 and 13.27).
//!
//! FerroSMART keeps a launch only while it can be redeemed, so the page
//! reads what the trail recorded of each: its registration, its use and
//! each refusal, with the EHR, the app and the resource server the record
//! names. No record holds the launch value or its context, and FerroSMART
//! holds no demographics, so a row names no patient. No specification
//! governs the shape: our own design.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The events of a launch, the trail's `event` codes.
pub const LAUNCH_EVENTS: [&str; 3] = ["launch-registered", "launch-redeemed", "launch-refused"];

/// What a launch record says happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum Step {
    /// An EHR registered a launch at `POST /launch`.
    #[serde(rename = "launch-registered")]
    Registered,
    /// An app used a launch at the authorization endpoint.
    #[serde(rename = "launch-redeemed")]
    Redeemed,
    /// FerroSMART refused a launch's registration or its use.
    #[serde(rename = "launch-refused")]
    Refused,
}

/// One detail FerroSMART wrote into a record.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Written {
    /// What it is, such as `ehr` or `app`.
    pub name: String,
    /// Its value.
    pub value: String,
}

/// One launch record as `GET /admin/audit` writes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LaunchEntry {
    /// The record's id.
    pub id: i64,
    /// When it happened.
    pub recorded_at: String,
    /// What happened.
    pub event: Step,
    /// The details FerroSMART wrote.
    #[serde(default)]
    pub details: Vec<Written>,
}

/// `GET /admin/audit` over the launch events, as written.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LaunchPage {
    /// How many records match.
    pub total: u64,
    /// The records of the page.
    pub events: Vec<LaunchEntry>,
}

/// A client a row names: its id and, while it is registered, its name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Party {
    /// The client id.
    pub client_id: String,
    /// The name it is registered under.
    pub name: Option<String>,
}

/// One row of the page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchRow {
    /// The record's id, which the row links to in the audit trail.
    pub id: i64,
    /// When it happened.
    pub recorded_at: String,
    /// What happened.
    pub step: Step,
    /// The EHR that registered or signed the launch.
    pub ehr: Option<Party>,
    /// The app the launch is for.
    pub app: Option<Party>,
    /// The resource server the launch is for.
    pub resource: Option<String>,
    /// The rule a refused launch broke.
    pub reason: Option<String>,
}

impl LaunchRow {
    /// The row of `entry`, each client named from `names`, the registered
    /// clients by id.
    #[must_use]
    pub fn new(entry: LaunchEntry, names: &BTreeMap<String, String>) -> Self {
        let written = |name: &str| {
            entry
                .details
                .iter()
                .find(|detail| detail.name == name)
                .map(|detail| detail.value.clone())
        };
        let party = |name: &str| {
            written(name).map(|client_id| Party {
                name: names.get(&client_id).cloned(),
                client_id,
            })
        };
        Self {
            ehr: party("ehr"),
            app: party("app"),
            resource: written("resource"),
            reason: written("reason"),
            id: entry.id,
            recorded_at: entry.recorded_at,
            step: entry.event,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    #[expect(clippy::disallowed_types, reason = "the admin API's record is JSON")]
    fn a_row_names_the_ehr_and_the_app_by_their_registered_names() {
        let entry: LaunchEntry = serde_json::from_value(json!({
            "id": 41,
            "recorded_at": "2026-12-18T14:07:12Z",
            "event": "launch-redeemed",
            "outcome": "0",
            "client_id": "ward-board",
            "details": [
                { "name": "ehr", "value": "acme-ehr" },
                { "name": "app", "value": "ward-board" },
                { "name": "resource", "value": "https://fhir.example.org" },
                { "name": "form", "value": "registered" },
            ],
        }))
        .expect("a launch record");
        let names = BTreeMap::from([(String::from("ward-board"), String::from("Ward Board"))]);
        let row = LaunchRow::new(entry, &names);
        assert_eq!(Step::Redeemed, row.step);
        assert_eq!(
            Some(Party {
                client_id: String::from("acme-ehr"),
                name: None,
            }),
            row.ehr,
            "a client no longer registered keeps its id"
        );
        assert_eq!(
            Some("Ward Board"),
            row.app.and_then(|app| app.name).as_deref()
        );
        assert_eq!(Some("https://fhir.example.org"), row.resource.as_deref());
        assert_eq!(None, row.reason);
    }

    #[test]
    #[expect(clippy::disallowed_types, reason = "the admin API's record is JSON")]
    fn a_refused_launch_names_the_rule_it_broke() {
        let entry: LaunchEntry = serde_json::from_value(json!({
            "id": 42,
            "recorded_at": "2026-12-18T14:03:47Z",
            "event": "launch-refused",
            "outcome": "4",
            "details": [
                { "name": "error", "value": "invalid_request" },
                { "name": "reason", "value": "the launch was used before" },
                { "name": "app", "value": "ward-board" },
            ],
        }))
        .expect("a launch record");
        let row = LaunchRow::new(entry, &BTreeMap::new());
        assert_eq!(Step::Refused, row.step);
        assert_eq!(Some("the launch was used before"), row.reason.as_deref());
        assert_eq!(
            None, row.ehr,
            "a refusal before the EHR authenticated names none"
        );
    }

    #[test]
    #[expect(clippy::disallowed_types, reason = "the admin API's record is JSON")]
    fn a_record_of_another_event_is_no_launch_record() {
        let read = serde_json::from_value::<LaunchEntry>(json!({
            "id": 43,
            "recorded_at": "2026-12-18T14:03:47Z",
            "event": "token",
            "outcome": "0",
        }));
        assert!(read.is_err(), "the page reads launch records alone");
    }

    #[test]
    fn the_launch_events_are_the_steps_a_row_reads() {
        for event in LAUNCH_EVENTS {
            assert!(
                serde_json::from_value::<Step>(json!(event)).is_ok(),
                "{event}"
            );
        }
    }
}
