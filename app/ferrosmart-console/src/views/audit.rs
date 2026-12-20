// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The audit trail's documents as the admin API writes them
//! (`docs/architecture.md` 13.27), and what of them the pages show.
//!
//! The trail answers who did what, so a row names the person by their
//! FerroSMART subject and the app by its name. Of a record's `AuditEvent`
//! the event page shows the outcome's words, the address the request came
//! from and the details FerroSMART wrote, never the request itself. No
//! specification governs the shape: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "a record's AuditEvent is a FHIR document whose members take any JSON type"
)]

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One record of the trail.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all(serialize = "camelCase"))]
pub struct AuditEntry {
    /// The record's id.
    pub id: i64,
    /// When the action ended.
    pub recorded_at: String,
    /// The event, such as `token`, `login` or `grant-revoked`.
    pub event: String,
    /// The `AuditEvent.outcome` code.
    pub outcome: String,
    /// The person the record names, by their FerroSMART subject.
    pub subject: Option<String>,
    /// The client the record names.
    pub client_id: Option<String>,
    /// The name the client is registered under, while it is registered.
    pub client_name: Option<String>,
}

/// `GET /admin/audit` as written.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AuditPage {
    /// How many records match.
    pub total: u64,
    /// The records of the page.
    pub events: Vec<AuditEntry>,
}

/// `GET /admin/audit/{id}` as written.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct AuditRecord {
    /// The record.
    #[serde(flatten)]
    pub entry: AuditEntry,
    /// The FHIR R4 `AuditEvent`.
    pub document: Value,
    /// When the Audit Record Repository took it.
    pub delivered_at: Option<String>,
    /// When the Audit Record Repository refused it.
    pub refused_at: Option<String>,
}

/// Where a record stands with the Audit Record Repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum Delivery {
    /// FerroSMART keeps it and no repository took or refused it.
    Kept,
    /// The repository took it.
    Sent {
        /// When.
        at: String,
    },
    /// The repository refused it, and FerroSMART keeps it for an operator.
    Refused {
        /// When.
        at: String,
    },
}

/// One detail FerroSMART wrote into a record, such as a grant id or a
/// count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Detail {
    /// What it is.
    pub name: String,
    /// Its value.
    pub value: String,
}

/// The event page's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEventShown {
    /// The record.
    #[serde(flatten)]
    pub entry: AuditEntry,
    /// The words of the outcome, when the record has them.
    pub description: Option<String>,
    /// The address the request came from.
    pub address: Option<String>,
    /// The details FerroSMART wrote.
    pub details: Vec<Detail>,
    /// Where it stands with the repository.
    pub delivery: Delivery,
}

impl From<AuditRecord> for AuditEventShown {
    fn from(record: AuditRecord) -> Self {
        let document = &record.document;
        let text = |value: &Value| value.as_str().map(str::to_owned);
        // NOTE: FHIR R4 AuditEvent.agent: the requestor's network address is where the
        // request came from; another agent's names FerroSMART's own endpoint.
        let address = document
            .get("agent")
            .and_then(Value::as_array)
            .and_then(|agents| {
                agents
                    .iter()
                    .filter(|agent| agent.get("requestor") == Some(&Value::Bool(true)))
                    .find_map(|agent| agent.pointer("/network/address").and_then(text))
            });
        // NOTE: FHIR R4 AuditEvent.entity.detail: only a string value is a detail
        // FerroSMART wrote; a base64 value is the request itself, which the page leaves out.
        let details = document
            .get("entity")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|entity| entity.get("detail").and_then(Value::as_array))
            .flatten()
            .filter_map(|detail| {
                Some(Detail {
                    name: detail.get("type").and_then(text)?,
                    value: detail.get("valueString").and_then(text)?,
                })
            })
            .collect();
        let delivery = match (record.refused_at, record.delivered_at) {
            (Some(at), _) => Delivery::Refused { at },
            (None, Some(at)) => Delivery::Sent { at },
            (None, None) => Delivery::Kept,
        };
        Self {
            description: document.get("outcomeDesc").and_then(text),
            address,
            details,
            delivery,
            entry: record.entry,
        }
    }
}

/// An app the trail's App filter offers.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all(serialize = "camelCase"))]
pub struct AppChoice {
    /// The app's client id, which the filter sends.
    pub client_id: String,
    /// The app's name.
    pub client_name: String,
}

/// `GET /admin/clients` as the App filter reads it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Clients {
    /// The registered clients.
    pub clients: Vec<AppChoice>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn record(
        document: Value,
        delivered_at: Option<&str>,
        refused_at: Option<&str>,
    ) -> AuditRecord {
        AuditRecord {
            entry: AuditEntry {
                id: 7,
                recorded_at: String::from("2026-12-18T14:07:31Z"),
                event: String::from("grant-revoked"),
                outcome: String::from("0"),
                subject: Some(String::from("synthetic-subject")),
                client_id: Some(String::from("admin")),
                client_name: None,
            },
            document,
            delivered_at: delivered_at.map(str::to_owned),
            refused_at: refused_at.map(str::to_owned),
        }
    }

    #[test]
    fn the_event_page_shows_the_requestor_s_address_and_the_written_details_alone() {
        let document = json!({
            "resourceType": "AuditEvent",
            "outcomeDesc": "the grant is revoked",
            "agent": [
                { "requestor": false, "network": { "address": "https://smart.example.org/revoke" } },
                { "requestor": true, "network": { "address": "192.0.2.10" } },
            ],
            "entity": [
                { "detail": [
                    { "type": "grant", "valueString": "G-1" },
                    { "type": "request", "valueBase64Binary": "c2VjcmV0" },
                ] },
            ],
        });
        let shown = AuditEventShown::from(record(document, None, None));
        assert_eq!(Some("192.0.2.10"), shown.address.as_deref());
        assert_eq!(Some("the grant is revoked"), shown.description.as_deref());
        assert_eq!(
            vec![Detail {
                name: String::from("grant"),
                value: String::from("G-1"),
            }],
            shown.details,
            "a base64 value is left out"
        );
        assert_eq!(Delivery::Kept, shown.delivery);
    }

    #[test]
    fn a_refusal_by_the_repository_outranks_an_earlier_delivery() {
        let at = "2026-12-18T14:07:32Z";
        let shown = AuditEventShown::from(record(json!({}), Some(at), Some(at)));
        assert_eq!(Delivery::Refused { at: at.to_owned() }, shown.delivery);
        let shown = AuditEventShown::from(record(json!({}), Some(at), None));
        assert_eq!(Delivery::Sent { at: at.to_owned() }, shown.delivery);
    }
}
