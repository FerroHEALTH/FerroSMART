// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The overview's documents as the admin API writes them
//! (`docs/architecture.md` 13.27), and what of them the page shows.
//!
//! `GET /admin/overview` holds counts and times alone and reaches the page
//! as written. Of `GET /admin/upstreams` the page gets each provider's
//! name, protocol, whether its documents read and when its certificates or
//! its list end, never a failure's text; of `GET /admin/keys` each key's
//! state, algorithm and id, never the key.

use serde::{Deserialize, Serialize};

/// Two counts over the same 24 hours a week apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct Window {
    /// The last 24 hours.
    pub last_24h: u64,
    /// The same 24 hours a week before.
    pub week_before: u64,
}

/// The clients registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct Clients {
    /// Every client.
    pub registered: u64,
    /// The disabled ones among them.
    pub disabled: u64,
}

/// The live grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct Grants {
    /// Every live grant.
    pub live: u64,
    /// The ones with offline access among them.
    pub offline: u64,
}

/// The EHR launches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct Launches {
    /// Over the last 24 hours.
    pub last_24h: u64,
}

/// The tokens issued over one period, oldest point first.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Series {
    /// `24h`, `7d` or `30d`.
    pub period: String,
    /// When the first point starts.
    pub from: Option<String>,
    /// How many hours each point counts.
    pub step_hours: u32,
    /// The count of each point.
    pub counts: Vec<u64>,
}

/// `GET /admin/overview`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Overview {
    /// The clients.
    pub clients: Clients,
    /// The people holding a live grant.
    pub people: u64,
    /// The live grants.
    pub grants: Grants,
    /// The sign-ins.
    pub sign_ins: Window,
    /// The tokens issued.
    pub tokens: Window,
    /// The token requests refused.
    pub refused: Window,
    /// The EHR launches.
    pub launches: Launches,
    /// The tokens issued per period.
    pub issued: Vec<Series>,
}

/// One document of a provider as `GET /admin/upstreams` reports it.
#[derive(Debug, Clone, Deserialize)]
pub struct DocumentRead {
    /// Whether the last read succeeded.
    pub ok: bool,
    /// When each certificate of the document ends, earliest first.
    #[serde(default)]
    pub certificates_expire_at: Vec<String>,
    /// Until when the document, or the list, holds.
    pub valid_until: Option<String>,
}

/// One provider as `GET /admin/upstreams` reports it.
#[derive(Debug, Clone, Deserialize)]
pub struct UpstreamRead {
    /// The provider's name.
    pub name: String,
    /// The words the chooser shows.
    pub label: String,
    /// `oidc`, `saml` or `openid4vp`.
    pub protocol: String,
    /// Its documents.
    pub documents: Vec<DocumentRead>,
}

/// `GET /admin/upstreams`.
#[derive(Debug, Clone, Deserialize)]
pub struct Upstreams {
    /// Every provider, in configuration order.
    pub upstreams: Vec<UpstreamRead>,
}

/// A provider as the overview shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Provider {
    /// The provider's name.
    pub name: String,
    /// The words the chooser shows.
    pub label: String,
    /// `oidc`, `saml` or `openid4vp`.
    pub protocol: String,
    /// Whether every document read.
    pub ok: bool,
    /// When its first certificate ends.
    pub certificates_end: Option<String>,
    /// When its document, or its list, stops holding.
    pub valid_until: Option<String>,
}

impl From<UpstreamRead> for Provider {
    fn from(read: UpstreamRead) -> Self {
        let earliest = |times: Vec<String>| times.into_iter().min();
        let ok = read.documents.iter().all(|document| document.ok);
        let certificates_end = earliest(
            read.documents
                .iter()
                .flat_map(|document| document.certificates_expire_at.iter().cloned())
                .collect(),
        );
        let valid_until = earliest(
            read.documents
                .iter()
                .filter_map(|document| document.valid_until.clone())
                .collect(),
        );
        Self {
            name: read.name,
            label: read.label,
            protocol: read.protocol,
            ok,
            certificates_end,
            valid_until,
        }
    }
}

/// The public half of a signing key, of which the page shows the names.
#[derive(Debug, Clone, Deserialize)]
pub struct PublicKey {
    /// The algorithm it signs with.
    pub alg: Option<String>,
    /// Its key id.
    pub kid: Option<String>,
}

/// One key as `GET /admin/keys` reports it.
#[derive(Debug, Clone, Deserialize)]
pub struct KeyRead {
    /// `active`, `next` or `retiring`.
    pub state: String,
    /// Its public half.
    pub jwk: PublicKey,
}

/// `GET /admin/keys`.
#[derive(Debug, Clone, Deserialize)]
pub struct Keys {
    /// Every key of every ring.
    pub keys: Vec<KeyRead>,
}

/// A signing key as the overview shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Key {
    /// `active`, `next` or `retiring`.
    pub state: String,
    /// The algorithm it signs with.
    pub alg: Option<String>,
    /// Its key id.
    pub kid: Option<String>,
}

impl From<KeyRead> for Key {
    fn from(read: KeyRead) -> Self {
        Self {
            state: read.state,
            alg: read.jwk.alg,
            kid: read.jwk.kid,
        }
    }
}

/// A part of the page read on its own: what it holds, or the status the
/// console would have answered for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum Part<T> {
    /// The read succeeded.
    Read {
        /// What it holds.
        items: Vec<T>,
    },
    /// The read failed.
    Failed {
        /// The status, `401`, `403` or `503`.
        status: u16,
    },
}

#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the cases write FerroSMART's answers inline as JSON"
)]
mod tests {
    use super::*;

    #[test]
    fn a_provider_is_failing_when_one_document_failed_and_ends_at_its_first_certificate() {
        let read: UpstreamRead = serde_json::from_value(serde_json::json!({
            "name": "hospital",
            "label": "Hospital account",
            "protocol": "oidc",
            "issuer": "https://idp.example.org",
            "clients": ["ward-board"],
            "documents": [
                { "document": "openid_configuration", "read_at": "2026-12-20T10:00:00Z", "ok": true },
                { "document": "jwks", "read_at": "2026-12-20T10:00:00Z", "ok": false,
                  "error": "synthetic failure",
                  "certificates_expire_at": ["2027-03-01T00:00:00Z", "2027-01-05T00:00:00Z"] }
            ]
        }))
        .expect("the document reads");
        let provider = Provider::from(read);
        assert!(!provider.ok, "one failed document fails the provider");
        assert_eq!(
            Some("2027-01-05T00:00:00Z"),
            provider.certificates_end.as_deref()
        );
        assert_eq!(None, provider.valid_until);
    }

    #[test]
    fn a_key_keeps_its_names_and_drops_its_material() {
        let read: KeyRead = serde_json::from_value(serde_json::json!({
            "state": "next",
            "jwk": { "kty": "RSA", "alg": "RS256", "kid": "k2", "n": "AQAB", "e": "AQAB" }
        }))
        .expect("the key reads");
        let key = Key::from(read);
        assert_eq!(
            serde_json::json!({ "state": "next", "alg": "RS256", "kid": "k2" }),
            serde_json::to_value(key).expect("the key serializes")
        );
    }
}
