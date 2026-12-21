// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The identity providers and the signing keys as the admin API writes
//! them (`docs/architecture.md` 13.8, 13.11 and 13.27), and what of them
//! the Trust pages show.
//!
//! Of `GET /admin/upstreams` a page gets each provider's names, issuer,
//! apps and documents with when each was read, whether it read and when
//! its certificates or its list end, never a failure's text. Of
//! `GET /admin/keys` it gets each key's names, size, state and times,
//! never the key; the public key set is shown as FerroSMART serves it.

use serde::{Deserialize, Serialize};

use crate::views::policy::ProviderClaims;

/// One document of a provider as `GET /admin/upstreams` reports it.
#[derive(Debug, Clone, Deserialize)]
pub struct DocumentRead {
    /// `openid_configuration`, `jwks`, `saml_metadata` or
    /// `pid_providers_list`.
    pub document: String,
    /// When it was last read.
    pub read_at: String,
    /// Whether the last read succeeded.
    pub ok: bool,
    /// When a SAML provider's metadata last read well.
    pub last_good_read_at: Option<String>,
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
    /// Its issuer, entity ID or wallet verifier.
    pub issuer: String,
    /// The apps whose people may log in through it.
    #[serde(default)]
    pub clients: Vec<String>,
    /// Its documents.
    pub documents: Vec<DocumentRead>,
}

impl UpstreamRead {
    /// Whether every document read.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.documents.iter().all(|document| document.ok)
    }

    /// When the first certificate of any document ends.
    #[must_use]
    pub fn certificates_end(&self) -> Option<String> {
        self.documents
            .iter()
            .flat_map(|document| document.certificates_expire_at.iter())
            .min()
            .cloned()
    }

    /// When the first document, or list, stops holding.
    #[must_use]
    pub fn valid_until(&self) -> Option<String> {
        self.documents
            .iter()
            .filter_map(|document| document.valid_until.as_ref())
            .min()
            .cloned()
    }
}

/// `GET /admin/upstreams`.
#[derive(Debug, Clone, Deserialize)]
pub struct Upstreams {
    /// Every provider, in configuration order.
    pub upstreams: Vec<UpstreamRead>,
}

/// A provider's document as the pages show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentShown {
    /// Which document it is.
    pub document: String,
    /// When it was last read.
    pub read_at: String,
    /// Whether that read succeeded.
    pub ok: bool,
    /// When it last read well, for a SAML provider's metadata.
    pub last_good_read_at: Option<String>,
    /// When its first certificate ends.
    pub certificates_end: Option<String>,
    /// Until when it holds.
    pub valid_until: Option<String>,
}

impl From<DocumentRead> for DocumentShown {
    fn from(read: DocumentRead) -> Self {
        Self {
            document: read.document,
            read_at: read.read_at,
            ok: read.ok,
            last_good_read_at: read.last_good_read_at,
            certificates_end: read.certificates_expire_at.into_iter().min(),
            valid_until: read.valid_until,
        }
    }
}

/// A provider as the Identity providers pages show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderShown {
    /// The provider's name.
    pub name: String,
    /// The words the chooser shows.
    pub label: String,
    /// `oidc`, `saml` or `openid4vp`.
    pub protocol: String,
    /// Its issuer, entity ID or wallet verifier.
    pub issuer: String,
    /// Whether every document read.
    pub ok: bool,
    /// When its first certificate ends.
    pub certificates_end: Option<String>,
    /// When its document, or its list, stops holding.
    pub valid_until: Option<String>,
    /// The apps whose people may log in through it.
    pub clients: Vec<String>,
    /// Its documents.
    pub documents: Vec<DocumentShown>,
    /// The claims its roles are read from.
    pub role_claims: Vec<String>,
    /// The claim its `fhirUser` is read from, if any.
    pub fhir_user_claim: Option<String>,
}

impl ProviderShown {
    /// The provider `read` describes, with where `claims` say it carries
    /// roles and `fhirUser`.
    #[must_use]
    pub fn new(read: UpstreamRead, claims: Option<ProviderClaims>) -> Self {
        let (role_claims, fhir_user_claim) = claims.map_or((Vec::new(), None), |claims| {
            (claims.role_claims, claims.fhir_user_claim)
        });
        Self {
            ok: read.ok(),
            certificates_end: read.certificates_end(),
            valid_until: read.valid_until(),
            name: read.name,
            label: read.label,
            protocol: read.protocol,
            issuer: read.issuer,
            clients: read.clients,
            documents: read
                .documents
                .into_iter()
                .map(DocumentShown::from)
                .collect(),
            role_claims,
            fhir_user_claim,
        }
    }
}

/// The public half of a signing key, of which the pages show the names
/// and the size.
#[derive(Debug, Clone, Deserialize)]
pub struct PublicKey {
    /// Its key type.
    pub kty: Option<String>,
    /// The algorithm it signs with.
    pub alg: Option<String>,
    /// Its key id.
    pub kid: Option<String>,
    /// An elliptic curve or Edwards key's curve.
    pub crv: Option<String>,
    /// An RSA key's modulus, base64url with no padding.
    pub n: Option<String>,
}

impl PublicKey {
    /// An RSA key's size in bits: its modulus' octets (RFC 7518 §6.3.1.1
    /// writes them with no leading zero) times eight.
    #[must_use]
    pub fn bits(&self) -> Option<usize> {
        // NOTE: RFC 7515 §2, base64url carries six bits a character with no padding.
        self.n.as_ref().map(|n| {
            let carried = n.len().saturating_mul(6);
            carried.saturating_sub(carried % 8)
        })
    }
}

/// Where a key stands in its rotation: the times `GET /admin/keys` names.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all(serialize = "camelCase"))]
pub struct KeyTimes {
    /// When it was first published.
    pub published_at: Option<String>,
    /// When it began to sign.
    pub active_at: Option<String>,
    /// When it stopped signing.
    pub retiring_at: Option<String>,
    /// The active key: when it hands over.
    pub signs_until: Option<String>,
    /// The next key: when it takes over.
    pub signs_from: Option<String>,
    /// The retiring key: when it stops being published.
    pub retires_at: Option<String>,
}

/// One key as `GET /admin/keys` reports it.
#[derive(Debug, Clone, Deserialize)]
pub struct KeyRead {
    /// `active`, `next` or `retiring`.
    pub state: String,
    /// Its public half.
    pub jwk: PublicKey,
    /// Where it stands in its rotation.
    #[serde(flatten)]
    pub times: KeyTimes,
}

/// `GET /admin/keys`.
#[derive(Debug, Clone, Deserialize)]
pub struct KeyRing {
    /// How long a key signs before the next one takes over, in seconds.
    pub rotation_period: u64,
    /// How long a key stays published after it stops signing, in seconds.
    pub retirement: u64,
    /// Every key of every ring.
    pub keys: Vec<KeyRead>,
}

/// A signing key as the Signing keys pages show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyShown {
    /// `active`, `next` or `retiring`.
    pub state: String,
    /// The algorithm it signs with.
    pub alg: Option<String>,
    /// Its key id, its RFC 7638 thumbprint unless the file names another.
    pub kid: Option<String>,
    /// Its key type.
    pub kty: Option<String>,
    /// An RSA key's size in bits.
    pub bits: Option<usize>,
    /// An elliptic curve or Edwards key's curve.
    pub curve: Option<String>,
    /// Where it stands in its rotation.
    #[serde(flatten)]
    pub times: KeyTimes,
}

impl From<KeyRead> for KeyShown {
    fn from(read: KeyRead) -> Self {
        Self {
            bits: read.jwk.bits(),
            state: read.state,
            alg: read.jwk.alg,
            kid: read.jwk.kid,
            kty: read.jwk.kty,
            curve: read.jwk.crv,
            times: read.times,
        }
    }
}

/// The rotation as the Signing keys pages show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rotation {
    /// How long a key signs, in seconds.
    pub period: u64,
    /// How long a key stays published after it stops signing, in seconds.
    pub retirement: u64,
}

impl From<&KeyRing> for Rotation {
    fn from(keys: &KeyRing) -> Self {
        Self {
            period: keys.rotation_period,
            retirement: keys.retirement,
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the cases write FerroSMART's answers inline as JSON"
)]
mod tests {
    use super::*;

    #[test]
    fn a_provider_keeps_its_documents_and_drops_their_failure_text() {
        let read: UpstreamRead = serde_json::from_value(serde_json::json!({
            "name": "partner",
            "label": "Partner region login",
            "protocol": "saml",
            "issuer": "https://idp.example.org/saml",
            "clients": ["ward-board"],
            "documents": [
                { "document": "saml_metadata", "read_at": "2026-12-20T06:00:00Z", "ok": false,
                  "error": "synthetic failure", "last_good_read_at": "2026-12-19T06:00:00Z",
                  "valid_until": "2027-01-10T00:00:00Z",
                  "certificates_expire_at": ["2026-12-30T00:00:00Z", "2027-06-01T00:00:00Z"] }
            ]
        }))
        .expect("the provider reads");
        let shown = serde_json::to_value(ProviderShown::new(read, None)).expect("it serializes");
        assert_eq!(serde_json::json!(false), shown["ok"]);
        assert_eq!(
            serde_json::json!("2026-12-30T00:00:00Z"),
            shown["certificatesEnd"]
        );
        assert_eq!(
            serde_json::json!("2026-12-19T06:00:00Z"),
            shown["documents"][0]["lastGoodReadAt"]
        );
        assert!(
            !shown.to_string().contains("synthetic failure"),
            "no failure text reaches a prop"
        );
    }

    #[test]
    fn a_key_keeps_its_names_size_and_times_and_drops_its_material() {
        let read: KeyRead = serde_json::from_value(serde_json::json!({
            "state": "active",
            "jwk": { "kty": "RSA", "alg": "RS256", "kid": "k1", "n": "A".repeat(512), "e": "AQAB" },
            "published_at": "2026-11-11T00:00:00Z",
            "active_at": "2026-11-14T00:00:00Z",
            "signs_until": "2027-02-09T00:00:00Z",
        }))
        .expect("the key reads");
        let shown = serde_json::to_value(KeyShown::from(read)).expect("it serializes");
        assert_eq!(serde_json::json!(3072), shown["bits"]);
        assert_eq!(
            serde_json::json!("2027-02-09T00:00:00Z"),
            shown["signsUntil"]
        );
        assert!(
            !shown.to_string().contains("AAAA"),
            "the modulus never reaches a prop"
        );
    }
}
