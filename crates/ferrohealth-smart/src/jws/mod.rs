// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! JSON Web Signature (RFC 7515) over `aws-lc-rs`: the one place the crate
//! signs and verifies a JWS, for every [`algorithm::Algorithm`] the family
//! uses, ML-DSA (RFC 9964) among them.
//!
//! A verifier names the algorithms it accepts, reads the header's `alg`
//! against them, and verifies with a key that may be used for that
//! algorithm alone ([`jwk::Jwk::verifies`]), so neither `none` nor an
//! algorithm confusion verifies a token (RFC 8725 §3.1, §3.2). The
//! segments of a JWS can also be read without checking its signature
//! by a caller that selects a key by the payload's `iss`
//! (RFC 7519 §7.2), or reads a value an upstream verified.
//!
//! Before its signature is checked, no segment longer than
//! [`SEGMENT_LIMIT`] is decoded, and a segment is read only for the members
//! the reader names, never into a `serde_json::Value`.

#![cfg_attr(
    resource_server,
    expect(
        clippy::disallowed_types,
        reason = "a JOSE header, a JWK and a JWT claim set are JSON objects whose members take any JSON type (RFC 7515, RFC 7517, RFC 7519)"
    )
)]

pub mod algorithm;
#[cfg(resource_server)]
pub mod claims;
#[cfg(resource_server)]
pub mod compact;
#[cfg(resource_server)]
pub mod jwk;
#[cfg(resource_server)]
pub mod key;
#[cfg(resource_server)]
pub(crate) mod member;

#[cfg(resource_server)]
use base64::Engine as _;
#[cfg(resource_server)]
use serde_json::Map;
#[cfg(resource_server)]
use serde_json::Value;

#[cfg(resource_server)]
/// A JWS that cannot be read, signed or verified.
///
/// No variant carries the token, a key or a claim value.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum JwsError {
    /// The token is not three base64url segments, or its header is no JSON
    /// object of members of their form.
    #[error("the JWS is not a compact serialization with a JSON header")]
    Malformed,
    /// The header's `alg` is no [`algorithm::Algorithm`]: `none`, a symmetric
    /// algorithm or an unknown one.
    #[error("the JWS names an algorithm this crate does not verify")]
    Algorithm,
    /// The header lists `crit` extensions, none of which this reader
    /// understands (RFC 7515 §4.1.11).
    #[error("the JWS header lists critical extensions")]
    Critical,
    /// The header's `jwk` is no public key of a supported type.
    #[error("the JWS header's jwk is not a supported public key")]
    HeaderKey {
        /// Why the key was refused.
        #[source]
        source: jwk::JwkError,
    },
    /// The key may not sign or verify under the algorithm.
    #[error("the key may not be used with {algorithm}")]
    KeyAlgorithm {
        /// The algorithm.
        algorithm: algorithm::Algorithm,
    },
    /// The signature does not verify.
    #[error("the JWS signature does not verify")]
    Signature,
    /// The verified payload is no JSON object, or repeats a name.
    #[error("the JWS payload is not a JSON object")]
    Payload,
    /// The claims could not be serialized.
    #[error("the claims could not be serialized")]
    Claims {
        /// What the serializer reported.
        #[source]
        source: serde_json::Error,
    },
    /// The signer failed.
    #[error("the JWS could not be signed")]
    Sign,
    /// A segment is longer than [`SEGMENT_LIMIT`].
    #[error("a JWS segment is longer than {SEGMENT_LIMIT} characters")]
    TooLong,
}

/// The longest segment of a compact JWS, in base64url characters, that is
/// decoded before the signature is checked.
///
/// No specification governs this: our own design. RFC 7515 and RFC 7519 set
/// no length. The longest segment the crate writes, an ML-DSA-87 signature
/// (RFC 9964), encodes to 6170 characters, and a header carrying an
/// ML-DSA-87 `jwk` to under 5000. The bound is the 16 KiB the refusal log line
/// already reads of a whole token.
#[cfg(resource_server)]
pub const SEGMENT_LIMIT: usize = 16 * 1024;

/// Returns the octets the base64url `text` of one segment encodes (RFC 7515
/// §2).
///
/// # Errors
///
/// Returns [`JwsError::TooLong`] for text longer than [`SEGMENT_LIMIT`],
/// checked before decoding, and [`JwsError::Malformed`] for text that is no
/// base64url without padding.
#[cfg(resource_server)]
pub(crate) fn segment(text: &str) -> Result<Vec<u8>, JwsError> {
    if text.len() > SEGMENT_LIMIT {
        return Err(JwsError::TooLong);
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_malformed| JwsError::Malformed)
}

/// The payload members read before a signature is checked.
#[cfg(resource_server)]
#[derive(Debug, Default, serde::Deserialize)]
struct UnverifiedClaims {
    /// The `iss` claim (RFC 7519 §4.1.1).
    #[serde(default)]
    iss: member::Member,
}

/// Returns the `T` the JSON object payload `octets` encode.
///
/// # Errors
///
/// Returns [`JwsError::Payload`] for a payload that is no JSON object or
/// repeats a member `T` names.
#[cfg(resource_server)]
fn read_payload<T: serde::de::DeserializeOwned>(octets: &[u8]) -> Result<T, JwsError> {
    serde_json::from_slice::<member::Object<T>>(octets)
        .map(|object| object.0)
        .map_err(|_unread| JwsError::Payload)
}

/// Returns the `iss` of the payload `octets` encode, read without checking
/// anything; `None` when the payload names no `iss` or names one that is no
/// string (RFC 7519 §7.2, step 10 names the claims after the signature).
///
/// # Errors
///
/// Returns [`JwsError::Payload`] for a payload that is no JSON object or
/// repeats `iss`.
#[cfg(resource_server)]
pub(crate) fn unverified_issuer(octets: &[u8]) -> Result<Option<String>, JwsError> {
    Ok(read_payload::<UnverifiedClaims>(octets)?
        .iss
        .nullable_text()
        .ok()
        .flatten())
}

/// Returns the JSON object one `segment` of a compact JWS encodes, its
/// header or its payload, each base64url without padding (RFC 7515 §2,
/// §7.1); `None` for a segment longer than [`SEGMENT_LIMIT`], checked
/// before decoding, or that is not base64url or not an object.
///
/// Only a token an upstream issued or verified is read this way: every claim
/// is needed, and an unverified one is read by [`unverified_issuer`].
#[cfg(resource_server)]
pub(crate) fn object(text: &str) -> Option<Map<String, Value>> {
    serde_json::from_slice(&segment(text).ok()?).ok()
}

#[cfg(all(feature = "axum", resource_server))]
/// The longest token whose header and payload a refusal log line reads.
const NAMED_TOKEN_LIMIT: usize = 16 * 1024;

#[cfg(all(feature = "axum", resource_server))]
/// The longest value a refusal log line names.
const NAMED_VALUE_LIMIT: usize = 256;

#[cfg(all(feature = "axum", resource_server))]
/// What a refusal log line names of a token, read without checking
/// anything: its `iss`, its client (`client_id`, else `azp`) and its
/// header's `kid`, each only when it is visible ASCII of a bounded length.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Named {
    /// The `iss` claim.
    pub(crate) issuer: Option<String>,
    /// The `client_id` claim, else the `azp` claim.
    pub(crate) client_id: Option<String>,
    /// The header's `kid`.
    pub(crate) kid: Option<String>,
}

#[cfg(all(feature = "axum", resource_server))]
/// The payload members a refusal log line names.
#[derive(Debug, Default, serde::Deserialize)]
struct NamedClaims {
    /// The `iss` claim (RFC 7519 §4.1.1).
    #[serde(default)]
    iss: member::Member,
    /// The `client_id` claim (RFC 9068 §2.2).
    #[serde(default)]
    client_id: member::Member,
    /// The `azp` claim (OpenID Connect Core 1.0 §2).
    #[serde(default)]
    azp: member::Member,
}

#[cfg(all(feature = "axum", resource_server))]
/// The header members a refusal log line names.
#[derive(Debug, Default, serde::Deserialize)]
struct NamedHeader {
    /// The `kid` (RFC 7515 §4.1.4).
    #[serde(default)]
    kid: member::Member,
}

#[cfg(all(feature = "axum", resource_server))]
impl Named {
    /// Returns what `token` names, empty for anything that is not a compact
    /// JWS within the bound.
    pub(crate) fn of(token: &str) -> Self {
        let mut segments = token.split('.');
        let (Some(header), Some(payload), Some(_), None) = (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ) else {
            return Self::default();
        };
        if token.len() > NAMED_TOKEN_LIMIT {
            return Self::default();
        }
        let header = segment(header)
            .ok()
            .and_then(|octets| serde_json::from_slice::<member::Object<NamedHeader>>(&octets).ok())
            .map_or_default(|object| object.0);
        let payload = segment(payload)
            .ok()
            .and_then(|octets| read_payload::<NamedClaims>(&octets).ok())
            .unwrap_or_default();
        let text = |member: member::Member| {
            member.nullable_text().ok().flatten().filter(|value| {
                !value.is_empty()
                    && value.len() <= NAMED_VALUE_LIMIT
                    && value.bytes().all(|byte| byte.is_ascii_graphic())
            })
        };
        let client_id = text(payload.client_id);
        Self {
            issuer: text(payload.iss),
            client_id: client_id.or_else(|| text(payload.azp)),
            kid: text(header.kid),
        }
    }
}

#[cfg(all(test, resource_server))]
mod tests {
    #[cfg(all(feature = "axum", resource_server))]
    use super::Named;
    use super::object;

    #[cfg(all(feature = "axum", resource_server))]
    #[test]
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    fn a_refused_token_names_its_issuer_client_and_key_only() {
        use base64::Engine as _;
        let encode = |value: serde_json::Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string())
        };
        let token = format!(
            "{}.{}.c2ln",
            encode(serde_json::json!({"alg": "ES256", "kid": "k1"})),
            encode(serde_json::json!({
                "iss": "https://as.example.org",
                "azp": "app",
                "sub": "someone",
                "name": "A Person"
            }))
        );
        let named = Named::of(&token);
        assert_eq!(Some("https://as.example.org"), named.issuer.as_deref());
        assert_eq!(Some("app"), named.client_id.as_deref());
        assert_eq!(Some("k1"), named.kid.as_deref());
        let forged = format!(
            "{}.{}.c2ln",
            encode(serde_json::json!({"kid": "a\nb"})),
            encode(serde_json::json!({"iss": "x y", "client_id": "c"}))
        );
        let named = Named::of(&forged);
        assert_eq!(None, named.kid, "a control character is left out");
        assert_eq!(None, named.issuer, "a space is left out");
        assert_eq!(Some("c"), named.client_id.as_deref());
        assert_eq!(Named::default(), Named::of("opaque"));
    }

    #[test]
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    fn a_segment_reads_as_the_object_it_encodes() {
        // `{"iss":"https://as.example.org"}`, base64url without padding.
        let read = object("eyJpc3MiOiJodHRwczovL2FzLmV4YW1wbGUub3JnIn0").expect("an object");
        assert_eq!(
            Some("https://as.example.org"),
            read.get("iss").and_then(serde_json::Value::as_str)
        );
    }

    #[test]
    fn a_segment_past_the_limit_reads_as_none_undecoded() {
        use base64::Engine as _;
        // `{}` after leading spaces: 12288 octets encode to exactly the limit.
        let encoded = |octets: usize| {
            let json = format!("{}{{}}", " ".repeat(octets - 2));
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
        };
        let at_limit = encoded(12_288);
        assert_eq!(super::SEGMENT_LIMIT, at_limit.len());
        assert!(object(&at_limit).is_some(), "a segment at the limit reads");
        let past = encoded(12_289);
        assert_eq!(None, object(&past), "{} characters", past.len());
    }

    #[test]
    fn a_segment_that_is_no_base64url_object_reads_as_none() {
        // `[1]` is JSON and no object; `e30=` is `{}` with the padding RFC 7515 §2 omits.
        for segment in ["WzFd", "e30=", "not base64", ""] {
            assert_eq!(None, object(segment), "{segment:?}");
        }
    }
}
