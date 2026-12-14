// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The JWS Compact Serialization (RFC 7515 §7.1): a header, a payload and
//! a signature, each base64url without padding, joined by `.`.
//!
//! A header names its algorithm in `alg`, which must be an [`Algorithm`]
//! (RFC 7515 §4.1.1, RFC 8725 §3.1); a header that lists `crit` extensions
//! is refused, since this reader understands none (RFC 7515 §4.1.11). A
//! header or payload object that repeats a member name is refused (RFC 7515
//! §5.2, RFC 7519 §4). Each segment is bounded by
//! [`SEGMENT_LIMIT`](crate::jws::SEGMENT_LIMIT) before it is decoded, and the
//! header is read only for the members [`Header`] names.

#![expect(
    clippy::disallowed_types,
    reason = "a JOSE header, a JWK and a JWT claim set are JSON objects whose members take any JSON type (RFC 7515, RFC 7517, RFC 7519)"
)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde_json::Map;
use serde_json::Value;

use crate::jws::JwsError;
use crate::jws::algorithm::Algorithm;
use crate::jws::jwk::Jwk;
use crate::jws::jwk::JwkSlot;
use crate::jws::key::SigningKey;
use crate::jws::member::Member;
use crate::jws::member::Object;

/// The JOSE header parameters this crate writes and reads (RFC 7515
/// §4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Header {
    /// The signature algorithm (`alg`, §4.1.1).
    pub alg: Algorithm,
    /// The key id (`kid`, §4.1.4).
    pub kid: Option<String>,
    /// The media type of the whole JWS (`typ`, §4.1.9).
    pub typ: Option<String>,
    /// The media type of the payload (`cty`, §4.1.10).
    pub cty: Option<String>,
    /// The public key the JWS is signed with (`jwk`, §4.1.3).
    pub jwk: Option<Jwk>,
    /// The SHA-256 thumbprint of the signer's X.509 certificate
    /// (`x5t#S256`, §4.1.8).
    pub x5t_s256: Option<String>,
    /// The URL of the JWK Set that holds the signer's key (`jku`, §4.1.2).
    pub jku: Option<String>,
}

/// The header members a reader takes before the signature is checked
/// (RFC 7515 §4.1); every other member is skipped unread.
#[derive(Debug, Default, serde::Deserialize)]
struct HeaderMembers {
    /// `alg` (§4.1.1).
    #[serde(default)]
    alg: Member,
    /// `jku` (§4.1.2).
    #[serde(default)]
    jku: Member,
    /// `jwk` (§4.1.3).
    #[serde(default)]
    jwk: JwkSlot,
    /// `kid` (§4.1.4).
    #[serde(default)]
    kid: Member,
    /// `x5t#S256` (§4.1.8).
    #[serde(default, rename = "x5t#S256")]
    x5t_s256: Member,
    /// `typ` (§4.1.9).
    #[serde(default)]
    typ: Member,
    /// `cty` (§4.1.10).
    #[serde(default)]
    cty: Member,
    /// `crit` (§4.1.11).
    #[serde(default)]
    crit: Member,
}

impl Header {
    /// Returns a header naming `alg` and nothing else.
    #[must_use]
    pub const fn new(alg: Algorithm) -> Self {
        Self {
            alg,
            kid: None,
            typ: None,
            cty: None,
            jwk: None,
            x5t_s256: None,
            jku: None,
        }
    }

    /// Returns the header as a JSON object.
    fn to_members(&self) -> Map<String, Value> {
        let mut members = Map::new();
        members.insert(String::from("alg"), Value::from(self.alg.name()));
        let texts = [
            ("jku", &self.jku),
            ("kid", &self.kid),
            ("typ", &self.typ),
            ("cty", &self.cty),
            ("x5t#S256", &self.x5t_s256),
        ];
        for (name, value) in texts {
            if let Some(value) = value {
                members.insert(name.to_owned(), Value::from(value.as_str()));
            }
        }
        if let Some(jwk) = &self.jwk {
            members.insert(String::from("jwk"), jwk.to_value());
        }
        members
    }

    /// Returns the header the JSON object `octets` encode.
    fn read(octets: &[u8]) -> Result<Self, JwsError> {
        crate::metadata::repeats_no_name(octets).map_err(|_repeats| JwsError::Malformed)?;
        let Object(members) = serde_json::from_slice::<Object<HeaderMembers>>(octets)
            .map_err(|_unread| JwsError::Malformed)?;
        if members.crit.is_present() {
            return Err(JwsError::Critical);
        }
        // NOTE: no specification governs a `null` member: our own design reads it as absent.
        let text = |member: Member| member.nullable_text().map_err(|_other| JwsError::Malformed);
        let alg = text(members.alg)?.ok_or(JwsError::Malformed)?;
        let alg = alg.parse().map_err(|_unknown| JwsError::Algorithm)?;
        let jwk = members
            .jwk
            .into_jwk()
            .map_err(|source| JwsError::HeaderKey { source })?;
        Ok(Self {
            alg,
            kid: text(members.kid)?,
            typ: text(members.typ)?,
            cty: text(members.cty)?,
            jwk,
            x5t_s256: text(members.x5t_s256)?,
            jku: text(members.jku)?,
        })
    }
}

/// Returns the compact JWS of `claims` under `header`, signed by `key`.
///
/// # Errors
///
/// Returns [`JwsError::KeyAlgorithm`] when `header` names another algorithm
/// than `key` signs with, [`JwsError::Claims`] when `claims` do not
/// serialize, and [`JwsError::Sign`] when the signer fails.
pub fn encode(
    header: &Header,
    claims: &impl Serialize,
    key: &SigningKey,
) -> Result<String, JwsError> {
    if header.alg != key.algorithm() {
        return Err(JwsError::KeyAlgorithm {
            algorithm: header.alg,
        });
    }
    let payload = serde_json::to_vec(claims).map_err(|source| JwsError::Claims { source })?;
    let mut token = URL_SAFE_NO_PAD.encode(Value::Object(header.to_members()).to_string());
    token.push('.');
    token.push_str(&URL_SAFE_NO_PAD.encode(payload));
    let signature = key.sign(token.as_bytes())?;
    token.push('.');
    token.push_str(&URL_SAFE_NO_PAD.encode(signature));
    Ok(token)
}

/// A compact JWS read into its parts, its signature not yet checked.
pub struct Unverified<'a> {
    /// The header.
    header: Header,
    /// The header's members as [`Header`] holds them.
    members: Map<String, Value>,
    /// The signing input: the encoded header, `.`, the encoded payload.
    signing_input: &'a str,
    /// The payload.
    payload: Vec<u8>,
    /// The signature.
    signature: Vec<u8>,
}

impl std::fmt::Debug for Unverified<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unverified")
            .field("alg", &self.header.alg)
            .field("kid", &self.header.kid)
            .finish_non_exhaustive()
    }
}

/// Returns the compact JWS `token` read into its parts.
///
/// # Errors
///
/// Returns [`JwsError::TooLong`] for a segment longer than
/// [`SEGMENT_LIMIT`](crate::jws::SEGMENT_LIMIT), checked before any segment
/// is decoded, [`JwsError::Malformed`] for a token that is not three
/// base64url segments with a header object that repeats no name and whose
/// members are of their form, [`JwsError::Algorithm`] for an `alg` that is
/// no [`Algorithm`], [`JwsError::Critical`] for a header with `crit`, and
/// [`JwsError::HeaderKey`] for a `jwk` that is no supported public key.
pub fn decode(token: &str) -> Result<Unverified<'_>, JwsError> {
    let mut segments = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return Err(JwsError::Malformed);
    };
    if [header, payload, signature]
        .iter()
        .any(|text| text.len() > crate::jws::SEGMENT_LIMIT)
    {
        return Err(JwsError::TooLong);
    }
    let read = Header::read(&crate::jws::segment(header)?)?;
    let signing_input = token
        .get(..header.len().saturating_add(1).saturating_add(payload.len()))
        .ok_or(JwsError::Malformed)?;
    Ok(Unverified {
        members: read.to_members(),
        header: read,
        signing_input,
        payload: crate::jws::segment(payload)?,
        signature: crate::jws::segment(signature)?,
    })
}

/// Returns the JSON object `bytes` encode, `None` for bytes that are no
/// object or an object that repeats a name.
fn object(bytes: &[u8]) -> Option<Map<String, Value>> {
    crate::metadata::repeats_no_name(bytes).ok()?;
    serde_json::from_slice(bytes).ok()
}

impl Unverified<'_> {
    /// Returns the header.
    #[must_use]
    pub const fn header(&self) -> &Header {
        &self.header
    }

    /// Returns the members of the header that [`Header`] holds, as a JSON
    /// object; every other member of the encoded header is left out.
    #[must_use]
    #[deprecated(
        since = "0.41.3",
        note = "read the member from `Unverified::header`; the header is no longer read into a JSON object"
    )]
    pub const fn header_members(&self) -> &Map<String, Value> {
        &self.members
    }

    /// Returns the payload's `iss`, read without checking the signature,
    /// for a caller that selects the verifying key by it (RFC 7519 §7.2;
    /// RFC 7523 §3); `None` when the payload names no `iss` or one that is
    /// no string. Only `iss` is read: the parser skips every other member.
    ///
    /// # Errors
    ///
    /// Returns [`JwsError::Payload`] for a payload that is no JSON object or
    /// repeats `iss`.
    pub fn unverified_issuer(&self) -> Result<Option<String>, JwsError> {
        crate::jws::unverified_issuer(&self.payload)
    }

    /// Returns the payload once its signature verifies with `key` under the
    /// header's `alg`.
    ///
    /// # Errors
    ///
    /// Returns [`JwsError::KeyAlgorithm`] when `key` may not verify under
    /// the header's `alg`, and [`JwsError::Signature`] when the signature
    /// does not verify.
    pub fn verify(&self, key: &Jwk) -> Result<&[u8], JwsError> {
        key.verify(
            self.header.alg,
            self.signing_input.as_bytes(),
            &self.signature,
        )?;
        Ok(&self.payload)
    }

    /// Returns the claims of the payload once its signature verifies with
    /// `key` under the header's `alg` (RFC 7519 §7.2).
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Unverified::verify`], and
    /// [`JwsError::Payload`] for a payload that is no JSON object or one
    /// that repeats a name.
    pub fn verify_claims(&self, key: &Jwk) -> Result<Map<String, Value>, JwsError> {
        object(self.verify(key)?).ok_or(JwsError::Payload)
    }
}
