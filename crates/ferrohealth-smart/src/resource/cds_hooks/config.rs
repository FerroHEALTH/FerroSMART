// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The CDS Hooks table a CDS Service embeds.
//!
//! It holds the base URL, the algorithms and the time bounds a client's JWT
//! is held to, and the CDS clients it trusts, each with its `iss`, its
//! `jku` allow-list and its out-of-band JWK Set (CDS Hooks 2.0.1, Trusting
//! CDS Clients). No specification governs the configuration model: our own
//! design.

#![cfg_attr(
    feature = "schema",
    expect(
        clippy::disallowed_types,
        reason = "the `schema` feature's schemars derive expands to serde_json::Map"
    )
)]

use std::collections::BTreeMap;

use ferrohealth_config::units::Duration;
use serde::Deserialize;
use serde::Serialize;

use crate::jws::algorithm::Algorithm;

/// One CDS Hooks table: the CDS Service and the CDS clients it trusts.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CdsHooksSection {
    /// The CDS Service base URL, from which each endpoint's URL, the `aud`
    /// a client's JWT names, is built as `{base_url}/cds-services` and
    /// `{base_url}/cds-services/{id}`.
    pub base_url: String,
    /// The signature algorithms a client's JWT may use, each asymmetric;
    /// `ES384` and `RS384` by default, the two CDS Hooks 2.0.1 recommends.
    #[cfg_attr(feature = "schema", schemars(with = "Vec<String>"))]
    pub algorithms: Vec<Algorithm>,
    /// The clock skew `exp` and `iat` are checked with, at most five
    /// minutes.
    pub clock_skew: Duration,
    /// The longest a JWT may live from its `iat` to its `exp`, which bounds
    /// how long its `jti` is held against replay.
    pub max_lifetime: Duration,
    /// The most `jti` records the in-memory replay store holds.
    pub replay_capacity: usize,
    /// How long a held key set is used before it is read again when its
    /// response gives no freshness, and the longest it is used whatever the
    /// response gives.
    pub jwks_max_age: Duration,
    /// The shortest time between two reads of a key set an unknown `kid`
    /// or a failed read triggers.
    pub jwks_refresh_interval: Duration,
    /// How long one read of a key set may take.
    pub timeout: Duration,
    /// The trusted CDS clients, by a name of the deployment's choosing.
    pub clients: BTreeMap<String, CdsClientEntry>,
}

impl Default for CdsHooksSection {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            algorithms: vec![Algorithm::Es384, Algorithm::Rs384],
            clock_skew: Duration::from_secs(60),
            max_lifetime: Duration::from_mins(5),
            replay_capacity: 100_000,
            jwks_max_age: Duration::from_mins(10),
            jwks_refresh_interval: Duration::from_secs(60),
            timeout: Duration::from_secs(10),
            clients: BTreeMap::new(),
        }
    }
}

/// One trusted CDS client.
///
/// A JWT that names a `jku` is verified with the key set at that URL, which
/// must be on `jku`; a JWT that names none with the key set the client
/// handed over out of band, `jwks_uri` or `jwks_file`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CdsClientEntry {
    /// The `iss` the client's JWTs carry, compared as a string.
    pub iss: String,
    /// The `jku` URLs the client's JWTs may name.
    pub jku: Vec<String>,
    /// The URL of the out-of-band key set; empty for none.
    pub jwks_uri: String,
    /// The file of the out-of-band key set; empty for none.
    pub jwks_file: String,
}
