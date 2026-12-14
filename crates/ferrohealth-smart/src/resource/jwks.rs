// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The authorization server's signing keys (RFC 7517), read at boot, read
//! again once they are no longer fresh, and read again when a token names
//! a key the set does not hold.
//!
//! A fetched set stays fresh for the freshness lifetime its response gives,
//! less the age it arrived with (RFC 9111 §4.2, [`super::freshness`]), and
//! for the configured maximum age when it gives none. That time is kept
//! between the refresh interval and the maximum age, so neither an issuer's
//! `no-cache` nor its year-long `max-age` decides how often the set is read
//! or how long a withdrawn key verifies (the bounds are our own design).
//!
//! An unknown `kid` is how a key rotation reaches the resource server
//! (OpenID Connect Core 1.0 §10.1.1: the verifier goes "back to the
//! `jwks_uri` location to re-retrieve the keys when it sees an unfamiliar
//! `kid` value"), so it triggers one read of the set; a second unknown `kid`
//! within the configured interval reads nothing, so a stream of forged
//! `kid`s cannot turn the product into a load on the authorization server.
//! A read that fails keeps the previous set in use for the keys it holds
//! and is not repeated inside the interval (the interval is our own
//! design).
//! A set in which any object repeats a member name is refused (RFC 8259 §4).
//! A read that finds the keys changed drops every held verdict
//! ([`super::verdict`]), so no token is admitted on a key the set no longer
//! publishes.

#![expect(
    clippy::disallowed_types,
    reason = "an access token's claim set is a JSON object whose members take any JSON type (RFC 7519, RFC 9068)"
)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

#[cfg(feature = "fetch")]
use http::StatusCode;
use serde::Deserialize;
#[cfg(feature = "fetch")]
use url::Url;

use crate::jws::algorithm::Algorithm;
use crate::jws::jwk::Jwk;
use crate::jws::jwk::select;
#[cfg(feature = "fetch")]
use crate::metadata::Http;
use crate::resource::ResourceError;
use crate::resource::verdict::Verdicts;

/// Where a key set is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// The `jwks_uri` the issuer's metadata names, read behind the `fetch`
    /// feature.
    #[cfg(feature = "fetch")]
    Uri(Url),
    /// A JWK Set file handed over out of band (`jwks_file`), re-read on the
    /// same schedule and never combined with a fetched set.
    File(PathBuf),
}

impl std::fmt::Display for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(feature = "fetch")]
            Self::Uri(url) => write!(f, "{url}"),
            Self::File(path) => write!(f, "{}", path.display()),
        }
    }
}

/// The JWK Set document (RFC 7517 §5), each member read on its own.
#[derive(Deserialize)]
struct Document {
    /// The keys, as JSON objects.
    keys: Vec<serde_json::Value>,
}

/// The keys as last read.
#[derive(Debug)]
struct Cached {
    /// The usable signing keys.
    keys: Arc<[Jwk]>,
    /// When they were read.
    read_at: Instant,
    /// How long after `read_at` they stay fresh.
    fresh_for: Duration,
    /// When a read was last tried, whether or not it succeeded.
    tried_at: Instant,
    /// How many reads found the keys changed since the first.
    generation: u64,
}

/// The key set of one authorization server.
#[derive(Debug)]
pub(super) struct KeySet {
    /// The engine a fetched set is read with.
    #[cfg(feature = "fetch")]
    http: Http,
    /// Where the set comes from.
    source: KeySource,
    /// How long a held set is used before it is read again when its
    /// response gives no freshness, and the longest it is used whatever
    /// the response gives.
    max_age: Duration,
    /// The shortest time between two reads an unknown `kid` or a failure
    /// triggers.
    interval: Duration,
    /// The keys as last read; the write lock is held across a read of the
    /// set, so concurrent misses share one fetch.
    cached: tokio::sync::RwLock<Cached>,
    /// The verdicts of the tokens these keys verified.
    verdicts: Verdicts,
}

impl KeySet {
    /// Reads the set at `source`.
    pub(super) async fn load(
        #[cfg(feature = "fetch")] http: Http,
        source: KeySource,
        max_age: Duration,
        interval: Duration,
    ) -> Result<Self, ResourceError> {
        let (keys, freshness) = fetch(
            #[cfg(feature = "fetch")]
            &http,
            &source,
        )
        .await?;
        let now = Instant::now();
        let fresh_for = fresh_for(freshness, max_age, interval);
        Ok(Self {
            #[cfg(feature = "fetch")]
            http,
            source,
            max_age,
            interval,
            cached: tokio::sync::RwLock::new(Cached {
                keys: Arc::from(keys),
                read_at: now,
                fresh_for,
                tried_at: now,
                generation: 0,
            }),
            verdicts: Verdicts::new(super::verdict::CAPACITY, super::verdict::BYTE_CAPACITY),
        })
    }

    /// Returns the verdicts of the tokens these keys verified.
    pub(super) const fn verdicts(&self) -> &Verdicts {
        &self.verdicts
    }

    /// Returns how many usable keys the set holds.
    pub(super) async fn len(&self) -> usize {
        self.cached.read().await.keys.len()
    }

    /// Returns where the set comes from.
    pub(super) const fn source(&self) -> &KeySource {
        &self.source
    }

    /// Returns the key a token signed with `alg` under `kid` verifies with,
    /// and the generation of the set that holds it.
    ///
    /// A held set that is no longer fresh is read again first; a miss
    /// reads the set again unless it was read within the interval.
    /// `Ok(None)` is a token no key of the set verifies, and an error a set
    /// that could not be read when a key was needed.
    pub(super) async fn find(
        &self,
        kid: Option<&str>,
        alg: Algorithm,
    ) -> Result<Option<(Jwk, u64)>, ResourceError> {
        self.locate(kid, alg, |key, generation| (key.clone(), generation))
            .await
    }

    /// Returns the generation of the set when it holds the key a token
    /// signed with `alg` under `kid` verifies with, reading the set as
    /// [`KeySet::find`] does.
    pub(super) async fn holds(
        &self,
        kid: Option<&str>,
        alg: Algorithm,
    ) -> Result<Option<u64>, ResourceError> {
        self.locate(kid, alg, |_, generation| generation).await
    }

    /// Returns what `read` takes from the key a token signed with `alg`
    /// under `kid` verifies with and the generation of the set holding it.
    async fn locate<T>(
        &self,
        kid: Option<&str>,
        alg: Algorithm,
        read: impl Fn(&Jwk, u64) -> T,
    ) -> Result<Option<T>, ResourceError> {
        {
            let cached = self.cached.read().await;
            if cached.read_at.elapsed() < cached.fresh_for
                && let Some(key) = select(&cached.keys, kid, alg)
            {
                return Ok(Some(read(key, cached.generation)));
            }
        }
        let mut cached = self.cached.write().await;
        let mut outcome = Ok(());
        if cached.read_at.elapsed() >= cached.fresh_for {
            outcome = self.refresh(&mut cached).await;
        }
        if let Some(key) = select(&cached.keys, kid, alg) {
            return Ok(Some(read(key, cached.generation)));
        }
        if cached.tried_at.elapsed() < self.interval {
            return outcome.map(|()| None);
        }
        tracing::info!(source = %self.source, "a token names a key the set does not hold; reading the set again");
        self.refresh(&mut cached).await?;
        Ok(select(&cached.keys, kid, alg).map(|key| read(key, cached.generation)))
    }

    /// Reads the set into `cached`, unless a read was tried within the
    /// interval, keeping the held keys when the read fails.
    async fn refresh(&self, cached: &mut Cached) -> Result<(), ResourceError> {
        // NOTE: no specification governs this: our own design, a failed read
        // is not repeated inside the interval, so an issuer that is down is
        // asked once per interval, not once per token.
        if cached.tried_at.elapsed() < self.interval && cached.tried_at != cached.read_at {
            return Err(ResourceError::KeySetBackoff {
                origin: self.source.clone(),
            });
        }
        cached.tried_at = Instant::now();
        match fetch(
            #[cfg(feature = "fetch")]
            &self.http,
            &self.source,
        )
        .await
        {
            Ok((keys, freshness)) => {
                if *cached.keys != *keys {
                    cached.generation = cached.generation.saturating_add(1);
                    self.verdicts.clear(cached.generation);
                }
                cached.keys = Arc::from(keys);
                cached.read_at = cached.tried_at;
                cached.fresh_for = fresh_for(freshness, self.max_age, self.interval);
                Ok(())
            }
            Err(error) => {
                tracing::warn!(source = %self.source, error = %error, "the key set could not be read; the held keys stay in use");
                Err(error)
            }
        }
    }
}

/// Returns how long a set read with `freshness` stays fresh: the
/// response's own freshness, or `max_age` when it gives none, kept between
/// `interval` and `max_age` (our own design, so a `max_age` below the
/// interval still holds).
fn fresh_for(freshness: Option<Duration>, max_age: Duration, interval: Duration) -> Duration {
    freshness
        .unwrap_or(max_age)
        .min(max_age)
        .max(interval.min(max_age))
}

/// Reads the set at `source` and keeps its usable signing keys, with the
/// freshness its response gives (RFC 9111 §4.2); a file gives none.
async fn fetch(
    #[cfg(feature = "fetch")] http: &Http,
    source: &KeySource,
) -> Result<(Vec<Jwk>, Option<Duration>), ResourceError> {
    let (body, freshness) = match source {
        #[cfg(feature = "fetch")]
        KeySource::Uri(url) => {
            let (url, status, body, headers) = http.read(url.clone()).await?;
            if status != StatusCode::OK {
                return Err(ResourceError::KeySetStatus {
                    url,
                    status,
                    body: String::new(),
                });
            }
            // NOTE: no specification governs this: our own design; a clock outside
            // SystemTime's range gives no freshness, so the keys are read again.
            let freshness = std::time::SystemTime::try_from(jiff::Timestamp::now())
                .ok()
                .and_then(|now| super::freshness::remaining(&headers, now));
            (body, freshness)
        }
        KeySource::File(path) => {
            let body = tokio::fs::read_to_string(path).await.map_err(|source| {
                ResourceError::KeySetFile {
                    path: path.clone(),
                    source,
                }
            })?;
            (body, None)
        }
    };
    if let Err(error) = crate::metadata::repeats_no_name(body.as_bytes()) {
        // NOTE: RFC 8259 §4, only the repeated-name refusal reads as a data
        // error, so any other failure is a body that is no JSON at all.
        if error.category() == serde_json::error::Category::Data {
            return Err(ResourceError::KeySetRepeatedName {
                origin: source.clone(),
                error,
            });
        }
        return Err(ResourceError::KeySet {
            origin: source.clone(),
            error,
        });
    }
    let document: Document =
        serde_json::from_str(&body).map_err(|error| ResourceError::KeySet {
            origin: source.clone(),
            error: error.into(),
        })?;
    Ok((document.keys.iter().filter_map(usable).collect(), freshness))
}

/// Returns the signing key `member` describes.
///
/// A member whose `use` is not `sig` (RFC 7517 §4.2), whose `key_ops` lack
/// `verify` (§4.3), that is a symmetric key, carries a private member,
/// names an `alg` this crate does not verify, or is no key of a supported
/// type verifies no token.
// NOTE: RFC 7517 §5 has a reader ignore a set member it does not understand,
// so such a member is legitimately absent here rather than a defective set.
fn usable(member: &serde_json::Value) -> Option<Jwk> {
    let jwk = Jwk::try_from(member).ok()?;
    Algorithm::all()
        .iter()
        .any(|alg| jwk.verifies(*alg))
        .then_some(jwk)
}

#[cfg(test)]
mod tests {
    /// A key set refusal renders no part of the key set, whichever reading
    /// refused it.
    #[test]
    fn a_key_set_refusal_hides_the_key_set() {
        use crate::json::leak::{hidden, refused};
        let origin = super::KeySource::File("/etc/jwks.json".into());
        hidden(&crate::resource::ResourceError::KeySet {
            origin: origin.clone(),
            error: refused(),
        });
        hidden(&crate::resource::ResourceError::KeySetRepeatedName {
            origin,
            error: refused(),
        });
    }

    use super::usable;

    const N: &str = "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw";

    #[test]
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    fn a_key_for_another_use_or_operation_and_a_symmetric_key_verify_nothing() {
        let encryption =
            serde_json::json!({ "kty": "RSA", "use": "enc", "kid": "e", "n": N, "e": "AQAB" });
        assert!(usable(&encryption).is_none());
        let signing_only = serde_json::json!({ "kty": "RSA", "key_ops": ["sign"], "kid": "s", "n": N, "e": "AQAB" });
        assert!(usable(&signing_only).is_none());
        let verifying = serde_json::json!({ "kty": "RSA", "use": "sig", "key_ops": ["verify"], "kid": "v", "n": N, "e": "AQAB" });
        assert!(usable(&verifying).is_some());
        let symmetric = serde_json::json!({ "kty": "oct", "k": "c2VjcmV0", "kid": "s" });
        assert!(usable(&symmetric).is_none());
    }
}
