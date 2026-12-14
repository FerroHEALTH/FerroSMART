// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The CDS Hooks 2.0.1 client JWT profile: how a CDS Service checks the
//! bearer JWT a CDS client signs for every call (CDS Hooks 2.0.1, Trusting
//! CDS Clients).
//!
//! The header names `alg`, `kid` and `typ` `JWT`; the payload `iss`, `aud`,
//! `exp`, `iat` and `jti`, with an optional `tenant`. The `iss` must be a
//! configured client's, and the key comes from the key set at the JWT's
//! `jku`, which must be on that client's allow-list, or from the key set
//! the client handed over out of band when the JWT names no `jku`, selected
//! by `kid`. The `aud` must name the URL of the endpoint being invoked. A
//! `jti` is recorded until the JWT's `exp` and refused when seen again. A
//! verified client is a [`CdsClient`].
//!
//! The bound on a JWT's lifetime, the replay key and the lazy read of each
//! key set are our own design.

#![expect(
    clippy::disallowed_types,
    reason = "a CDS Hooks client's JWT carries a claim set whose members take any JSON type (CDS Hooks 2.0.1, Trusting CDS Clients)"
)]

pub mod config;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use std::time::SystemTime;

use http::StatusCode;
use serde_json::Map;
use serde_json::Value;
use tokio::sync::OnceCell;
use url::Url;

use crate::jws::JwsError;
use crate::jws::algorithm::Algorithm;
use crate::jws::claims::ClaimError;
use crate::jws::claims::Validation;
use crate::jws::compact::Unverified;
use crate::metadata::DiscoveryError;
use crate::metadata::Http;
use crate::resource::MAX_CLOCK_SKEW;
use crate::resource::ResourceError;
use crate::resource::cds_hooks::config::CdsClientEntry;
use crate::resource::cds_hooks::config::CdsHooksSection;
use crate::resource::jwks::KeySet;
use crate::resource::jwks::KeySource;
use crate::sender::replay::MemoryReplayStore;
use crate::sender::replay::ProofId;
use crate::sender::replay::ReplayStore;
use crate::sender::replay::ReplayStoreError;
use crate::usage::CacheUsage;

/// The endpoint of the CDS Service a call invokes, whose URL a client's
/// JWT must name as its `aud` (CDS Hooks 2.0.1, Trusting CDS Clients).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Endpoint {
    /// The discovery endpoint, `{base}/cds-services`.
    Discovery,
    /// One service, `{base}/cds-services/{id}`.
    Service(String),
    /// One service's feedback endpoint, `{base}/cds-services/{id}/feedback`.
    Feedback(String),
}

/// A CDS Hooks table that breaks a rule, named by its key.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CdsConfigError {
    /// A key the table needs is not set or does not parse.
    #[error("{key} is not set or does not parse")]
    Missing {
        /// The dotted key.
        key: String,
    },
    /// The clock skew exceeds [`MAX_CLOCK_SKEW`].
    #[error("clock_skew exceeds the five minutes RFC 7519 §4.1.4 allows")]
    ClockSkew,
    /// A URL is neither `https` nor `http` on a loopback host, or carries a
    /// query or a fragment.
    #[error("{key} is refused")]
    Insecure {
        /// The dotted key.
        key: String,
        /// The rule.
        #[source]
        source: Box<DiscoveryError>,
    },
    /// Two clients name one `iss`.
    #[error("clients.{name}.iss names an iss another client names")]
    DuplicateIssuer {
        /// The client.
        name: String,
    },
    /// A client names neither a `jku` nor an out-of-band key set.
    #[error("clients.{name} names no jku, jwks_uri or jwks_file")]
    NoKeySet {
        /// The client.
        name: String,
    },
    /// A client names both `jwks_uri` and `jwks_file`.
    #[error("clients.{name}.jwks_uri and clients.{name}.jwks_file exclude each other")]
    Exclusive {
        /// The client.
        name: String,
    },
    /// The HTTP engine could not be built.
    #[error("the HTTP engine of the key set reads could not be built")]
    Http(#[source] Box<DiscoveryError>),
}

/// Why a CDS client's JWT is refused. No variant carries the token or a
/// claim value.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CdsRefusal {
    /// The token is not a compact JWS with a readable header and payload.
    #[error("the CDS client JWT is not a compact JWS")]
    Malformed,
    /// The header's `alg` is not one the table allows.
    #[error("the CDS client JWT names an algorithm the CDS Service does not allow")]
    Algorithm,
    /// The header names no `kid`.
    #[error("the CDS client JWT names no kid")]
    NoKid,
    /// The header's `typ` is not `JWT`.
    #[error("the CDS client JWT's typ is not JWT")]
    Type,
    /// The payload names no `iss`, or one no configured client carries.
    #[error("the CDS client JWT's iss is not on the allow-list")]
    Issuer,
    /// The header names a `jku` that is not on the client's allow-list.
    #[error("the CDS client JWT's jku is not on the client's allow-list")]
    Jku,
    /// The header names no `jku`, and the client handed over no key set.
    #[error("the CDS client JWT names no jku, and the client has no out-of-band key set")]
    NoKeySet,
    /// No key of the key set has the `kid` and fits the `alg`.
    #[error("no key of the CDS client's key set verifies the JWT")]
    UnknownKey,
    /// The signature does not verify, or the payload is no JSON object.
    #[error("the CDS client JWT's signature does not verify")]
    Signature,
    /// The `aud` does not name the URL of the endpoint invoked.
    #[error("the CDS client JWT's aud does not name the endpoint invoked")]
    Audience,
    /// The JWT expired.
    #[error("the CDS client JWT expired")]
    Expired,
    /// The `iat` lies ahead of the current time beyond the clock skew.
    #[error("the CDS client JWT was issued in the future")]
    IssuedInFuture,
    /// The JWT lives longer from its `iat` to its `exp` than the table's
    /// `max_lifetime`.
    #[error("the CDS client JWT outlives the CDS Service's max_lifetime")]
    Lifetime,
    /// A required claim is absent or not of its form.
    #[error("the CDS client JWT's claims are refused")]
    Claim(#[source] ClaimError),
    /// The `jti` was seen within the JWT's lifetime.
    #[error("the CDS client JWT's jti was seen before")]
    Replayed,
    /// The key set could not be read.
    #[error("the CDS client's key set could not be read")]
    KeySet(#[source] Box<ResourceError>),
    /// The replay store could not record the `jti`.
    #[error("the CDS client JWT's jti could not be recorded")]
    ReplayStore(#[source] ReplayStoreError),
}

impl CdsRefusal {
    /// Returns the status a CDS Service answers the refusal with: `503`
    /// when a key set or the replay store failed, so no JWT is admitted
    /// unchecked, and `401` otherwise.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        match self {
            Self::KeySet(_) | Self::ReplayStore(_) => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::UNAUTHORIZED,
        }
    }
}

/// A CDS client whose JWT verified.
///
/// It carries no token: a CDS client JWT names the CDS Service as its
/// `aud`, so no other party may accept it (RFC 7519 §4.1.3), and a product
/// that acts for the user the hook names obtains its onward token with an
/// assertion of its own. The `Debug` rendering names the client and its
/// `iss`, never another claim.
#[derive(Clone)]
pub struct CdsClient {
    /// The client's configured name.
    name: String,
    /// The JWT's `iss`.
    issuer: String,
    /// The JWT's `tenant`, when it names one.
    tenant: Option<String>,
    /// The JWT's `jti`.
    jti: String,
    /// The JWT's `exp`, in seconds since the epoch.
    expires_at: i64,
}

impl fmt::Debug for CdsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CdsClient")
            .field("name", &self.name)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

impl CdsClient {
    /// Returns the client's configured name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the JWT's `iss`, the client's identifier.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Returns the healthcare organization the JWT's `tenant` names, when
    /// it names one.
    #[must_use]
    pub fn tenant(&self) -> Option<&str> {
        self.tenant.as_deref()
    }

    /// Returns the JWT's `jti`, for the product's record of the call.
    #[must_use]
    pub fn jti(&self) -> &str {
        &self.jti
    }

    /// Returns the JWT's `exp`, in seconds since the epoch.
    #[must_use]
    pub const fn expires_at(&self) -> i64 {
        self.expires_at
    }
}

/// One trusted client's key sets, each read on first use.
#[derive(Debug)]
struct Client {
    /// The configured name.
    name: String,
    /// The `iss` its JWTs carry.
    issuer: String,
    /// The allow-listed `jku` URLs, each with its key set.
    jku: Vec<(String, OnceCell<KeySet>)>,
    /// The out-of-band key set, with where it is read from.
    out_of_band: Option<(KeySource, OnceCell<KeySet>)>,
}

/// The replay store, and the in-memory store behind it when it is the
/// crate's.
struct Replay {
    /// The store every `jti` is recorded in.
    store: Arc<dyn ReplayStore>,
    /// The crate's own store, when no product store replaced it.
    memory: Option<Arc<MemoryReplayStore>>,
}

impl fmt::Debug for Replay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Replay")
            .field("memory", &self.memory)
            .finish_non_exhaustive()
    }
}

/// The CDS client JWT check of one CDS Service.
#[derive(Debug)]
pub struct CdsHooks {
    /// The base URL, without a terminating `/`.
    base: String,
    /// The algorithms a JWT may use.
    algorithms: Vec<Algorithm>,
    /// The clock skew.
    clock_skew: Duration,
    /// The longest lifetime.
    max_lifetime: Duration,
    /// The trusted clients.
    clients: Vec<Client>,
    /// The engine key sets are read with.
    http: Http,
    /// How long a held key set is used.
    jwks_max_age: Duration,
    /// The shortest time between two reads of a key set.
    jwks_refresh_interval: Duration,
    /// Where each `jti` is recorded.
    replay: Replay,
}

impl CdsHooks {
    /// Returns the check `section` describes, with an in-memory replay
    /// store of its `replay_capacity`. No key set is read until a JWT needs
    /// it.
    ///
    /// # Errors
    ///
    /// [`CdsConfigError::Missing`] for an unset or unparsable `base_url`,
    /// an empty `algorithms`, no client, a client with no `iss`, or a zero
    /// `replay_capacity`; [`CdsConfigError::ClockSkew`],
    /// [`CdsConfigError::Insecure`] for a URL that is not `https`,
    /// [`CdsConfigError::DuplicateIssuer`], [`CdsConfigError::NoKeySet`],
    /// [`CdsConfigError::Exclusive`] and [`CdsConfigError::Http`].
    pub fn new(section: &CdsHooksSection) -> Result<Self, CdsConfigError> {
        let missing = |key: &str| CdsConfigError::Missing {
            key: key.to_owned(),
        };
        let base = Url::parse(section.base_url.trim()).map_err(|_parse| missing("base_url"))?;
        secure(&base, "base_url")?;
        if section.algorithms.is_empty() {
            return Err(missing("algorithms"));
        }
        if section.clock_skew.get() > MAX_CLOCK_SKEW {
            return Err(CdsConfigError::ClockSkew);
        }
        if section.replay_capacity == 0 {
            return Err(missing("replay_capacity"));
        }
        if section.clients.is_empty() {
            return Err(missing("clients"));
        }
        let mut clients: Vec<Client> = Vec::with_capacity(section.clients.len());
        for (name, entry) in &section.clients {
            let client = client(name, entry)?;
            if clients.iter().any(|held| held.issuer == client.issuer) {
                return Err(CdsConfigError::DuplicateIssuer { name: name.clone() });
            }
            clients.push(client);
        }
        let memory = Arc::new(MemoryReplayStore::with_capacity(section.replay_capacity));
        Ok(Self {
            base: base.as_str().trim_end_matches('/').to_owned(),
            algorithms: section.algorithms.clone(),
            clock_skew: section.clock_skew.get(),
            max_lifetime: section.max_lifetime.get(),
            clients,
            http: Http::new(section.timeout.get())
                .map_err(|error| CdsConfigError::Http(Box::new(error)))?,
            jwks_max_age: section.jwks_max_age.get(),
            jwks_refresh_interval: section.jwks_refresh_interval.get(),
            replay: Replay {
                store: Arc::<MemoryReplayStore>::clone(&memory),
                memory: Some(memory),
            },
        })
    }

    /// Returns the check recording each `jti` in `store`, a store every
    /// replica of the CDS Service shares, in place of the in-memory one.
    #[must_use]
    pub fn with_replay_store(mut self, store: Arc<dyn ReplayStore>) -> Self {
        self.replay = Replay {
            store,
            memory: None,
        };
        self
    }

    /// Returns what the in-memory replay store holds, `None` when a product
    /// store replaced it.
    #[must_use]
    pub fn replay_usage(&self) -> Option<CacheUsage> {
        self.replay
            .memory
            .as_ref()
            .map(|memory| memory.cache_usage())
    }

    /// Returns the URL of `endpoint`, the `aud` a JWT for it names.
    #[must_use]
    pub fn audience(&self, endpoint: &Endpoint) -> String {
        let base = &self.base;
        match endpoint {
            Endpoint::Discovery => format!("{base}/cds-services"),
            Endpoint::Service(id) => format!("{base}/cds-services/{id}"),
            Endpoint::Feedback(id) => format!("{base}/cds-services/{id}/feedback"),
        }
    }

    /// Returns the client whose JWT `token` is, presented on a call to
    /// `endpoint`, once every check of the profile passes and its `jti` is
    /// recorded.
    ///
    /// # Errors
    ///
    /// The [`CdsRefusal`] of the first check that fails, in the order of the
    /// header, the issuer, the key, the signature, the claims and the
    /// replay record; [`CdsRefusal::status`] is the answer.
    pub async fn verify(&self, token: &str, endpoint: &Endpoint) -> Result<CdsClient, CdsRefusal> {
        let jws = crate::jws::compact::decode(token).map_err(|error| match error {
            JwsError::Algorithm => CdsRefusal::Algorithm,
            _ => CdsRefusal::Malformed,
        })?;
        let header = jws.header();
        // NOTE: CDS Hooks 2.0.1, Trusting CDS Clients and JWT Signing Algorithm: alg among those
        // the service trusts (never none or HMAC, which `Algorithm` cannot name), kid, typ `JWT`.
        if !self.algorithms.contains(&header.alg) {
            return Err(CdsRefusal::Algorithm);
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|kid| !kid.is_empty())
            .ok_or(CdsRefusal::NoKid)?;
        // NOTE: RFC 7515 §4.1.9, a `typ` media type is compared case-insensitively.
        if !header
            .typ
            .as_deref()
            .is_some_and(|typ| typ.eq_ignore_ascii_case("JWT"))
        {
            return Err(CdsRefusal::Type);
        }
        let issuer = jws
            .unverified_issuer()
            .map_err(|_payload| CdsRefusal::Malformed)?
            .ok_or(CdsRefusal::Issuer)?;
        let client = self
            .clients
            .iter()
            .find(|client| client.issuer == issuer)
            .ok_or(CdsRefusal::Issuer)?;
        let claims = self.verified(client, &jws, kid).await?;
        let audience = self.audience(endpoint);
        let checked = self.check(&issuer, &audience, &claims)?;
        self.record(&issuer, &checked).await?;
        Ok(CdsClient {
            name: client.name.clone(),
            issuer,
            tenant: checked.tenant,
            jti: checked.jti,
            expires_at: checked.expires_at,
        })
    }

    /// Returns the claims of `jws` once its signature verifies with the key
    /// `kid` names in the key set its `jku` or the client's configuration
    /// names.
    async fn verified(
        &self,
        client: &Client,
        jws: &Unverified<'_>,
        kid: &str,
    ) -> Result<Map<String, Value>, CdsRefusal> {
        let header = jws.header();
        // NOTE: CDS Hooks 2.0.1, Trusting CDS Clients: a service keeps an allow-list of jku urls,
        // and without a jku the JWK Set is communicated out of band.
        let (source, cell) = if let Some(jku) = header.jku.as_deref() {
            let (url, cell) = client
                .jku
                .iter()
                .find(|(listed, _cell)| listed == jku)
                .ok_or(CdsRefusal::Jku)?;
            let url = Url::parse(url).map_err(|_parse| CdsRefusal::Jku)?;
            (KeySource::Uri(url), cell)
        } else {
            let (source, cell) = client.out_of_band.as_ref().ok_or(CdsRefusal::NoKeySet)?;
            (source.clone(), cell)
        };
        let set = cell
            .get_or_try_init(|| {
                KeySet::load(
                    self.http.clone(),
                    source,
                    self.jwks_max_age,
                    self.jwks_refresh_interval,
                )
            })
            .await
            .map_err(|error| CdsRefusal::KeySet(Box::new(error)))?;
        let (key, _generation) = set
            .find(Some(kid), header.alg)
            .await
            .map_err(|error| CdsRefusal::KeySet(Box::new(error)))?
            .ok_or(CdsRefusal::UnknownKey)?;
        jws.verify_claims(&key)
            .map_err(|_signature| CdsRefusal::Signature)
    }

    /// Checks the claims of a verified JWT of `issuer` presented to
    /// `audience`.
    fn check(
        &self,
        issuer: &str,
        audience: &str,
        claims: &Map<String, Value>,
    ) -> Result<Checked, CdsRefusal> {
        // NOTE: CDS Hooks 2.0.1, Trusting CDS Clients: iss, aud, exp, iat and jti are REQUIRED,
        // and aud MUST be the URL of the CDS Service endpoint being invoked.
        Validation::default()
            .with_issuer(issuer)
            .with_audiences([audience])
            .with_required(&["exp", "iat", "jti"])
            .with_leeway(self.clock_skew)
            .check(claims)
            .map_err(|error| match error {
                ClaimError::Expired => CdsRefusal::Expired,
                ClaimError::Audience => CdsRefusal::Audience,
                other => CdsRefusal::Claim(other),
            })?;
        let seconds = |name: &'static str| {
            claims
                .get(name)
                .and_then(Value::as_i64)
                .ok_or(CdsRefusal::Claim(ClaimError::Format { name }))
        };
        let exp = seconds("exp")?;
        let iat = seconds("iat")?;
        let skew = i64::try_from(self.clock_skew.as_secs()).unwrap_or(i64::MAX);
        if iat > jiff::Timestamp::now().as_second().saturating_add(skew) {
            return Err(CdsRefusal::IssuedInFuture);
        }
        let lifetime = i64::try_from(self.max_lifetime.as_secs()).unwrap_or(i64::MAX);
        if exp.saturating_sub(iat) > lifetime {
            return Err(CdsRefusal::Lifetime);
        }
        let jti = claims
            .get("jti")
            .and_then(Value::as_str)
            .filter(|jti| !jti.is_empty())
            .ok_or(CdsRefusal::Claim(ClaimError::Format { name: "jti" }))?;
        let tenant = match claims.get("tenant") {
            None => None,
            Some(Value::String(tenant)) => Some(tenant.clone()),
            Some(_) => return Err(CdsRefusal::Claim(ClaimError::Format { name: "tenant" })),
        };
        Ok(Checked {
            expires_at: exp,
            jti: jti.to_owned(),
            tenant,
        })
    }

    /// Records the `jti` of `issuer`'s JWT until its `exp` plus the clock
    /// skew, refusing one recorded before.
    async fn record(&self, issuer: &str, checked: &Checked) -> Result<(), CdsRefusal> {
        let jti = &checked.jti;
        // NOTE: CDS Hooks 2.0.1, Trusting CDS Clients: the jti protects against replay; it is
        // unique per issuer, so the record is keyed by both (our own design).
        let id = ProofId::of(&format!("cds-hooks\u{0}{issuer}\u{0}{jti}"));
        let end = checked
            .expires_at
            .max(0)
            .unsigned_abs()
            .saturating_add(self.clock_skew.as_secs());
        let until = SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(end))
            .ok_or(CdsRefusal::Claim(ClaimError::Format { name: "exp" }))?;
        match self.replay.store.first_use(&id, until).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(CdsRefusal::Replayed),
            Err(error) => Err(CdsRefusal::ReplayStore(error)),
        }
    }
}

/// The claims of a verified JWT the check keeps.
#[derive(Debug)]
struct Checked {
    /// The `exp`, in seconds since the epoch.
    expires_at: i64,
    /// The `jti`.
    jti: String,
    /// The `tenant`, when the JWT names one.
    tenant: Option<String>,
}

/// Checks that `url` is `https`, or `http` on a loopback host, without a
/// query or a fragment.
fn secure(url: &Url, key: &str) -> Result<(), CdsConfigError> {
    crate::metadata::secure(url, "a CDS Hooks URL").map_err(|source| CdsConfigError::Insecure {
        key: key.to_owned(),
        source: Box::new(source),
    })
}

/// Returns the client `entry` describes under `name`.
fn client(name: &str, entry: &CdsClientEntry) -> Result<Client, CdsConfigError> {
    if entry.iss.trim().is_empty() {
        return Err(CdsConfigError::Missing {
            key: format!("clients.{name}.iss"),
        });
    }
    let mut jku = Vec::with_capacity(entry.jku.len());
    for listed in &entry.jku {
        let key = format!("clients.{name}.jku");
        let url =
            Url::parse(listed).map_err(|_parse| CdsConfigError::Missing { key: key.clone() })?;
        secure(&url, &key)?;
        jku.push((listed.clone(), OnceCell::new()));
    }
    let out_of_band = match (entry.jwks_uri.is_empty(), entry.jwks_file.is_empty()) {
        (false, false) => {
            return Err(CdsConfigError::Exclusive {
                name: name.to_owned(),
            });
        }
        (false, true) => {
            let key = format!("clients.{name}.jwks_uri");
            let url = Url::parse(&entry.jwks_uri)
                .map_err(|_parse| CdsConfigError::Missing { key: key.clone() })?;
            secure(&url, &key)?;
            Some((KeySource::Uri(url), OnceCell::new()))
        }
        (true, false) => Some((
            KeySource::File(entry.jwks_file.clone().into()),
            OnceCell::new(),
        )),
        (true, true) => None,
    };
    if jku.is_empty() && out_of_band.is_none() {
        return Err(CdsConfigError::NoKeySet {
            name: name.to_owned(),
        });
    }
    Ok(Client {
        name: name.to_owned(),
        issuer: entry.iss.clone(),
        jku,
        out_of_band,
    })
}
