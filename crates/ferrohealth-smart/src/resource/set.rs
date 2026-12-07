// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The behaviour of [`LazyResourceServer`] and [`IssuerSet`]: a server read
//! on its first token, and the routing of each token to its issuer.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::PoisonError;
use std::time::Instant;

use crate::jws::JwsError;
use crate::refusal::Reason;
use crate::resource::Caller;
use crate::resource::IssuerSet;
use crate::resource::LazyResourceServer;
use crate::resource::Rejection;
use crate::resource::ResourceError;
use crate::resource::ResourceServer;
use crate::resource::Settings;
use crate::resource::Verifier;
use crate::sender::Binding;

/// The first wait after a failed background read of an issuer.
const READ_BACKOFF_FIRST: std::time::Duration = std::time::Duration::from_secs(1);

/// The longest wait between two background reads of an issuer.
const READ_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_mins(1);

impl LazyResourceServer {
    /// Returns this server reading a clinical scope's resource type against
    /// `known`, as [`ResourceServer::with_resource_types`] does.
    #[must_use]
    pub fn with_resource_types(
        mut self,
        known: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.resource_types = Some(Arc::new(known));
        self
    }

    /// Returns this server copying `value` onto every caller it admits, as
    /// [`ResourceServer::with_extension`] does.
    #[must_use]
    pub fn with_extension<T: Clone + Send + Sync + 'static>(mut self, value: T) -> Self {
        self.extensions.insert(value);
        self
    }

    /// Returns what the deployment configured.
    #[must_use]
    pub const fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Returns the resource server, when a read has succeeded.
    #[must_use]
    pub fn get(&self) -> Option<&Arc<ResourceServer>> {
        self.server.get()
    }

    /// Returns whether the issuer's metadata and key set have been read.
    #[must_use]
    pub fn is_read(&self) -> bool {
        self.server.get().is_some()
    }

    /// Returns the resource server, reading the issuer's metadata and key
    /// set when no read has succeeded yet.
    ///
    /// Concurrent first tokens share one read.
    ///
    /// # Errors
    ///
    /// Returns [`Rejection::Unread`] when the read fails, or failed within
    /// the refresh interval.
    pub async fn server(&self) -> Result<&Arc<ResourceServer>, Rejection> {
        if let Some(server) = self.server.get() {
            return Ok(server);
        }
        let interval = self.settings.jwks_refresh_interval;
        let recent = self
            .failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|(at, _)| at.elapsed() < interval)
            .map(|(_, source)| Arc::clone(source));
        if let Some(source) = recent {
            return Err(Rejection::Unread { source });
        }
        self.read().await
    }

    /// Reads the issuer until a read succeeds, waiting a bounded back-off
    /// after each failed read: one second, doubling to one minute.
    ///
    /// A product runs it beside its listener, so the issuer is read before
    /// its first token and the product starts whether or not the issuer is
    /// up ([`IssuerSet::read_in_background`]). No specification governs the
    /// back-off: our own design.
    pub async fn read_until_read(&self) {
        let mut wait = READ_BACKOFF_FIRST;
        while self.read().await.is_err() {
            tokio::time::sleep(wait).await;
            wait = wait.saturating_mul(2).min(READ_BACKOFF_MAX);
        }
    }

    /// Reads the issuer's metadata and key set, once a read succeeded
    /// answering the server it read.
    async fn read(&self) -> Result<&Arc<ResourceServer>, Rejection> {
        self.server
            .get_or_try_init(|| async {
                let mut server = ResourceServer::discover(self.settings.clone()).await?;
                server.resource_types.clone_from(&self.resource_types);
                server.extensions = self.extensions.clone();
                Ok(Arc::new(server))
            })
            .await
            .map_err(|source: ResourceError| {
                let source = Arc::new(source);
                tracing::warn!(
                    issuer = %self.settings.issuer,
                    error = %source,
                    "the issuer's metadata or key set could not be read; its tokens answer 503"
                );
                *self.failed.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some((Instant::now(), Arc::clone(&source)));
                Rejection::Unread { source }
            })
    }

    /// Returns the caller `token` authenticates, reading the issuer first
    /// when no read has succeeded yet.
    ///
    /// # Errors
    ///
    /// Returns the [`Rejection`] of [`ResourceServer::authenticate`], and
    /// [`Rejection::Unread`] when the issuer cannot be read.
    pub async fn authenticate(&self, token: &str) -> Result<Caller, Rejection> {
        self.server().await?.authenticate(token).await
    }

    /// Returns the caller `token` authenticates under `binding`, as
    /// [`ResourceServer::authenticate_bound`] does, reading the issuer first
    /// when no read has succeeded yet.
    ///
    /// # Errors
    ///
    /// Returns the [`Rejection`] of [`ResourceServer::authenticate_bound`],
    /// and [`Rejection::Unread`] when the issuer cannot be read.
    pub async fn authenticate_bound(
        &self,
        token: &str,
        binding: &Binding,
    ) -> Result<Caller, Rejection> {
        self.server()
            .await?
            .authenticate_bound(token, binding)
            .await
    }
}

impl Verifier for LazyResourceServer {
    fn verify<'a>(
        &'a self,
        token: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Caller, Rejection>> + Send + 'a>> {
        Box::pin(self.authenticate(token))
    }

    fn verify_bound<'a>(
        &'a self,
        token: &'a str,
        binding: &'a Binding,
    ) -> Pin<Box<dyn Future<Output = Result<Caller, Rejection>> + Send + 'a>> {
        Box::pin(self.authenticate_bound(token, binding))
    }
}

/// One issuer of an [`IssuerSet`].
#[derive(Debug)]
pub(super) enum Trusted {
    /// A resource server that read its issuer at boot.
    Ready(Arc<ResourceServer>),
    /// A resource server that reads its issuer on the first token.
    Lazy(Arc<LazyResourceServer>),
    /// An issuer whose tokens are introspected (RFC 7662).
    #[cfg(feature = "fetch")]
    Introspected(Arc<crate::resource::introspection::Introspector>),
}

impl Trusted {
    /// Returns the resource server, when the issuer's tokens are checked
    /// against its key set and that set has been read.
    fn read(&self) -> Option<&Arc<ResourceServer>> {
        match self {
            Self::Ready(server) => Some(server),
            Self::Lazy(lazy) => lazy.get(),
            #[cfg(feature = "fetch")]
            Self::Introspected(_) => None,
        }
    }

    /// Returns whether the issuer's tokens are introspected.
    const fn introspected(&self) -> bool {
        match self {
            Self::Ready(_) | Self::Lazy(_) => false,
            #[cfg(feature = "fetch")]
            Self::Introspected(_) => true,
        }
    }
}

impl IssuerSet {
    /// Returns an empty set, which admits no token.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns this set trusting `server`'s issuer.
    #[must_use]
    pub fn with(mut self, server: Arc<ResourceServer>) -> Self {
        self.servers
            .insert(server.settings().issuer.clone(), Trusted::Ready(server));
        self
    }

    /// Returns this set trusting the issuer of `server`, read on its first
    /// token.
    #[must_use]
    pub fn with_lazy(mut self, server: Arc<LazyResourceServer>) -> Self {
        self.servers
            .insert(server.settings().issuer.clone(), Trusted::Lazy(server));
        self
    }

    /// Returns this set trusting the issuer of `introspector`, whose tokens
    /// it introspects: a token naming that issuer in a readable `iss`, and a
    /// token that is no JWS when this is the set's one introspected issuer.
    #[cfg(feature = "fetch")]
    #[must_use]
    pub fn with_introspector(
        mut self,
        introspector: Arc<crate::resource::introspection::Introspector>,
    ) -> Self {
        self.servers.insert(
            introspector.settings().issuer.clone(),
            Trusted::Introspected(introspector),
        );
        self
    }

    /// Returns the server of `issuer`, when the set trusts it and its
    /// metadata and key set have been read.
    #[must_use]
    pub fn server(&self, issuer: &str) -> Option<&Arc<ResourceServer>> {
        self.servers.get(issuer)?.read()
    }

    /// Returns whether every issuer of the set has been read, the answer a
    /// product's readiness route gives: not ready while an issuer read on
    /// its first token has not been read (no specification governs this:
    /// our own design).
    #[must_use]
    pub fn is_ready(&self) -> bool {
        !self
            .servers
            .values()
            .any(|trusted| matches!(trusted, Trusted::Lazy(lazy) if !lazy.is_read()))
    }

    /// Spawns, for each issuer read on its first token and not read yet, a
    /// task that reads it with the bounded back-off of
    /// [`LazyResourceServer::read_until_read`], and returns the tasks.
    ///
    /// A product calls it once at start, inside its Tokio runtime, and
    /// answers its readiness route with [`IssuerSet::is_ready`].
    #[must_use]
    pub fn read_in_background(&self) -> Vec<tokio::task::JoinHandle<()>> {
        self.servers
            .values()
            .filter_map(|trusted| match trusted {
                Trusted::Lazy(lazy) if !lazy.is_read() => Some(Arc::clone(lazy)),
                _ => None,
            })
            .map(|lazy| tokio::spawn(async move { lazy.read_until_read().await }))
            .collect()
    }

    /// Returns how many issuers the set trusts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.servers.len()
    }

    /// Returns whether the set trusts no issuer.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }

    /// Returns the caps, the entries and the estimated bytes of the token
    /// verdicts of every issuer whose metadata and key set have been read,
    /// summed ([`ResourceServer::cache_usage`]).
    ///
    /// An introspected issuer holds no verdict; its introspector reports
    /// its own response cache.
    #[must_use]
    pub fn verdict_usage(&self) -> crate::usage::CacheUsage {
        self.read().map(|server| server.cache_usage()).fold(
            crate::usage::CacheUsage::new(0, 0, 0),
            |sum, usage| {
                crate::usage::CacheUsage::new(
                    sum.capacity.saturating_add(usage.capacity),
                    sum.entries.saturating_add(usage.entries),
                    sum.bytes.saturating_add(usage.bytes),
                )
            },
        )
    }

    /// Returns the resource servers of the set whose metadata and key set
    /// have been read.
    fn read(&self) -> impl Iterator<Item = &Arc<ResourceServer>> {
        self.servers.values().filter_map(Trusted::read)
    }
}

impl IssuerSet {
    /// Returns the issuer a token with no readable `iss` goes to: the one
    /// introspected issuer, when the set holds exactly one (no specification
    /// governs the routing: our own design, since an opaque token names no
    /// issuer).
    fn opaque(&self) -> Option<&Trusted> {
        let mut introspected = self
            .servers
            .values()
            .filter(|trusted| trusted.introspected());
        let first = introspected.next();
        introspected.next().is_none().then_some(first).flatten()
    }
}

impl Verifier for IssuerSet {
    fn verify<'a>(
        &'a self,
        token: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Caller, Rejection>> + Send + 'a>> {
        Box::pin(async move { self.route(token, &Binding::bearer()).await })
    }

    fn verify_bound<'a>(
        &'a self,
        token: &'a str,
        binding: &'a Binding,
    ) -> Pin<Box<dyn Future<Output = Result<Caller, Rejection>> + Send + 'a>> {
        Box::pin(self.route(token, binding))
    }
}

impl IssuerSet {
    /// Returns the caller `token` authenticates under `binding` at the
    /// issuer its `iss` names, or the one introspected issuer.
    async fn route(&self, token: &str, binding: &Binding) -> Result<Caller, Rejection> {
        let key = super::verdict::digest(token);
        for server in self.read() {
            if let Some(outcome) = super::token::held(server, &key, binding).await {
                return outcome;
            }
        }
        let issuer = unverified_issuer(token).map_err(|_unread| Rejection::Invalid {
            reason: Reason::Malformed,
        })?;
        let server = match issuer {
            Some(issuer) => self.servers.get(&issuer).ok_or(Rejection::Invalid {
                reason: Reason::UntrustedIssuer,
            })?,
            None => self.opaque().ok_or(Rejection::Invalid {
                reason: Reason::Malformed,
            })?,
        };
        match server {
            Trusted::Ready(server) => super::token::verify(server, token, key, binding).await,
            Trusted::Lazy(lazy) => {
                super::token::verify(lazy.server().await?, token, key, binding).await
            }
            #[cfg(feature = "fetch")]
            Trusted::Introspected(introspector) => {
                introspector.authenticate_bound(token, binding).await
            }
        }
    }
}

/// Returns the `iss` claim of `token` without checking anything; `None`
/// for a token that is no compact JWS with a JSON object payload, which an
/// introspected issuer may still know, or that names no string `iss`.
///
/// # Errors
///
/// Returns [`JwsError::TooLong`] for a compact JWS whose payload segment is
/// longer than [`SEGMENT_LIMIT`](crate::jws::SEGMENT_LIMIT), refused before
/// it is decoded.
fn unverified_issuer(token: &str) -> Result<Option<String>, JwsError> {
    let mut segments = token.split('.');
    let (Some(_header), Some(payload), Some(_signature), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return Ok(None);
    };
    // NOTE: RFC 7519 §7.2 reads the claims only after the signature; an opaque
    // token is no JWS, so a payload that does not decode or read is left to the
    // introspected issuer as before.
    match crate::jws::segment(payload) {
        Err(JwsError::TooLong) => Err(JwsError::TooLong),
        Err(_) => Ok(None),
        Ok(octets) => Ok(crate::jws::unverified_issuer(&octets).ok().flatten()),
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::unverified_issuer;
    use crate::jws::JwsError;
    use crate::jws::SEGMENT_LIMIT;

    #[test]
    fn a_bearer_token_is_routed_by_a_string_iss_its_payload_bounded() {
        let token = |payload: &str| format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(payload));
        assert_eq!(
            Some(String::from("https://as.example.org")),
            unverified_issuer(&token(r#"{"iss":"https://as.example.org","x":[[[]]]}"#))
                .expect("reads")
        );
        for opaque in [
            "opaque-token",
            "a.b",
            "e30.!!.c2ln",
            &token("[1]"),
            &token("{}"),
        ] {
            assert_eq!(None, unverified_issuer(opaque).expect("reads"), "{opaque}");
        }
        let long = format!("e30.{}.c2ln", "A".repeat(SEGMENT_LIMIT + 1));
        assert!(matches!(unverified_issuer(&long), Err(JwsError::TooLong)));
    }
}
