// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The `[oidc]` and `[session]` sections every console embeds in its
//! configuration.
//!
//! Both are read with `deny_unknown_fields`, every default lives in the
//! section's `Default`, and every secret is a
//! `ferrohealth_secret::secret::Secret` read inline or from the file its
//! `<key>_file` sibling names. [`oidc::OidcSection::check`] and
//! [`session::SessionSection::check`] refuse a section the console cannot run with,
//! naming the key and never the secret.

pub mod client;
pub mod oidc;
pub mod session;

use std::net::SocketAddr;

use ferrohealth_secret::file::SecretError;
use ferrohealth_smart::client::assertion::AssertionError;
use ferrohealth_smart::metadata::DiscoveryError;
use ferrohealth_smart::oidc::OidcError;
use url::Url;

/// Why a section was refused, or the provider could not be reached.
///
/// No variant carries a secret.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// A secret could not be read.
    #[error(transparent)]
    Secret(#[from] SecretError),
    /// A required key is empty.
    #[error("{key} is not set")]
    Missing {
        /// The key.
        key: &'static str,
    },
    /// A key is not a URL.
    #[error("{key} is not a URL")]
    Url {
        /// The key.
        key: &'static str,
        /// What the parser said.
        #[source]
        source: url::ParseError,
    },
    /// A URL is not one its key admits: a provider URL that is not `https`
    /// off loopback, or a redirection endpoint with userinfo or a fragment.
    #[error("{key} {reason}")]
    UrlShape {
        /// The key.
        key: &'static str,
        /// What the key requires.
        reason: &'static str,
    },
    /// `scopes` lacks `openid` (OpenID Connect Core 1.0 §3.1.2.1).
    #[error("oidc.scopes must hold openid")]
    NoOpenId,
    /// `scopes` lists `offline_access`, which `offline_access = true` asks
    /// for (OpenID Connect Core 1.0 §11).
    #[error("oidc.scopes must not list offline_access; set oidc.offline_access = true")]
    OfflineAccessScope,
    /// A lifetime or a bound is zero.
    #[error("{key} must be greater than zero")]
    Zero {
        /// The key.
        key: &'static str,
    },
    /// The absolute lifetime is shorter than the idle one.
    #[error("session.absolute_timeout must be at least session.idle_timeout")]
    AbsoluteBeforeIdle,
    /// `oidc.tls` names TLS material and the section was checked without
    /// the console's TLS builder, the one reader of TLS material.
    #[error("oidc.tls names TLS material; check the section with the console's TLS builder")]
    TlsNotBuilt,
    /// The console's TLS builder refused `oidc.tls`.
    #[error("oidc.tls is refused")]
    TlsBuild(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// An `oidc.resolve` entry is not `host=ip:port`.
    #[error("oidc.resolve entry {index} must be host=ip:port")]
    Resolve {
        /// The entry's position, from zero.
        index: usize,
    },
    /// The HTTP engine could not be built.
    #[error("the OpenID Provider's client could not be built")]
    Http(#[source] DiscoveryError),
    /// The provider's metadata could not be read or names no endpoint the
    /// sign-in needs.
    #[error("the OpenID Provider could not be read")]
    Provider(#[source] OidcError),
    /// An `oidc.launch.context_scopes` entry is no launch context scope
    /// (SMART App Launch 2.2.0, Scopes and Launch Context).
    #[error("oidc.launch.context_scopes entry {index} must be a launch/<type> scope")]
    LaunchScope {
        /// The entry's position, from zero.
        index: usize,
    },
    /// Both `client_secret` and `private_key` are set: the console
    /// authenticates one way (SMART App Launch 2.2.0, Client Authentication).
    #[error("oidc.client_secret and oidc.private_key are both set; set one")]
    TwoClientAuthentications,
    /// `private_key` is no private key the console signs its assertion with.
    #[error("oidc.private_key is no key a client assertion can be signed with")]
    Key(#[source] AssertionError),
    /// The provider's metadata does not list `private_key_jwt` in
    /// `token_endpoint_auth_methods_supported` (RFC 8414 §2).
    #[error("the OpenID Provider does not offer private_key_jwt at its token endpoint")]
    PrivateKeyJwtNotOffered,
    /// The provider's metadata lists no algorithm in
    /// `token_endpoint_auth_signing_alg_values_supported` that `private_key`
    /// signs with (RFC 8414 §2).
    #[error("the OpenID Provider takes no client assertion algorithm oidc.private_key signs with")]
    NoSigningAlgorithm,
}

/// `value` of `key`, refused when empty.
fn required<'a>(key: &'static str, value: &'a str) -> Result<&'a str, ConfigError> {
    let value = value.trim();
    if value.is_empty() {
        Err(ConfigError::Missing { key })
    } else {
        Ok(value)
    }
}

/// `value` of `key` as a URL.
fn url(key: &'static str, value: &str) -> Result<Url, ConfigError> {
    Url::parse(value).map_err(|source| ConfigError::Url { key, source })
}

/// An optional provider endpoint, checked as [`provider_url`] and kept as
/// written.
fn endpoint(key: &'static str, value: Option<&str>) -> Result<Option<String>, ConfigError> {
    value
        .map(|text| provider_url(key, text).map(|_| text.to_owned()))
        .transpose()
}

/// `value` of `key` as an `http` or `https` URL with a host and no userinfo.
fn web_url(key: &'static str, value: &str) -> Result<Url, ConfigError> {
    let parsed = url(key, value)?;
    let shape = |reason| Err(ConfigError::UrlShape { key, reason });
    if !matches!(parsed.scheme(), "http" | "https") {
        return shape("must be an http or https URL");
    }
    if parsed.host().is_none() {
        return shape("must name a host");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return shape("must not carry userinfo");
    }
    Ok(parsed)
}

/// `value` of `key` as a provider URL: `https`, or `http` on a loopback host.
pub(crate) fn provider_url(key: &'static str, value: &str) -> Result<Url, ConfigError> {
    let parsed = web_url(key, value)?;
    // NOTE: RFC 6749 §3.1: the authorization server MUST require TLS at its authorization
    // endpoint, so plain `http` is admitted only on loopback.
    if parsed.scheme() == "https" || is_loopback(&parsed) {
        Ok(parsed)
    } else {
        Err(ConfigError::UrlShape {
            key,
            reason: "must be an https URL unless its host is loopback",
        })
    }
}

/// Whether `url` names a loopback host: `localhost`, `127.0.0.0/8` or `::1`.
fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(name)) => name == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// The host and the address of one `resolve` entry, `host=ip:port`.
fn resolve_entry(entry: &str) -> Option<(String, SocketAddr)> {
    let (host, address) = entry.split_once('=')?;
    let host = host.trim();
    if host.is_empty() {
        return None;
    }
    let address = address.trim().parse().ok()?;
    Some((host.to_ascii_lowercase(), address))
}
