// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The client secret of a confidential symmetric client.
//!
//! SMART App Launch 2.2.0, Client Authentication: Symmetric: the secret is
//! sent by HTTP Basic (`client_secret_basic`) or in the form
//! (`client_secret_post`), RFC 6749 §2.3.1, and verified against the
//! Argon2id hash the registry holds.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use ferrohealth_smart::basic::PasswordStore;
use http::{HeaderMap, header};

use crate::clients::{AuthMethod, Client};
use crate::form::Params;
use crate::server::AppState;

use super::{Refusal, server_error};

/// The name the one-entry store verifies a secret under: a client id may
/// carry a colon, which an RFC 7617 user-id may not.
const VERIFIED_AS: &str = "client";

/// How long a secret that verified is admitted with no key derivation (no
/// specification governs the lifetime: our own design).
const SECRET_CACHE_TTL: Duration = Duration::from_secs(60);

/// The client secrets that verified, per client: one store each, built over
/// the client's stored hash and holding `ferrohealth-smart`'s verified
/// credential cache, which keeps only an HMAC of what verified, never the
/// secret, never a secret that failed, and at most its bound of entries. A
/// client whose stored hash changes gets a new store, so its old entries go
/// with the old one (no specification governs the cache: our own design).
#[derive(Debug, Default)]
pub(crate) struct ClientSecrets {
    stores: Mutex<BTreeMap<String, (String, Arc<PasswordStore>)>>,
}

impl ClientSecrets {
    /// Returns the store of `client_id` over the PHC hash `phc`, built anew
    /// when the client has none or its hash changed.
    fn store(&self, client_id: &str, phc: &str) -> Result<Arc<PasswordStore>, Refusal> {
        let mut stores = self.stores.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((held, store)) = stores.get(client_id)
            && held == phc
        {
            return Ok(Arc::clone(store));
        }
        let unusable = |_error| Refusal::client("the client's secret cannot be verified");
        let store = Arc::new(
            PasswordStore::new()
                .with_user(VERIFIED_AS, secrecy::SecretString::from(phc.to_owned()))
                .map_err(unusable)?
                .with_cache(SECRET_CACHE_TTL)
                .map_err(unusable)?,
        );
        stores.insert(client_id.to_owned(), (phc.to_owned(), Arc::clone(&store)));
        Ok(store)
    }

    /// Drops the store of `client_id`, which has no secret to verify now.
    fn forget(&self, client_id: &str) {
        self.stores
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(client_id);
    }
}

/// A client id and secret a request presents.
pub(crate) struct Presented {
    /// The `client_id`.
    client_id: String,
    /// The secret.
    secret: secrecy::SecretString,
    /// How it was sent.
    method: AuthMethod,
}

/// Returns the client secret `headers` or `form` present, if any.
///
/// RFC 6749 §2.3.1: by HTTP Basic, the client id and secret each
/// form-urlencoded before the RFC 7617 encoding, or as the `client_id` and
/// `client_secret` form parameters. "The client MUST NOT use more than one
/// authentication method in each request" (RFC 6749 §2.3), so a request with
/// both, or with either beside a client assertion, is refused.
///
/// # Errors
/// Returns `invalid_request` for two methods at once, and `invalid_client`
/// for a Basic credential that cannot be read.
pub(crate) fn presented(headers: &HeaderMap, form: &Params) -> Result<Option<Presented>, Refusal> {
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Basic"));
    let posted = form.get("client_secret");
    let asserted = form.get("client_assertion").is_some();
    if usize::from(basic.is_some()) + usize::from(posted.is_some()) + usize::from(asserted) > 1 {
        return Err(Refusal::request(
            "the request uses more than one client authentication method",
        ));
    }
    if let Some((_, encoded)) = basic {
        let unreadable = || Refusal::client("the Basic credential cannot be read");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .map_err(|_unread| unreadable())?;
        let decoded = String::from_utf8(decoded).map_err(|_unread| unreadable())?;
        let (id, secret) = decoded.split_once(':').ok_or_else(unreadable)?;
        let id = decode(id).ok_or_else(unreadable)?;
        let secret = decode(secret).ok_or_else(unreadable)?;
        if form.get("client_id").is_some_and(|named| named != id) {
            return Err(Refusal::client(
                "the client_id is not the Basic credential's",
            ));
        }
        return Ok(Some(Presented {
            client_id: id,
            secret: secrecy::SecretString::from(secret),
            method: AuthMethod::ClientSecretBasic,
        }));
    }
    let Some(secret) = posted else {
        return Ok(None);
    };
    let client_id = form
        .get("client_id")
        .ok_or(Refusal::client("the client_secret names no client_id"))?;
    Ok(Some(Presented {
        client_id: client_id.to_owned(),
        secret: secrecy::SecretString::from(secret.to_owned()),
        method: AuthMethod::ClientSecretPost,
    }))
}

/// Returns `value` form-urlencoding decoded (RFC 6749 Appendix B), or
/// `None` when it decodes to no UTF-8.
fn decode(value: &str) -> Option<String> {
    let bytes: Vec<u8> = url::form_urlencoded::parse(format!("v={value}").as_bytes())
        .next()
        .map(|(_, decoded)| decoded.into_owned().into_bytes())?;
    String::from_utf8(bytes).ok()
}

/// Authenticates the confidential symmetric client of `presented`, by the
/// method it registered (RFC 7591 §2 `token_endpoint_auth_method`).
///
/// An unknown client, a client of another method and a wrong secret all
/// answer one `invalid_client`, and the key derivation runs for each, so the
/// answer tells no client from another (`ferrohealth_smart::basic`, after
/// the OWASP Password Storage Cheat Sheet: our own design).
///
/// # Errors
/// Returns `invalid_client` when the secret does not hold.
pub(crate) async fn authenticate(
    state: &AppState,
    presented: Presented,
) -> Result<Client, Refusal> {
    let client = state
        .store()
        .client(&presented.client_id)
        .await
        .map_err(|error| server_error("the client registry cannot be read", &error))?;
    let symmetric = client.filter(|client| client.auth_method == presented.method);
    let cache = state.client_secrets();
    let store = if let Some(hash) = symmetric
        .as_ref()
        .and_then(|client| client.secret_hash.as_ref())
    {
        cache.store(&presented.client_id, hash.phc())?
    } else {
        cache.forget(&presented.client_id);
        Arc::new(PasswordStore::new())
    };
    let verified = tokio::task::spawn_blocking(move || verifies(&store, presented.secret))
        .await
        .map_err(|error| server_error("the secret could not be verified", &error))?;
    match symmetric {
        Some(client) if verified => Ok(client),
        _ => Err(Refusal::client("the client secret does not hold")),
    }
}

/// Returns whether `secret` is the one `store` verifies, through its
/// verified-credential cache when it has one.
fn verifies(store: &PasswordStore, secret: secrecy::SecretString) -> bool {
    // NOTE: RFC 7617 §2, the store's cache keys the user-id and password pair a
    // Basic field value carries; a client id is no user-id, so the store's one
    // user stands for it.
    ferrohealth_smart::basic::Credential::new(VERIFIED_AS, secret)
        .is_ok_and(|credential| store.verify(&credential.header_value()).is_ok())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{ClientSecrets, verifies};

    /// A PHC hash of `secret`.
    fn phc(secret: &str) -> String {
        crate::clients::hash_secret(secret).expect("hashed")
    }

    #[test]
    fn a_client_keeps_its_store_until_its_hash_changes_or_it_is_forgotten() {
        let cache = ClientSecrets::default();
        let first = phc("one");
        let held = cache.store("gateway", &first).expect("a store");
        assert!(Arc::ptr_eq(
            &held,
            &cache.store("gateway", &first).expect("a store")
        ));
        let changed = cache.store("gateway", &phc("two")).expect("a store");
        assert!(
            !Arc::ptr_eq(&held, &changed),
            "a new hash builds a new store"
        );
        cache.forget("gateway");
        assert!(!Arc::ptr_eq(
            &changed,
            &cache.store("gateway", &phc("two")).expect("a store")
        ));
    }

    #[test]
    fn a_secret_that_verified_is_cached_and_a_wrong_one_is_not() {
        let drawn = || crate::authorize::random().expect("a secret");
        let (right, wrong) = (drawn(), drawn());
        let cache = ClientSecrets::default();
        let store = cache.store("gateway", &phc(&right)).expect("a store");
        let entries = || store.cache_usage().expect("a cache").entries;
        let secret = |value: &str| secrecy::SecretString::from(value.to_owned());
        assert!(!verifies(&store, secret(&wrong)));
        assert_eq!(0, entries(), "a wrong secret is never cached");
        assert!(verifies(&store, secret(&right)));
        assert!(verifies(&store, secret(&right)));
        assert_eq!(1, entries(), "the secret that verified is cached once");
        assert!(!verifies(&store, secret(&wrong)));
    }
}
