// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The Trust pages: the identity providers people log in at and the keys
//! that sign every token (`docs/architecture.md` 13.8, 13.11 and 13.27).
//!
//! The providers come from `GET /admin/upstreams`, which reads each
//! OpenID Connect provider's documents when it is asked, with where each
//! carries roles from `GET /admin/roles`. The keys come from
//! `GET /admin/keys`, and the public key set from `{issuer}/jwks` as any
//! resource server reads it. No specification governs the pages: our own
//! design.

use http::Method;
use laravel::inertia::{self, props};
use laravel::prelude::*;

use crate::admin::{AccessToken, Admin};
use crate::http::handlers::overview::refused;
use crate::views::operator::SignedIn;
use crate::views::policy::Roles;
use crate::views::trust::{KeyRing, KeyShown, ProviderShown, Rotation, Upstreams};

/// Every provider with where it carries roles, in configuration order.
async fn providers(admin: &Admin, token: &AccessToken) -> laravel::Result<Vec<ProviderShown>> {
    let (upstreams, roles) = tokio::join!(
        admin.call::<Upstreams>(token, Method::GET, &["upstreams"], &[]),
        admin.call::<Roles>(token, Method::GET, &["roles"], &[]),
    );
    let upstreams = upstreams.map_err(|error| refused(&error))?;
    let mut claims = roles.map_err(|error| refused(&error))?.upstreams;
    Ok(upstreams
        .upstreams
        .into_iter()
        .map(|read| {
            let held = claims
                .iter()
                .position(|claims| claims.name == read.name)
                .map(|index| claims.swap_remove(index));
            ProviderShown::new(read, held)
        })
        .collect())
}

/// `GET /upstreams`: every identity provider, each document read now.
///
/// # Errors
/// Fails with FerroSMART's `401` or `403`, and `503` when the providers or
/// the roles cannot be read.
pub async fn upstreams(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
) -> laravel::Result<Response> {
    let providers = providers(&admin, &token).await?;
    Ok(inertia::render("Upstreams/Index", props! { providers => providers }).into_response())
}

/// `GET /upstreams/{name}`: one identity provider.
///
/// # Errors
/// Fails with `404` for a provider the configuration does not name, with
/// FerroSMART's `401` or `403`, and `503` when the providers or the roles
/// cannot be read.
pub async fn upstream(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Params(name): Params<String>,
) -> laravel::Result<Response> {
    let provider = providers(&admin, &token)
        .await?
        .into_iter()
        .find(|provider| provider.name == name)
        .or_abort(404)?;
    Ok(inertia::render("Upstreams/Show", props! { provider => provider }).into_response())
}

/// The keys and their rotation.
async fn keys(admin: &Admin, token: &AccessToken) -> laravel::Result<(Rotation, Vec<KeyShown>)> {
    let keys = admin
        .call::<KeyRing>(token, Method::GET, &["keys"], &[])
        .await
        .map_err(|error| refused(&error))?;
    let rotation = Rotation::from(&keys);
    Ok((
        rotation,
        keys.keys.into_iter().map(KeyShown::from).collect(),
    ))
}

/// `GET /keys`: every signing key with where it stands in its rotation.
///
/// # Errors
/// Fails with FerroSMART's `401` or `403`, and `503` when the keys cannot
/// be read.
pub async fn index(admin: Inject<Admin>, SignedIn(token): SignedIn) -> laravel::Result<Response> {
    let (rotation, keys) = keys(&admin, &token).await?;
    Ok(
        inertia::render("Keys/Index", props! { rotation => rotation, keys => keys })
            .into_response(),
    )
}

/// `GET /keys/{kid}`: one signing key, with the key of its algorithm that
/// takes over from it.
///
/// # Errors
/// Fails with `404` for a key FerroSMART does not publish, with
/// FerroSMART's `401` or `403`, and `503` when the keys cannot be read.
pub async fn show(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Params(kid): Params<String>,
) -> laravel::Result<Response> {
    let (rotation, keys) = keys(&admin, &token).await?;
    let key = keys
        .iter()
        .find(|key| key.kid.as_deref() == Some(kid.as_str()))
        .cloned()
        .or_abort(404)?;
    let next = (key.state == "active")
        .then(|| {
            keys.into_iter()
                .find(|other| other.state == "next" && other.alg == key.alg)
        })
        .flatten();
    Ok(inertia::render(
        "Keys/Show",
        props! { rotation => rotation, signing => key, next => next },
    )
    .into_response())
}

/// `GET /keys/set`: the public key set as FerroSMART serves it, beside the
/// state of each of its keys.
///
/// # Errors
/// Fails with FerroSMART's `401` or `403`, and `503` when the keys or the
/// set cannot be read.
pub async fn key_set(admin: Inject<Admin>, SignedIn(token): SignedIn) -> laravel::Result<Response> {
    let (listed, published) = tokio::join!(keys(&admin, &token), admin.published_keys());
    let (_rotation, keys) = listed?;
    let published = published.map_err(|error| refused(&error))?;
    Ok(inertia::render(
        "Keys/Set",
        props! {
            address => published.address.as_str(),
            lifetime => published.max_age,
            keys => keys,
            set => published.set,
        },
    )
    .into_response())
}
