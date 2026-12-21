// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `GET /settings`: the settings FerroSMART runs on, each with where its
//! value came from (`docs/architecture.md` 13.27).
//!
//! The page reads them; an operator changes one in the configuration file
//! or the environment and restarts FerroSMART. No specification governs
//! the page: our own design.

use http::Method;
use laravel::inertia::{self, props};
use laravel::prelude::*;

use crate::admin::Admin;
use crate::http::handlers::overview::refused;
use crate::views::operator::SignedIn;
use crate::views::settings::Settings;

/// `GET /settings`: each setting with its value and its source.
///
/// # Errors
/// Fails with FerroSMART's `401` or `403`, and `503` when the settings
/// cannot be read.
pub async fn index(admin: Inject<Admin>, SignedIn(token): SignedIn) -> laravel::Result<Response> {
    let read = admin
        .call::<Settings>(&token, Method::GET, &["settings"], &[])
        .await
        .map_err(|error| refused(&error))?;
    Ok(inertia::render("Settings", props! { settings => read.settings }).into_response())
}
