// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The pages every operator has, whatever their role.
//!
//! Help holds the book and About, and Profile the operator's own account
//! as their session holds it. Neither reads the admin API, so a person signed in without
//! `user/admin` reaches both.

use ferrohealth_session::record::Held;
use laravel::inertia::{self, props};
use laravel::prelude::*;
use serde::Serialize;

use crate::admin::Admin;

/// `GET /help`: the book, the shortcuts, what is new and About.
pub async fn help(admin: Inject<Admin>) -> Response {
    inertia::render(
        "Help",
        props! {
            version => env!("CARGO_PKG_VERSION"),
            notes => crate::about::NOTES,
            issuer => admin.issuer().as_str().trim_end_matches('/'),
        },
    )
    .into_response()
}

/// The operator's own account, as their session holds it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    /// When they signed in, in seconds since the Unix epoch.
    pub signed_in_at: i64,
    /// The seconds before the session ends unless they act.
    pub idle_seconds: u32,
    /// The seconds before the session ends whatever they do.
    pub absolute_seconds: u32,
    /// The scopes FerroSMART granted the sign-in, sorted.
    pub scopes: Vec<String>,
    /// FerroSMART's page that lists and withdraws the apps they allowed.
    pub manage: String,
}

/// `GET /profile`: the operator's account: who signed in, when the session
/// ends, what the sign-in was granted, and the way to the apps they
/// allowed.
///
/// # Errors
/// Fails with `401` for a request without a live session, which the gate
/// does not let through.
pub async fn profile(admin: Inject<Admin>, request: Request) -> laravel::Result<Response> {
    let Some(Held::SignedIn(session)) = request.extension::<Held>() else {
        laravel::abort!(401)
    };
    let left = session.left();
    let mut scopes = session.scopes().to_vec();
    scopes.sort();
    let account = Account {
        signed_in_at: session.signed_in_at(),
        idle_seconds: left.idle,
        absolute_seconds: left.absolute,
        scopes,
        manage: admin
            .issuer()
            .join("manage")
            .map_err(|_unjoinable| laravel::abort(500))?
            .into(),
    };
    Ok(inertia::render("Profile", props! { account => account }).into_response())
}
