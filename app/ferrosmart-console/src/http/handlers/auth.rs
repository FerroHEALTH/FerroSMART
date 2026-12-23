// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The operator's way in and out: the sign-in, which hands the browser to
//! FerroSMART's own login, and the session-expired page.

use ferrohealth_session::paths::LOGIN;
use ferrohealth_session::record::Held;
use laravel::inertia::{self, props};
use laravel::prelude::*;

/// `GET /sign-in`: an operator who is signed in goes home.
///
/// Anyone else goes to `GET /login`, which sends the browser to
/// FerroSMART's authorization endpoint. FerroSMART's own sign-in page is the one the
/// operator sees, so the console draws none of its own.
///
/// # Errors
/// Fails with a `500` on a route without Inertia's middleware.
pub async fn sign_in(request: Request) -> laravel::Result<Response> {
    if matches!(request.extension::<Held>(), Some(Held::SignedIn(_))) {
        return Ok(Redirect::to("/").status(303).into_response());
    }
    // NOTE: laravel-rust 0.5 inertia.md, "External redirects": an Inertia visit takes a
    // 409 with X-Inertia-Location and loads the page whole, as the authorization request needs.
    Ok(inertia::location(LOGIN)?.into_response())
}

/// `GET /session-expired`: the page a request whose session ended lands
/// on. It clears the encrypted history, so the back button shows no page
/// of the session.
pub async fn expired() -> Response {
    // NOTE: laravel-rust 0.5 inertia.md, "History encryption": clearing the history
    // rotates its key, so no page of the ended session decrypts again.
    inertia::render("Auth/SessionExpired", props! {})
        .clear_history()
        .into_response()
}
