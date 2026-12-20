// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The pages with no challenge: the person signed out or stayed, and a fault
//! FerroSMART names by its code alone (`docs/architecture.md` 13.34, The
//! error pages).

use laravel::inertia::{self, Page, props};
use laravel::prelude::*;

use crate::interaction::Fault;

/// The fault FerroSMART names in the query.
#[laravel::query]
#[derive(Debug)]
pub struct FaultQuery {
    /// The fault's code; an unknown one is the server's own fault.
    code: Option<Fault>,
}

/// `GET /signed-out`: the person logged out.
pub async fn signed_out() -> Page {
    inertia::render("Auth/SignedOut", props! {})
}

/// `GET /stayed`: the person declined to log out and stays signed in.
pub async fn stayed() -> Page {
    inertia::render("Auth/Stayed", props! {})
}

/// `GET /error?code=<fault>`: a fault with no live request.
pub async fn fault(Query(query): Query<FaultQuery>) -> Page {
    match query.code.unwrap_or(Fault::ServerError) {
        Fault::Lapsed => inertia::render("Auth/Ended", props! {}),
        fault => inertia::render("Auth/Fault", props! { fault => fault }),
    }
}
