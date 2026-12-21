// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `GET /`: the overview, read from the admin API as the operator in three
//! calls at once (`docs/architecture.md` 13.27): the counts, the providers'
//! state and the signing keys.
//!
//! The counts are the page: a refused or failed read of them answers the
//! `Error` page with its status. The providers and the keys are each a
//! card, and a failed read of one is drawn as that card's failure.

use http::Method;
use laravel::inertia::{self, props};
use laravel::prelude::*;

use crate::admin::{Admin, AdminError};
use crate::views::operator::SignedIn;
use crate::views::overview::{Key, Overview, Part, Provider};
use crate::views::trust::{KeyRing, Upstreams};

/// The overview page.
///
/// # Errors
/// Fails with FerroSMART's `401` or `403` for the counts, and `503` when
/// they cannot be read.
pub async fn show(admin: Inject<Admin>, SignedIn(token): SignedIn) -> laravel::Result<Response> {
    let (overview, upstreams, keys) = tokio::join!(
        admin.call::<Overview>(&token, Method::GET, &["overview"], &[]),
        admin.call::<Upstreams>(&token, Method::GET, &["upstreams"], &[]),
        admin.call::<KeyRing>(&token, Method::GET, &["keys"], &[]),
    );
    let overview = overview.map_err(|error| refused(&error))?;
    let providers: Part<Provider> = part(upstreams.map(|read| read.upstreams));
    let keys: Part<Key> = part(keys.map(|read| read.keys));
    Ok(inertia::render(
        "Overview",
        props! { overview => overview, providers => providers, keys => keys },
    )
    .into_response())
}

/// The part a read answers, each item as the page shows it.
fn part<R, T: From<R>>(read: Result<Vec<R>, AdminError>) -> Part<T> {
    match read {
        Ok(items) => Part::Read {
            items: items.into_iter().map(T::from).collect(),
        },
        Err(error) => {
            logged(&error);
            Part::Failed {
                status: error.status().as_u16(),
            }
        }
    }
}

/// The error a handler answers for a failed read of the admin API: the
/// operator's `401` or `403`, else `503`, rendered as the `Error` page. The
/// answer's body never reaches the browser or a log line.
pub fn refused(error: &AdminError) -> laravel::Error {
    logged(error);
    laravel::abort(error.status())
}

/// The value a read of one record of the admin API answered. A record
/// FerroSMART does not hold answers `404`; every other failure answers as
/// [`refused`] does.
///
/// # Errors
/// Fails with `404` for a record FerroSMART does not hold, and as
/// [`refused`] for every other failure.
pub fn found<T>(answer: Result<T, AdminError>) -> laravel::Result<T> {
    match answer {
        Ok(value) => Ok(value),
        Err(AdminError::Refused { status }) if status == StatusCode::NOT_FOUND => {
            Err(laravel::abort(StatusCode::NOT_FOUND))
        }
        Err(error) => Err(refused(&error)),
    }
}

fn logged(error: &AdminError) {
    tracing::warn!(kind = error.kind(), status = %error.status(), "a read of FerroSMART's admin API failed");
}
