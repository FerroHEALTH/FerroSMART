// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The props every page shares, and the Inertia settings that keep a page's
//! data out of the browser's history.

use laravel::inertia::{self, Props, props};
use laravel::prelude::*;

use crate::config::Site;
use crate::preferences::Locale;

/// The session key of the notice a page shows once, such as an expired form.
pub const NOTICE: &str = "notice";

/// This build of the console.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct Product {
    /// The release the console was built as.
    pub version: &'static str,
}

/// The console's Inertia middleware.
#[derive(Debug, Clone)]
pub struct HandleInertiaRequests {
    /// What every page names.
    pub site: Site,
}

impl inertia::Middleware for HandleInertiaRequests {
    fn share(&self, request: &Request) -> impl Future<Output = laravel::Result<Props>> + Send {
        std::future::ready(Ok(props! {
            locale => Locale::of(request),
            product => Product { version: env!("CARGO_PKG_VERSION") },
            site => self.site.clone(),
            notice => request.session().ok().and_then(|session| session.get::<String>(NOTICE)),
            requestId => request.id().map(str::to_owned),
            at => jiff::Timestamp::now().to_string(),
            // NOTE: laravel-rust 0.4 csrf.md, "Forms": a form posted without script carries the
            // token in `_token`; a request outside the `web` group has no session, so no token.
            csrfToken => laravel::session::csrf_token().ok(),
        }))
    }

    // NOTE: laravel-rust 0.4 inertia.md, "History encryption": a page's props reach the
    // browser's history encrypted, so a challenge is not read back from it.
    fn configure(&self, config: inertia::Config) -> inertia::Config {
        config.encrypt_history(true)
    }

    fn error_page(&self) -> Option<&str> {
        Some("Error")
    }
}
