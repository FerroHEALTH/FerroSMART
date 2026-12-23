// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The console app as its tests build it: the files under this crate, no
//! SSR and Laravel's session in memory.

use laravel::foundation::ApplicationBuilder;

use crate::config::{Server, Site};
use crate::console::Services;

/// The console behind the proxies of `server`, over `site`, FerroSMART at `issuer` and `services`,
/// configured for a test.
pub fn configure(
    server: Server,
    site: Site,
    issuer: &url::Url,
    services: Services,
) -> ApplicationBuilder {
    crate::console::configure(server, site, issuer, services)
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_ENV", "testing"),
            ("APP_DEBUG", "false"),
            ("APP_URL", "https://console.example.org"),
            ("CACHE_STORE", "memory"),
            ("INERTIA_SSR", "false"),
            ("SESSION_DRIVER", "memory"),
        ])
}
