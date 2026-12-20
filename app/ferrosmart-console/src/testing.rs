// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The console app as its tests build it: the files under this crate, no
//! SSR, no span export and Laravel's session in memory.

use laravel::foundation::ApplicationBuilder;

use crate::config::Site;
use crate::console::Services;

/// The console over `site`, FerroSMART at `issuer` and `services`,
/// configured for a test.
pub fn configure(site: Site, issuer: &url::Url, services: Services) -> ApplicationBuilder {
    crate::console::configure(site, issuer, services)
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_ENV", "testing"),
            ("APP_DEBUG", "false"),
            ("APP_URL", "https://console.example.org"),
            ("CACHE_STORE", "memory"),
            ("INERTIA_SSR", "false"),
            ("OTEL_SDK_DISABLED", "true"),
            ("SESSION_DRIVER", "memory"),
        ])
}
