// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The console app as its tests build it: the files under this crate, no
//! SSR, no span export and Laravel's session in memory.

use laravel::foundation::ApplicationBuilder;

use crate::config::Site;
use crate::interaction::Interaction;

/// The console over `site` and FerroSMART at `issuer`, configured for a
/// test.
pub fn configure(site: Site, issuer: &url::Url, interaction: Interaction) -> ApplicationBuilder {
    crate::console::configure(site, issuer, interaction)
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
