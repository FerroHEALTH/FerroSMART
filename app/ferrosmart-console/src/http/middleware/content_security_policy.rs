// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The Content-Security-Policy, with a nonce made for each request.

use std::sync::{Arc, OnceLock};

use laravel::http::{Middleware, Next, Request, Response};
use laravel::view;
use url::Url;

/// The policy header, enforced or, in debug mode, report-only so Vite's
/// development server runs.
#[derive(Debug, Clone)]
pub struct ContentSecurityPolicy {
    header: &'static str,
    form_action: Arc<str>,
}

/// The one origin beside the console's own that a page draws images from.
///
/// It is the logo of the app the page names, from its registration (RFC
/// 7591 §2, `logo_uri`). The middleware hands each request a fresh one, and
/// the handler that draws the logo admits its origin.
#[derive(Debug, Clone, Default)]
pub struct ImageSource(Arc<OnceLock<String>>);

impl ImageSource {
    /// Admits the origin of `logo`, an `https` URL, and answers whether
    /// the page may draw it: a logo of another scheme, or of a second
    /// origin, is not drawn.
    #[must_use]
    pub fn admit(&self, logo: &Url) -> bool {
        if logo.scheme() != "https" {
            return false;
        }
        let origin = logo.origin().ascii_serialization();
        self.0.get_or_init(|| origin.clone()) == &origin
    }
}

impl ContentSecurityPolicy {
    /// The enforced policy for the console of FerroSMART at `issuer`.
    ///
    /// Its `form-action` admits the console and FerroSMART: a browser holds
    /// every redirect a form submission follows to `form-action`, and a
    /// decision is answered with a redirect to FerroSMART.
    #[must_use]
    pub fn new(issuer: &Url) -> Self {
        // NOTE: CSP Level 3 §6.4.2 and docs/architecture.md 13.34: the redirect_to a
        // decision answers is FerroSMART's, a navigation form-action governs.
        let form_action = format!("'self' {}", issuer.origin().ascii_serialization());
        Self {
            header: "content-security-policy",
            form_action: form_action.into(),
        }
    }

    /// The same policy, report-only in `debug` mode.
    #[must_use]
    pub fn for_debug(self, debug: bool) -> Self {
        if debug {
            Self {
                header: "content-security-policy-report-only",
                ..self
            }
        } else {
            self
        }
    }
}

impl Middleware for ContentSecurityPolicy {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let nonce = laravel::str::random(32);
        view::use_csp_nonce(&nonce);
        let images = ImageSource::default();
        request.extensions_mut().insert(images.clone());
        let response = next.run(request).await;
        if response.headers().contains_key(self.header) {
            return Ok(response);
        }
        let logo = images.0.get().map_or_default(|origin| format!(" {origin}"));
        // NOTE: CSP Level 3 §6.1.1 and §8.2: scripts only by this request's nonce, and what a
        // nonced script loads; styles stay inline-capable (owner decision, FerroUI#776).
        let policy = format!(
            "default-src 'self'; script-src 'nonce-{nonce}' 'strict-dynamic'; \
             style-src 'self' 'unsafe-inline'; img-src 'self' data:{logo}; connect-src 'self'; \
             object-src 'none'; base-uri 'none'; form-action {}; frame-ancestors 'none'",
            self.form_action
        );
        Ok(response.with_header(self.header, policy))
    }
}
