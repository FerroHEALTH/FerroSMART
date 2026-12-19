// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The Content-Security-Policy, with a nonce made for each request.

use std::sync::Arc;

use laravel::http::{Middleware, Next, Request, Response};
use laravel::view;

/// The policy header, enforced or, in debug mode, report-only so Vite's
/// development server runs.
#[derive(Debug, Clone)]
pub struct ContentSecurityPolicy {
    header: &'static str,
    form_action: Arc<str>,
}

impl ContentSecurityPolicy {
    /// The enforced policy for the console of FerroSMART at `issuer`.
    ///
    /// Its `form-action` admits the console and FerroSMART: a browser holds
    /// every redirect a form submission follows to `form-action`, and a
    /// decision is answered with a redirect to FerroSMART.
    #[must_use]
    pub fn new(issuer: &url::Url) -> Self {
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
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let nonce = laravel::str::random(32);
        view::use_csp_nonce(&nonce);
        let response = next.run(request).await;
        if response.headers().contains_key(self.header) {
            return Ok(response);
        }
        // NOTE: CSP Level 3 §6.1.1 and §8.2: scripts only by this request's nonce, and what a
        // nonced script loads; styles stay inline-capable (owner decision, FerroUI#776).
        let policy = format!(
            "default-src 'self'; script-src 'nonce-{nonce}' 'strict-dynamic'; \
             style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; \
             object-src 'none'; base-uri 'none'; form-action {}; frame-ancestors 'none'",
            self.form_action
        );
        Ok(response.with_header(self.header, policy))
    }
}
