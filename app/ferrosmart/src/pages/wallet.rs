// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The page that offers the EUDI Wallet (`docs/architecture.md` §13.32).
//!
//! Its link invokes the wallet by redirect, so the page works with no
//! script. Its module, served from FerroSMART's own origin, asks the
//! browser through the W3C Digital Credentials API instead where the
//! browser has it, and posts the wallet's answer back by the page's own
//! form (OpenID4VP 1.0 Appendix A; HAIP 1.0 §5.2).

use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use url::Url;

use crate::saml::Escaped;
use crate::server::AppState;
use crate::store::Pending;
use crate::upstream::wallet::{DIGITAL_CREDENTIALS_ROUTE, MODULE_ROUTE};

/// The module that asks the browser for the wallet's answer.
const MODULE: &str = include_str!("../../scripts/wallet.js");

/// Returns the page that offers the wallet for `pending`: the
/// `invocation` link, and the signed `request` the module hands the
/// Digital Credentials API.
#[must_use]
pub fn page(state: &AppState, pending: &Pending, invocation: &Url, request: &str) -> Response {
    let body = format!(
        "<h1>Sign in with your EUDI Wallet</h1>\
         <p>Share your person identification data from your European Digital Identity Wallet. \
         Your browser may offer a wallet on this device or on your phone.</p>\
         <div data-ferrosmart-wallet data-request=\"{request}\">\
         <a href=\"{invocation}\">Open your wallet</a>\
         <form method=\"post\" action=\"{action}\" hidden>\
         <input type=\"hidden\" name=\"form_token\" value=\"{token}\">\
         <input type=\"hidden\" name=\"data\" value=\"\"></form></div>\
         <script type=\"module\" src=\"{module}\"></script>",
        request = Escaped(request),
        invocation = Escaped(invocation.as_str()),
        action = Escaped(&state.settings().endpoint(DIGITAL_CREDENTIALS_ROUTE)),
        token = Escaped(&pending.form_token),
        module = Escaped(&state.settings().endpoint(MODULE_ROUTE)),
    );
    // NOTE: CSP Level 3 §6.4.2, form-action also holds the redirect that follows the
    // post, which a refused or declined answer sends to the app.
    let app = Url::parse(&pending.redirect_uri)
        .ok()
        .map(|url| url.origin().ascii_serialization())
        .filter(|origin| origin != "null");
    super::respond(
        "Sign in with your EUDI Wallet",
        &body,
        &app.into_iter().collect::<Vec<_>>(),
    )
}

/// Returns the module of the wallet page, as JavaScript.
#[must_use]
pub fn module() -> Response {
    let mut response = (StatusCode::OK, MODULE).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}
