// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The two protocol pages FerroSMART draws itself, in plain HTML.
//!
//! They are the form of the SAML HTTP-POST binding and the OpenID4VP Digital
//! Credentials API page. Every screen a person decides on is the UI's
//! (`docs/architecture.md` §13.34). No specification governs their markup:
//! our own design.

use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderValue, StatusCode, header};

pub mod saml;
pub mod wallet;

/// Returns the document titled `title` around the markup `body`, with the
/// headers of a page whose `form-action` adds the origins `form` to its own.
fn respond(title: &str, body: &str, form: &[String]) -> Response {
    let html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title}</title></head><body><main>{body}</main></body></html>",
        title = crate::saml::Escaped(title),
    );
    let mut response = (StatusCode::OK, axum::response::Html(html)).into_response();
    let mut form_action = String::from("'self'");
    for origin in form {
        form_action.push(' ');
        form_action.push_str(origin);
    }
    let policy = format!(
        "default-src 'none'; script-src 'self'; form-action {form_action}; \
         frame-ancestors 'none'; base-uri 'none'"
    );
    let headers = response.headers_mut();
    page_headers(headers, &policy);
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

/// Sets the headers every page FerroSMART draws carries: the content
/// security `policy`, never cached, no referrer, no sniffing.
pub(crate) fn page_headers(headers: &mut HeaderMap, policy: &str) {
    if let Ok(policy) = HeaderValue::from_str(policy) {
        headers.insert(header::CONTENT_SECURITY_POLICY, policy);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
}
