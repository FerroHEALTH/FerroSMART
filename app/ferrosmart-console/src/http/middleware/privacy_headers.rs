// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `Cache-Control: no-store`, `Referrer-Policy: no-referrer` and
//! `X-Frame-Options: DENY` on every response.

use laravel::http::{Next, Request, Response, middleware};

/// Sends `no-store`, `no-referrer` and `DENY` on every response, so no page
/// the console answers is kept in a browser or proxy cache, no address of
/// the console, a challenge among them, reaches another site as a referrer,
/// and no other site frames a page a person decides on.
// NOTE: RFC 9111 §5.2.2.5, W3C Referrer Policy §3.1 and RFC 7034 §2.1 with RFC 9700
// §4.16: a cache stores no part of the answer, and no site frames an authorization page.
#[middleware]
pub async fn privacy_headers(request: Request, next: Next) -> Response {
    next.run(request)
        .await
        .with_header(http::header::CACHE_CONTROL, "no-store")
        .with_header(http::header::REFERRER_POLICY, "no-referrer")
        .with_header(http::header::X_FRAME_OPTIONS, "DENY")
}
