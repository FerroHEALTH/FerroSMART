// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The address of the person a request is for, passed on to FerroSMART.
//!
//! FerroSMART's audit record names the address a call came from. A call of
//! the console comes from the console's machine, so each one names the
//! person's own address in `X-Forwarded-For`. FerroSMART believes it when
//! its `[server] trusted_proxies` holds the console.

use std::net::IpAddr;

use laravel::http::{Next, Request, Response, middleware};
use reqwest::RequestBuilder;

/// The header FerroSMART reads with `forwarded_header = "x-forwarded-for"`.
const FORWARDED_FOR: &str = "x-forwarded-for";

tokio::task_local! {
    /// The address the request this task answers came from.
    static ADDRESS: IpAddr;
}

/// Keeps the address the request came from for the calls made for it.
// NOTE: RFC 7239 §8.1: the address is the peer's, or the one a proxy of `[server]
// trusted_proxies` names, so a caller cannot choose it.
#[middleware]
pub async fn keep_address(request: Request, next: Next) -> Response {
    ADDRESS.scope(request.ip(), next.run(request)).await
}

/// `call` with the address of the person it is made for, when one is known.
pub(crate) fn on_behalf(call: RequestBuilder) -> RequestBuilder {
    match ADDRESS.try_with(|address| *address) {
        Ok(address) if !address.is_unspecified() => call.header(FORWARDED_FOR, address.to_string()),
        Ok(_unknown) => call,
        // NOTE: a call outside a request, such as the read of the metadata at start, is for nobody.
        Err(_outside) => call,
    }
}
