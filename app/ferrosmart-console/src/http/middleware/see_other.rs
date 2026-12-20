// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A `303 See Other` for every redirect that answers a plain form post.

use laravel::http::{Next, Request, Response, middleware};

/// Answers a plain form post's redirect with `303` in place of `302`, so the
/// browser follows it with a `GET` and never posts the form again. An
/// Inertia visit keeps the framework's own answer.
// NOTE: RFC 9110 §15.4.4 and RFC 9700 §4.12: a redirect after a POST that should become a
// GET is a 303, which no user agent answers by posting again.
#[middleware]
pub async fn see_other(request: Request, next: Next) -> Response {
    let plain_post =
        request.method() == http::Method::POST && request.header("X-Inertia").is_none();
    let mut response = next.run(request).await;
    if plain_post && response.status() == http::StatusCode::FOUND {
        *response.status_mut() = http::StatusCode::SEE_OTHER;
    }
    response
}
