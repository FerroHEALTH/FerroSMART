// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The page that carries an `AuthnRequest` to a SAML identity provider by
//! the HTTP-POST binding (saml-bindings-2.0-os §3.5.4).

use axum::response::Response;
use url::Url;

use crate::saml::Escaped;

/// Returns the page whose form posts `fields` to the provider's `action`.
///
/// The page runs no script, so the person presses Continue.
#[must_use]
pub fn post(action: &Url, fields: &[(&str, &str)]) -> Response {
    let inputs = fields
        .iter()
        .map(|(name, value)| {
            format!(
                "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                Escaped(name),
                Escaped(value)
            )
        })
        .collect::<Vec<_>>()
        .concat();
    let body = format!(
        "<h1>Continue to sign in</h1><p>Your sign-in continues at your identity provider.</p>\
         <form method=\"post\" action=\"{action}\">{inputs}\
         <button type=\"submit\">Continue</button></form>",
        action = Escaped(action.as_str()),
    );
    let reach = crate::upstream::origins_of(std::iter::once(action));
    super::respond("Continue to sign in", &body, &reach)
}
