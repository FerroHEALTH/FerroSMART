// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! Why a request stops before the flow goes on, and the marker a fault's
//! response carries to the layer that sends it to the UI
//! (`docs/architecture.md` §13.34).

use axum::response::{IntoResponse, Response};
use http::{StatusCode, header};

/// Why a page answers instead of the flow going on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The client or its redirect URI is not registered, so the browser is
    /// not sent back to it (RFC 6749 §4.1.2.1).
    UnknownClient,
    /// The redirect URI is not one the client registered.
    UnknownRedirect,
    /// The request lapsed or was already decided.
    Lapsed,
    /// The request began in another browser.
    OtherBrowser,
    /// The request could not be read.
    BadRequest,
    /// The person's own record, which their `fhirUser` names, cannot be
    /// read, or has no EHR they may see.
    NoOwnRecord,
    /// The record of the launch is not one the person may open: there is none,
    /// or its server does not let them act for whom it is about.
    RecordRefused,
    /// The person's login does not reach the eIDAS level of assurance the
    /// provider or the deployment holds it to.
    Assurance,
    /// An app that registered itself sent a request this server refuses
    /// before the person signed in, so the browser is not sent back to it.
    Refused,
    /// The server failed.
    Server,
}

/// The marker a fault page carries, which the interaction layer turns into
/// an `error` challenge (`docs/architecture.md` §13.34).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Faulted {
    /// The fault's code.
    pub error: &'static str,
    /// The roles that would grant a scope, on the no-scope page.
    pub roles: Vec<String>,
    /// The way back to the app with `access_denied`, on the no-scope page.
    pub redirect_to: Option<String>,
}

impl Fault {
    /// The fault's code, as an `error` challenge names it. No specification
    /// governs the codes: our own design.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownClient => "unknown_client",
            Self::UnknownRedirect => "unknown_redirect",
            Self::Lapsed => "lapsed",
            Self::OtherBrowser => "other_browser",
            Self::BadRequest => "bad_request",
            Self::NoOwnRecord => "no_own_record",
            Self::RecordRefused => "record_refused",
            Self::Assurance => "assurance",
            Self::Refused => "refused",
            Self::Server => "server_error",
        }
    }
}

impl Fault {
    /// The HTTP status of the fault's response.
    #[must_use]
    pub const fn status(self) -> StatusCode {
        match self {
            Self::UnknownClient | Self::UnknownRedirect | Self::BadRequest | Self::Refused => {
                StatusCode::BAD_REQUEST
            }
            Self::Lapsed => StatusCode::NOT_FOUND,
            Self::OtherBrowser | Self::NoOwnRecord | Self::RecordRefused | Self::Assurance => {
                StatusCode::FORBIDDEN
            }
            Self::Server => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// The fault's bare response: its status and the [`Faulted`] marker, which
/// the interaction layer sends to the UI.
impl IntoResponse for Fault {
    fn into_response(self) -> Response {
        faulted(
            self.status(),
            Faulted {
                error: self.code(),
                roles: Vec::new(),
                redirect_to: None,
            },
        )
    }
}

/// Returns the response that tells the person no scope the client asked is
/// theirs: the configured `roles` that would grant one, and the way `back`
/// to the app, which carries `access_denied`.
#[must_use]
pub fn no_scope(roles: &[&str], back: &str) -> Response {
    faulted(
        StatusCode::FORBIDDEN,
        Faulted {
            error: "no_scope",
            roles: roles.iter().map(|role| (*role).to_owned()).collect(),
            redirect_to: Some(back.to_owned()),
        },
    )
}

/// Logs `error` with its whole chain and returns the server's fault.
pub fn server_error(error: &dyn std::error::Error) -> Response {
    tracing::error!(error = %ferrohealth_server::run::chain(error), "a page failed");
    Fault::Server.into_response()
}

/// Returns the bare response of `status` that carries `marker` and is
/// never cached.
fn faulted(status: StatusCode, marker: Faulted) -> Response {
    let mut response = (status, [(header::CACHE_CONTROL, "no-store")]).into_response();
    response.extensions_mut().insert(marker);
    response
}
