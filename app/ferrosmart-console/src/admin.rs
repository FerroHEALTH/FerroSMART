// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The client of FerroSMART's admin API, as the signed-in operator
//! (`docs/architecture.md` 13.27).
//!
//! Each read carries the operator's own access token, which the session
//! keeps in this process and never hands to the browser. A refusal keeps
//! FerroSMART's status and drops its body, so no answer of the API reaches
//! a page, a log line or an error message. No specification governs the
//! API: our own design.

use std::time::Duration;

use ferrohealth_secret::secret::Secret;
use http::StatusCode;
use serde::de::DeserializeOwned;
use url::Url;

/// The operator's access token for the admin API. Its `Debug` names no
/// part of it.
#[derive(Clone)]
pub struct AccessToken(Secret);

impl AccessToken {
    /// The token `secret` holds.
    #[must_use]
    pub const fn new(secret: Secret) -> Self {
        Self(secret)
    }
}

impl std::fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccessToken(..)")
    }
}

/// Why a read of the admin API failed. It names no token and no body.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AdminError {
    /// FerroSMART answered with a status that is no success.
    #[error("FerroSMART answered {status}")]
    Refused {
        /// The status.
        status: StatusCode,
    },
    /// FerroSMART could not be reached, or did not answer in time.
    #[error("FerroSMART could not be reached")]
    Unreachable {
        /// Whether the read ran out of time.
        timeout: bool,
        /// The client's failure.
        #[source]
        source: reqwest::Error,
    },
    /// An answer that is not the document the API defines.
    #[error("FerroSMART's answer could not be read")]
    Decode(#[source] reqwest::Error),
}

impl AdminError {
    /// The status the console answers with: FerroSMART's own `401` or
    /// `403`, which name the operator's standing, and `503` for anything
    /// else, which the operator cannot change.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Refused { status }
                if *status == StatusCode::UNAUTHORIZED || *status == StatusCode::FORBIDDEN =>
            {
                *status
            }
            Self::Refused { .. } | Self::Unreachable { .. } | Self::Decode(_) => {
                StatusCode::SERVICE_UNAVAILABLE
            }
        }
    }

    /// The kind of failure, as a log line names it.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Refused { .. } => "refused",
            Self::Unreachable { timeout: true, .. } => "timeout",
            Self::Unreachable { .. } => "unreachable",
            Self::Decode(_) => "decode",
        }
    }
}

/// The client of the admin API at FerroSMART's issuer.
#[derive(Clone)]
pub struct Admin {
    http: reqwest::Client,
    issuer: Url,
}

impl std::fmt::Debug for Admin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admin")
            .field("issuer", &self.issuer.as_str())
            .finish_non_exhaustive()
    }
}

impl Admin {
    /// The client of the admin API under `issuer`, each read bounded by
    /// `timeout`.
    ///
    /// # Errors
    /// Returns the client's error when it cannot be built.
    pub fn new(issuer: Url, timeout: Duration) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self { http, issuer })
    }

    /// The issuer the API lives under, with its closing slash.
    #[must_use]
    pub const fn issuer(&self) -> &Url {
        &self.issuer
    }

    /// Sends `method` to `{issuer}/admin/{segments}?{query}` as the operator
    /// holding `token`, and reads the answer as `T`.
    ///
    /// # Errors
    /// Returns [`AdminError::Refused`] for a status that is no success,
    /// [`AdminError::Unreachable`] when FerroSMART does not answer, and
    /// [`AdminError::Decode`] for an answer that is not `T`.
    pub async fn call<T: DeserializeOwned>(
        &self,
        token: &AccessToken,
        method: http::Method,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<T, AdminError> {
        let mut url = self.issuer.clone();
        if let Ok(mut path) = url.path_segments_mut() {
            path.pop_if_empty().push("admin").extend(segments);
        }
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let response = self
            .http
            .request(method, url)
            .bearer_auth(token.0.expose())
            .header(http::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|source| AdminError::Unreachable {
                timeout: source.is_timeout(),
                source,
            })?;
        let status = response.status();
        if !status.is_success() {
            return Err(AdminError::Refused { status });
        }
        response.json::<T>().await.map_err(AdminError::Decode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_of_the_operator_keeps_its_status_and_any_other_is_unavailable() {
        let status = |status| AdminError::Refused { status }.status();
        assert_eq!(StatusCode::FORBIDDEN, status(StatusCode::FORBIDDEN));
        assert_eq!(StatusCode::UNAUTHORIZED, status(StatusCode::UNAUTHORIZED));
        assert_eq!(
            StatusCode::SERVICE_UNAVAILABLE,
            status(StatusCode::INTERNAL_SERVER_ERROR)
        );
        assert_eq!(
            StatusCode::SERVICE_UNAVAILABLE,
            status(StatusCode::NOT_FOUND)
        );
    }

    #[test]
    fn a_token_debug_names_no_part_of_it() {
        let token = AccessToken::new(Secret::new("synthetic-operator-token"));
        assert_eq!("AccessToken(..)", format!("{token:?}"));
    }
}
