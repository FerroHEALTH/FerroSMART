// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The client of FerroSMART's admin API, as the signed-in operator
//! (`docs/architecture.md` 13.27).
//!
//! Each read carries the operator's own access token, which the session
//! keeps in this process and never hands to the browser. A refusal keeps
//! FerroSMART's status and drops its body, so no answer of the API reaches
//! a page, a log line or an error message; the one exception is the RFC
//! 7591 §3.2.2 error of a client document, which the registration form
//! shows the operator who sent it. No specification governs the
//! API: our own design.

use std::time::Duration;

use ferrohealth_secret::secret::Secret;
use http::StatusCode;
use serde::de::DeserializeOwned;
use url::Url;

use crate::caller::on_behalf;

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

/// An RFC 7591 §3.2.2 error: the code and the words FerroSMART gave. The
/// words name what the operator sent, never a secret.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct Refusal {
    /// The error code.
    pub error: String,
    /// What the error is, in words.
    pub error_description: Option<String>,
    /// The client metadata member it is about, when it is one.
    pub member: Option<String>,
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
    /// FerroSMART refused a client document with an RFC 7591 §3.2.2 error.
    #[error("FerroSMART refused the client document with {status}")]
    Rejected {
        /// The status, `400` or `409`.
        status: StatusCode,
        /// The error FerroSMART named.
        refusal: Refusal,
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
            Self::Refused { status } | Self::Rejected { status, .. }
                if *status == StatusCode::UNAUTHORIZED || *status == StatusCode::FORBIDDEN =>
            {
                *status
            }
            Self::Refused { .. }
            | Self::Rejected { .. }
            | Self::Unreachable { .. }
            | Self::Decode(_) => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// The kind of failure, as a log line names it.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Refused { .. } => "refused",
            Self::Rejected { .. } => "rejected",
            Self::Unreachable { timeout: true, .. } => "timeout",
            Self::Unreachable { .. } => "unreachable",
            Self::Decode(_) => "decode",
        }
    }
}

/// The JWK Set FerroSMART publishes, as [`Admin::published_keys`] read it.
#[derive(Debug, Clone)]
#[expect(
    clippy::disallowed_types,
    reason = "a JWK Set is a JSON object whose members take any JSON type"
)]
pub struct PublishedKeys {
    /// Where it is served.
    pub address: Url,
    /// The set as served.
    pub set: serde_json::Map<String, serde_json::Value>,
    /// How long a reader may keep it, in seconds.
    pub max_age: Option<u64>,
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
        let mut url = self.at(std::iter::once("admin").chain(segments.iter().copied()));
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let response = self.send(self.http.request(method, url), token).await?;
        let status = response.status();
        if !status.is_success() {
            return Err(AdminError::Refused { status });
        }
        response.json::<T>().await.map_err(AdminError::Decode)
    }

    /// Reads the JWK Set FerroSMART publishes at `{issuer}/jwks` (RFC 7517
    /// §5) as a resource server reads it, with no token, and the seconds its
    /// `Cache-Control: max-age` lets a reader keep it (RFC 9111 §5.2.2.1).
    ///
    /// # Errors
    /// Returns [`AdminError::Refused`] for a status other than a success,
    /// [`AdminError::Unreachable`] when FerroSMART does not answer, and
    /// [`AdminError::Decode`] for a body that is no JSON object.
    pub async fn published_keys(&self) -> Result<PublishedKeys, AdminError> {
        let address = self.at(["jwks"]);
        let response = self
            .http
            .get(address.clone())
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
        // NOTE: RFC 9111 §5.2.2.1, a set with no max-age, or one that is no number, has no
        // lifetime to show, which is the answer and no failure.
        let max_age = response
            .headers()
            .get(http::header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| {
                value
                    .split(',')
                    .filter_map(|directive| directive.trim().strip_prefix("max-age="))
                    .find_map(|seconds| seconds.parse::<u64>().ok())
            });
        let set = response.json().await.map_err(AdminError::Decode)?;
        Ok(PublishedKeys {
            address,
            set,
            max_age,
        })
    }

    /// Deletes `{issuer}/{segments}` as the operator holding `token`: a
    /// client at its configuration endpoint `register/{client_id}` (RFC 7592
    /// §2.3), which revokes every grant and token it held, or one grant of a
    /// person under `admin/subjects`.
    ///
    /// # Errors
    /// Returns [`AdminError::Refused`] for a status other than `204`, and
    /// [`AdminError::Unreachable`] when FerroSMART does not answer.
    pub async fn delete(&self, token: &AccessToken, segments: &[&str]) -> Result<(), AdminError> {
        let url = self.at(segments.iter().copied());
        let response = self
            .send(self.http.request(http::Method::DELETE, url), token)
            .await?;
        let status = response.status();
        if status != StatusCode::NO_CONTENT {
            return Err(AdminError::Refused { status });
        }
        Ok(())
    }

    /// Sends `method` with the client metadata `document` to
    /// `{issuer}/{segments}`, the registration endpoint or a client's
    /// configuration endpoint (RFC 7591 §3, RFC 7592 §2), as the operator
    /// holding `token`, and reads the answer as `T`.
    ///
    /// # Errors
    /// Returns [`AdminError::Rejected`] for a `400` or `409` that carries an
    /// RFC 7591 §3.2.2 error, and otherwise as [`Admin::call`].
    #[expect(
        clippy::disallowed_types,
        reason = "a client metadata document is a JSON object at the RFC 7591 wire seam"
    )]
    pub async fn register<T: DeserializeOwned>(
        &self,
        token: &AccessToken,
        method: http::Method,
        segments: &[&str],
        document: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<T, AdminError> {
        let url = self.at(segments.iter().copied());
        let response = self
            .send(self.http.request(method, url).json(document), token)
            .await?;
        let status = response.status();
        if status == StatusCode::BAD_REQUEST || status == StatusCode::CONFLICT {
            // NOTE: RFC 7591 §3.2.2, a refusal names its error code; an answer
            // that names none is a refusal all the same.
            return Err(match response.json::<Refusal>().await {
                Ok(refusal) => AdminError::Rejected { status, refusal },
                Err(_unread) => AdminError::Refused { status },
            });
        }
        if !status.is_success() {
            return Err(AdminError::Refused { status });
        }
        response.json::<T>().await.map_err(AdminError::Decode)
    }

    /// The address `{issuer}/{segments}`, each segment percent-encoded.
    fn at<'a>(&self, segments: impl IntoIterator<Item = &'a str>) -> Url {
        let mut url = self.issuer.clone();
        if let Ok(mut path) = url.path_segments_mut() {
            path.pop_if_empty().extend(segments);
        }
        url
    }

    /// Sends `request` with the operator's `token`, asking for JSON.
    async fn send(
        &self,
        request: reqwest::RequestBuilder,
        token: &AccessToken,
    ) -> Result<reqwest::Response, AdminError> {
        on_behalf(request)
            .bearer_auth(token.0.expose())
            .header(http::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|source| AdminError::Unreachable {
                timeout: source.is_timeout(),
                source,
            })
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
