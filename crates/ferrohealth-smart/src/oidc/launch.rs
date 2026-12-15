// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! SMART App Launch 2.2.0 on the relying party.
//!
//! It reads a FHIR server's `.well-known/smart-configuration`, builds the
//! authorization request of an EHR or a standalone launch, and reads the
//! launch context a token answer carries.
//!
//! The relying party stays the client of one authorization server; which
//! launch it trusts and which context it keeps are the console's decisions.

#![expect(
    clippy::disallowed_types,
    reason = "a `fhirContext` item is a JSON object whose members take any JSON type (SMART App Launch 2.2.0, Scopes and Launch Context)"
)]

use std::fmt;

use http::StatusCode;
use serde::Deserialize;
use url::Url;

use crate::metadata::{DiscoveryError, ServerMetadata, parse_metadata};
use crate::oidc::{AuthorizationRequest, OidcError, RelyingParty};
use crate::resource::configuration::SMART_CONFIGURATION;

/// The scope value that asks for the context an EHR launch established
/// (SMART App Launch 2.2.0, Scopes and Launch Context, Apps that launch
/// from the EHR).
pub const LAUNCH: &str = "launch";

/// The launch context parameters a token answer carries beside the token.
///
/// They are the parameters of SMART App Launch 2.2.0, Scopes and Launch
/// Context, Launch context arrives with your `access_token`, with `ehrId`
/// and `episodeId` of the SMART on openEHR draft.
///
/// Its `Debug` rendering says which parameters it holds and no value.
#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct LaunchContext {
    /// The patient in context, a FHIR Patient id.
    #[serde(default)]
    pub patient: Option<String>,
    /// The encounter in context, a FHIR Encounter id.
    #[serde(default)]
    pub encounter: Option<String>,
    /// The other resources in context, each an object with a `reference`,
    /// a `canonical` or an `identifier`, and optionally a `type` and a
    /// `role`.
    #[serde(rename = "fhirContext", default)]
    pub fhir_context: Vec<serde_json::Value>,
    /// The openEHR EHR of the patient in context.
    #[serde(rename = "ehrId", default)]
    pub ehr_id: Option<String>,
    /// The openEHR episode in context.
    #[serde(rename = "episodeId", default)]
    pub episode_id: Option<String>,
}

impl LaunchContext {
    /// Whether it holds no parameter.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

impl fmt::Debug for LaunchContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LaunchContext")
            .field("patient", &self.patient.is_some())
            .field("encounter", &self.encounter.is_some())
            .field("fhir_context", &self.fhir_context.len())
            .field("ehr_id", &self.ehr_id.is_some())
            .field("episode_id", &self.episode_id.is_some())
            .finish()
    }
}

impl RelyingParty {
    /// Reads the SMART configuration of the FHIR server at `fhir_base`
    /// (SMART App Launch 2.2.0, App Launch, Retrieve
    /// `.well-known/smart-configuration`).
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::Discovery`] when `fhir_base` is not `https` off
    /// loopback, the document cannot be read, its location answers anything
    /// but `200`, or its body is no metadata document.
    pub async fn smart_configuration(&self, fhir_base: &Url) -> Result<ServerMetadata, OidcError> {
        crate::metadata::secure(fhir_base, "the FHIR base")?;
        let mut location = fhir_base.clone();
        location.set_path(&format!(
            "{}{SMART_CONFIGURATION}",
            fhir_base.path().trim_end_matches('/')
        ));
        let (url, status, body) = self.http.get(location).await?;
        if status != StatusCode::OK {
            return Err(DiscoveryError::Status {
                url,
                status,
                body: String::new(),
            }
            .into());
        }
        Ok(parse_metadata(&url, &body)?)
    }

    /// Mints a sign-in and returns the authorization request of a SMART
    /// launch for the resource server `aud` (SMART App Launch 2.2.0, App
    /// Launch, Obtain authorization code).
    ///
    /// The request asks for the configured scopes and `context_scopes`. An
    /// EHR launch names its `launch` value, which the request echoes beside
    /// the `launch` scope; a standalone launch names none.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::Random`] when the random source fails.
    pub fn launch_request(
        &self,
        aud: &str,
        launch: Option<&str>,
        context_scopes: &[String],
    ) -> Result<AuthorizationRequest, OidcError> {
        let mut scopes = self.scopes();
        let asked = launch
            .map(|_| LAUNCH)
            .into_iter()
            .chain(context_scopes.iter().map(String::as_str));
        for scope in asked {
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }
        // NOTE: SMART App Launch 2.2.0, App Launch, Obtain authorization code: `aud` is
        // required, and `launch` must match the value the EHR sent.
        let mut parameters = vec![("aud", aud)];
        if let Some(launch) = launch {
            parameters.push(("launch", launch));
        }
        self.request_with(&scopes, &parameters)
    }
}
