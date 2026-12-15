// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The SMART App Launch 2.2.0 launches of a console: `[oidc.launch]`, the
//! trust of an EHR launch, and the launch context a session keeps.
//!
//! - **EHR launch:** the EHR opens `GET /launch` with `iss` and `launch`.
//!   The `iss` must be one of `trusted_issuers`; its
//!   `.well-known/smart-configuration` must name the console's own
//!   authorization server, since the console holds one client registration;
//!   the request then carries `launch`, the `launch` scope and `aud` equal
//!   to `iss` (App Launch, Obtain authorization code).
//! - **Standalone launch:** `GET /login` asks the configured provider, with
//!   `aud` the configured `audience`.
//!
//! Both ask for `context_scopes`, and a session keeps a launch context
//! parameter only for a scope among them; with none asked for, nothing is
//! kept.

#![expect(
    clippy::disallowed_types,
    reason = "a `fhirContext` item is a JSON object whose members take any JSON type (SMART App Launch 2.2.0, Scopes and Launch Context)"
)]

use ferrohealth_smart::metadata::ServerMetadata;
use ferrohealth_smart::oidc::launch::LaunchContext;
use ferrohealth_smart::oidc::{Provider, RelyingParty};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::{ConfigError, provider_url};

/// The prefix of every launch context scope (SMART App Launch 2.2.0,
/// Scopes and Launch Context, Scopes for requesting context data).
const CONTEXT_PREFIX: &str = "launch/";

/// `[oidc.launch]`: the SMART App Launch 2.2.0 launches the console takes.
///
/// Left empty, the console signs in by OpenID Connect alone and refuses
/// every EHR launch.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct LaunchSection {
    /// The resource server a standalone launch's token is for, the `aud`
    /// of its authorization request.
    pub audience: Option<String>,
    /// The FHIR base URLs an EHR launch may name as its `iss`, each
    /// compared exactly.
    pub trusted_issuers: Vec<String>,
    /// The launch context scopes both launches ask for, each
    /// `launch/<type>` with an optional `?role=`, such as `launch/patient`.
    pub context_scopes: Vec<String>,
}

/// The checked `[oidc.launch]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSettings {
    audience: Url,
    trusted_issuers: Vec<Url>,
    context_scopes: Vec<String>,
}

impl LaunchSection {
    /// Checks the section; `None` when it is empty.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Missing`] when the section is set and
    /// `audience` is not, [`ConfigError::Url`] and [`ConfigError::UrlShape`]
    /// for an `audience` or a trusted issuer that is no `https` URL off
    /// loopback, and [`ConfigError::LaunchScope`] for a context scope that
    /// does not open with `launch/`.
    pub fn check(&self) -> Result<Option<LaunchSettings>, ConfigError> {
        if self.audience.is_none()
            && self.trusted_issuers.is_empty()
            && self.context_scopes.is_empty()
        {
            return Ok(None);
        }
        let audience = self
            .audience
            .as_deref()
            .filter(|audience| !audience.trim().is_empty())
            .ok_or(ConfigError::Missing {
                key: "oidc.launch.audience",
            })?;
        let audience = provider_url("oidc.launch.audience", audience.trim())?;
        let trusted_issuers = self
            .trusted_issuers
            .iter()
            .map(|issuer| provider_url("oidc.launch.trusted_issuers", issuer.trim()))
            .collect::<Result<Vec<_>, _>>()?;
        for (index, scope) in self.context_scopes.iter().enumerate() {
            if scope.len() <= CONTEXT_PREFIX.len()
                || !scope.starts_with(CONTEXT_PREFIX)
                || scope.contains(char::is_whitespace)
            {
                return Err(ConfigError::LaunchScope { index });
            }
        }
        Ok(Some(LaunchSettings {
            audience,
            trusted_issuers,
            context_scopes: self.context_scopes.clone(),
        }))
    }
}

impl LaunchSettings {
    /// The `aud` of a standalone launch.
    #[must_use]
    pub const fn audience(&self) -> &Url {
        &self.audience
    }

    /// The launch context scopes both launches ask for.
    #[must_use]
    pub fn context_scopes(&self) -> &[String] {
        &self.context_scopes
    }

    /// The trusted issuer `iss` names, when it is one.
    #[must_use]
    pub fn trusted(&self, iss: &str) -> Option<&Url> {
        let iss = Url::parse(iss).ok()?;
        self.trusted_issuers.iter().find(|trusted| **trusted == iss)
    }
}

/// Whether `found`, a FHIR server's SMART configuration, names the
/// authorization server `party` is the client of.
///
/// No specification governs this: our own design. The console holds one
/// client registration (SMART App Launch 2.2.0, App Launch, Register App
/// with EHR), so a launch whose server is another has no `client_id` there.
#[must_use]
pub fn names_own_server(found: &ServerMetadata, party: &RelyingParty) -> bool {
    let own: &Provider = party.provider();
    let same = |found: Option<&String>, own: &Url| {
        found
            .and_then(|found| Url::parse(found).ok())
            .is_some_and(|found| found == *own)
    };
    same(
        found.authorization_endpoint.as_ref(),
        own.authorization_endpoint(),
    ) && same(found.token_endpoint.as_ref(), own.token_endpoint())
        && (found.issuer.is_empty() || found.issuer == own.issuer())
}

/// The part of `context` the session keeps for the launch context scopes
/// among `requested`.
///
/// `launch/patient` keeps `patient` and the SMART on openEHR `ehrId`,
/// `launch/encounter` keeps `encounter`, `launch/episode` keeps the SMART on
/// openEHR `episodeId`, and every other `launch/<type>` keeps the
/// `fhirContext` items of that type, of its `role` when it names one, an
/// item with no role being of the role `launch` (SMART App Launch 2.2.0,
/// Scopes and Launch Context, `fhirContext`). Nothing else is kept.
#[must_use]
pub fn kept(context: LaunchContext, requested: &[String]) -> LaunchContext {
    let asks: Vec<(String, Option<&str>)> = requested
        .iter()
        .filter_map(|scope| scope.strip_prefix(CONTEXT_PREFIX))
        .map(|rest| match rest.split_once("?role=") {
            Some((kind, role)) => (kind.to_ascii_lowercase(), Some(role)),
            None => (rest.to_ascii_lowercase(), None),
        })
        .collect();
    let asked = |kind: &str| {
        asks.iter()
            .any(|(asked, role)| asked == kind && role.is_none())
    };
    let mut out = LaunchContext::default();
    if asked("patient") {
        out.patient = context.patient;
        out.ehr_id = context.ehr_id;
    }
    if asked("encounter") {
        out.encounter = context.encounter;
    }
    if asked("episode") {
        out.episode_id = context.episode_id;
    }
    out.fhir_context = context
        .fhir_context
        .into_iter()
        .filter(|item| {
            let Some(kind) = item_type(item) else {
                return false;
            };
            let role = item
                .get("role")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("launch");
            asks.iter()
                .any(|(asked, wanted)| *asked == kind && wanted.is_none_or(|wanted| wanted == role))
        })
        .collect();
    out
}

/// The resource type of a `fhirContext` item in lower case: its `type`, or
/// the type its relative `reference` names.
fn item_type(item: &serde_json::Value) -> Option<String> {
    let named = item.get("type").and_then(serde_json::Value::as_str);
    let referenced = || {
        item.get("reference")
            .and_then(serde_json::Value::as_str)
            .and_then(|reference| reference.split_once('/'))
            .map(|(kind, _id)| kind)
    };
    named
        .or_else(referenced)
        .filter(|kind| !kind.is_empty())
        .map(str::to_ascii_lowercase)
}

#[cfg(test)]
mod tests {
    use ferrohealth_smart::oidc::launch::LaunchContext;

    use super::{LaunchSection, kept};
    use crate::config::ConfigError;

    fn context() -> LaunchContext {
        serde_json::from_value(serde_json::json!({
            "patient": "synthetic-patient",
            "encounter": "synthetic-encounter",
            "ehrId": "synthetic-ehr",
            "episodeId": "synthetic-episode",
            "fhirContext": [
                {"reference": "ImagingStudy/synthetic-study"},
                {"reference": "List/synthetic-home", "role": "https://example.org/home"},
                {"type": "Questionnaire", "canonical": "https://example.org/q"}
            ]
        }))
        .expect("a launch context")
    }

    fn scopes(scopes: &[&str]) -> Vec<String> {
        scopes.iter().map(|scope| (*scope).to_owned()).collect()
    }

    #[test]
    fn nothing_is_kept_when_no_context_was_asked_for() {
        assert!(kept(context(), &scopes(&["openid", "launch"])).is_empty());
    }

    #[test]
    fn the_patient_scope_keeps_the_patient_and_its_ehr_alone() {
        let kept = kept(context(), &scopes(&["launch/patient"]));
        assert_eq!(Some("synthetic-patient"), kept.patient.as_deref());
        assert_eq!(Some("synthetic-ehr"), kept.ehr_id.as_deref());
        assert_eq!(None, kept.encounter);
        assert_eq!(None, kept.episode_id);
        assert_eq!(0, kept.fhir_context.len());
    }

    #[test]
    fn the_encounter_and_episode_scopes_keep_theirs() {
        let kept = kept(context(), &scopes(&["launch/encounter", "launch/episode"]));
        assert_eq!(Some("synthetic-encounter"), kept.encounter.as_deref());
        assert_eq!(Some("synthetic-episode"), kept.episode_id.as_deref());
        assert_eq!(None, kept.patient);
    }

    #[test]
    fn a_type_scope_keeps_the_fhir_context_items_of_that_type() {
        let kept = kept(
            context(),
            &scopes(&["launch/imagingstudy", "launch/questionnaire"]),
        );
        assert_eq!(2, kept.fhir_context.len());
        assert_eq!(None, kept.patient);
    }

    #[test]
    fn a_role_scope_keeps_only_the_items_of_that_role() {
        let home = kept(
            context(),
            &scopes(&["launch/list?role=https://example.org/home"]),
        );
        assert_eq!(1, home.fhir_context.len());
        let hospital = kept(
            context(),
            &scopes(&["launch/list?role=https://example.org/hospital"]),
        );
        assert_eq!(0, hospital.fhir_context.len());
        let launch_role = kept(context(), &scopes(&["launch/imagingstudy?role=launch"]));
        assert_eq!(1, launch_role.fhir_context.len());
    }

    #[test]
    fn an_empty_section_is_no_launch() {
        assert_eq!(None, LaunchSection::default().check().expect("valid"));
    }

    #[test]
    fn a_set_section_needs_an_audience() {
        let section = LaunchSection {
            trusted_issuers: vec![String::from("https://ehr.example.org/fhir")],
            ..LaunchSection::default()
        };
        assert!(matches!(
            section.check(),
            Err(ConfigError::Missing {
                key: "oidc.launch.audience"
            })
        ));
    }

    #[test]
    fn a_plain_http_issuer_off_loopback_is_refused() {
        let section = LaunchSection {
            audience: Some(String::from("https://ehr.example.org/fhir")),
            trusted_issuers: vec![String::from("http://ehr.example.org/fhir")],
            ..LaunchSection::default()
        };
        assert!(matches!(
            section.check(),
            Err(ConfigError::UrlShape {
                key: "oidc.launch.trusted_issuers",
                ..
            })
        ));
    }

    #[test]
    fn a_context_scope_outside_launch_is_refused() {
        for scope in ["patient/*.rs", "launch", "launch/", "launch/patient x"] {
            let section = LaunchSection {
                audience: Some(String::from("https://ehr.example.org/fhir")),
                context_scopes: vec![String::from("launch/patient"), String::from(scope)],
                ..LaunchSection::default()
            };
            assert!(
                matches!(section.check(), Err(ConfigError::LaunchScope { index: 1 })),
                "{scope}"
            );
        }
    }

    #[test]
    fn a_trusted_issuer_is_compared_exactly() {
        let settings = LaunchSection {
            audience: Some(String::from("https://ehr.example.org/fhir")),
            trusted_issuers: vec![String::from("https://ehr.example.org/fhir")],
            ..LaunchSection::default()
        }
        .check()
        .expect("valid")
        .expect("a launch");
        assert!(settings.trusted("https://ehr.example.org/fhir").is_some());
        assert!(settings.trusted("https://ehr.example.org/fhir/").is_none());
        assert!(settings.trusted("https://other.example.org/fhir").is_none());
        assert!(settings.trusted("not a url").is_none());
    }
}
