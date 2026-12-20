// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The plain words of each scope a request offers, as the interaction API
//! hands them to a UI (`docs/architecture.md` §13.34).
//!
//! SMART App Launch 2.2.0, Best Practices, Considerations for Scope Consent
//! asks the authorization server to avoid jargon; the words are our own.

#![expect(
    clippy::disallowed_types,
    reason = "a challenge is a JSON document whose members take any JSON type"
)]

use std::borrow::Cow;
use std::collections::HashMap;

use ferrohealth_smart::scope::Permission;
use fluent_templates::fluent_bundle::FluentValue;
use fluent_templates::{LanguageIdentifier, Loader as _};
use serde_json::{Value, json};

use crate::store::Pending;

fluent_templates::static_loader! {
    static CATALOG = {
        locales: "./src/interaction/words",
        fallback_language: "en",
        // NOTE: Fluent's guide, "Bidirectionality": the isolation marks are for
        // mixed-direction text; the English catalog draws none.
        customise: |bundle| bundle.set_use_isolating(false),
    };
}

/// The five permissions in the order of the string `cruds`, each with the
/// id of its words.
const OPERATIONS: [(Permission, &str); 5] = [
    (Permission::Create, "scope-create"),
    (Permission::Read, "scope-read"),
    (Permission::Update, "scope-update"),
    (Permission::Delete, "scope-delete"),
    (Permission::Search, "scope-search"),
];

/// One offered scope in plain words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeWords {
    /// What the scope reaches or asks for.
    pub words: String,
    /// The operations a resource scope permits, in words; empty for any
    /// other scope.
    pub operations: Vec<String>,
}

/// Returns the language `pending`'s `ui_locales` ask for among the
/// catalog's (OpenID Connect Core 1.0 §3.1.2.1), English when none matches,
/// and the plain words of each scope of `scopes` in it.
#[must_use]
pub fn scope_words(pending: &Pending, scopes: &[&str]) -> (String, Vec<ScopeWords>) {
    let language = negotiated(pending.asking.ui_locales.as_deref().unwrap_or_default());
    let words = scopes.iter().map(|scope| read(&language, scope)).collect();
    (language.to_string(), words)
}

/// Returns the language of `pending` and each of `scopes` in its words, as
/// a challenge answers them.
pub(super) fn worded(pending: &Pending, scopes: &[&str]) -> (String, Vec<Value>) {
    let (locale, words) = scope_words(pending, scopes);
    let worded = scopes
        .iter()
        .zip(words)
        .map(|(scope, words)| {
            json!({
                "scope": scope,
                "fixed": crate::scopes::is_fixed(scope),
                "words": words.words,
                "operations": words.operations,
            })
        })
        .collect();
    (locale, worded)
}

/// Returns the languages the scope words are drawn in, as BCP 47 tags
/// (OpenID Connect Discovery 1.0 §3, `ui_locales_supported`).
#[must_use]
pub fn ui_locales() -> Vec<String> {
    let mut tags: Vec<String> = CATALOG.locales().map(ToString::to_string).collect();
    tags.sort();
    tags
}

/// Returns the words of an extension scope list `scopes`, the server's own
/// scopes that no SMART grammar reads (SMART App Launch 2.2.0, Scopes and
/// Launch Context, Extensibility), in the language tagged `tag`.
#[must_use]
pub fn extension(tag: &str, scopes: &str) -> String {
    lookup(&language(tag), "scope-extension", &[("scopes", scopes)])
}

/// Returns the plain words for the FHIR resource type `resource` in the
/// language tagged `tag`, with the type itself after them, or the type
/// alone when the catalog has no words for it.
#[must_use]
pub fn resource(tag: &str, resource: &str) -> String {
    resource_in(&language(tag), resource)
}

/// Returns the language among the catalog's that the space-separated
/// `ui_locales` name first, English when none matches.
fn negotiated(ui_locales: &str) -> LanguageIdentifier {
    let catalog: Vec<&LanguageIdentifier> = CATALOG.locales().collect();
    ui_locales
        .split(' ')
        // NOTE: a tag that does not parse names no language of the catalog.
        .filter_map(|tag| tag.parse::<LanguageIdentifier>().ok())
        .find_map(|wanted| {
            catalog
                .iter()
                .find(|known| known.language == wanted.language)
                .map(|known| (*known).clone())
        })
        .unwrap_or_else(english)
}

/// Returns the catalog's language tagged `tag`, English when it names none.
fn language(tag: &str) -> LanguageIdentifier {
    // NOTE: a tag that does not parse falls back to English, the catalog's default.
    tag.parse().unwrap_or_else(|_| english())
}

/// Returns English, the catalog's fallback.
fn english() -> LanguageIdentifier {
    fluent_templates::langid!("en")
}

/// Returns the message `id` in `language` with `args`.
fn lookup(language: &LanguageIdentifier, id: &str, args: &[(&'static str, &str)]) -> String {
    let args: HashMap<Cow<'static, str>, FluentValue<'static>> = args
        .iter()
        .map(|(name, value)| (Cow::Borrowed(*name), FluentValue::from((*value).to_owned())))
        .collect();
    CATALOG.lookup_with_args(language, id, &args)
}

/// Returns the words of the FHIR resource type `resource` in `language`.
fn resource_in(language: &LanguageIdentifier, resource: &str) -> String {
    let id = format!("resource-{}", resource.to_ascii_lowercase());
    CATALOG.try_lookup(language, &id).map_or_else(
        || resource.to_owned(),
        |words| format!("{words} ({resource})"),
    )
}

/// Reads the scope `raw` into its words in `language`.
fn read(language: &LanguageIdentifier, raw: &str) -> ScopeWords {
    let plain = |words: String| ScopeWords {
        words,
        operations: Vec::new(),
    };
    if crate::scopes::is_extension(raw) {
        return plain(lookup(language, "scope-extension", &[("scopes", raw)]));
    }
    if let Some((id, args)) = request(raw) {
        return plain(lookup(language, id, &args));
    }
    match clinical(raw) {
        Ok((compartment, resource, permitted)) => ScopeWords {
            words: format!(
                "{} · {}",
                CATALOG.lookup(language, compartment),
                resource_in(language, resource)
            ),
            operations: OPERATIONS
                .into_iter()
                .filter(|(permission, _)| permitted.contains(permission))
                .map(|(_, id)| CATALOG.lookup(language, id))
                .collect(),
        },
        Err(expected) => plain(CATALOG.lookup(language, expected)),
    }
}

/// Returns the message id and arguments of `raw` when it is a scope that
/// asks for no resource: an identity, a launch context or a refresh token
/// (SMART App Launch 2.2.0, Scopes and Launch Context).
fn request(raw: &str) -> Option<(&'static str, Vec<(&'static str, &str)>)> {
    let fixed = match raw {
        "openid" => Some("scope-openid"),
        crate::admin::guard::PERSON_ADMIN_SCOPE => Some("scope-admin"),
        "profile" => Some("scope-profile"),
        "fhirUser" => Some("scope-fhir-user"),
        "launch" => Some("scope-launch"),
        "online_access" => Some("scope-online-access"),
        "offline_access" => Some("scope-offline-access"),
        _ => None,
    };
    if let Some(id) = fixed {
        return Some((id, Vec::new()));
    }
    let context = raw.strip_prefix("launch/")?;
    let (resource, role) = match context.split_once('?') {
        Some((resource, query)) => (resource, Some(query.strip_prefix("role=")?)),
        None => (context, None),
    };
    let plain = |text: &str| !text.is_empty() && !text.contains(['/', '?', '&', '=']);
    if !plain(resource) || !role.is_none_or(plain) {
        return None;
    }
    Some(match role {
        None => ("scope-launch-context", vec![("what", resource)]),
        Some(label) => (
            "scope-launch-role",
            vec![("what", resource), ("label", label)],
        ),
    })
}

/// Reads `raw` as `<compartment>/<resource>.<permissions>` with an optional
/// `?` constraint (SMART App Launch 2.2.0, Scopes and Launch Context,
/// Scopes for requesting FHIR Resources): the id of the compartment's
/// words, the resource and the permissions, or the id of what the grammar
/// expected.
fn clinical(raw: &str) -> Result<(&'static str, &str, Vec<Permission>), &'static str> {
    let body = raw.split_once('?').map_or(raw, |(body, _)| body);
    let (compartment, rest) = body.split_once('/').ok_or("scope-expected-compartment")?;
    let compartment = match compartment {
        "patient" => "scope-patient",
        "user" => "scope-user",
        "system" => "scope-system",
        _ => return Err("scope-expected-compartment"),
    };
    let (resource, letters) = rest.rsplit_once('.').ok_or("scope-expected-resource")?;
    if resource.is_empty() || resource.contains('/') {
        return Err("scope-expected-resource");
    }
    permissions(letters)
        .map(|permitted| (compartment, resource, permitted))
        .ok_or("scope-expected-permissions")
}

/// Returns the permissions `letters` name: a non-empty subset of `cruds` in
/// its order, or the v1 suffix `read`, `write` or `*` read as `rs`, `cud`
/// and `cruds` (SMART App Launch 2.2.0, Scopes and Launch Context).
fn permissions(letters: &str) -> Option<Vec<Permission>> {
    let letters = match letters {
        "read" => "rs",
        "write" => "cud",
        "*" => "cruds",
        other => other,
    };
    let mut rest = letters;
    let mut permitted = Vec::new();
    for (permission, _) in OPERATIONS {
        if let Some(after) = rest.strip_prefix(permission.letter()) {
            permitted.push(permission);
            rest = after;
        }
    }
    (!permitted.is_empty() && rest.is_empty()).then_some(permitted)
}

#[cfg(test)]
mod tests {
    use super::{ScopeWords, english, negotiated, read};

    fn words(raw: &str) -> ScopeWords {
        read(&english(), raw)
    }

    #[test]
    fn an_identity_scope_says_what_it_asks_for() {
        assert_eq!("Who you are, by OpenID Connect", words("openid").words);
        assert_eq!("Who you are as a FHIR resource", words("fhirUser").words);
        assert_eq!(Vec::<String>::new(), words("openid").operations);
    }

    #[test]
    fn the_person_admin_scope_says_what_it_grants() {
        assert_eq!(
            "Administer this authorization server: its apps, keys and the access people hold",
            words("user/admin").words
        );
    }

    #[test]
    fn a_launch_context_names_its_resource_and_its_role() {
        assert_eq!(
            "The patient in context at launch",
            words("launch/patient").words
        );
        assert_eq!(
            "The encounter in context at launch, as admission",
            words("launch/encounter?role=admission").words
        );
    }

    #[test]
    fn a_refresh_scope_says_how_long_it_lasts() {
        assert_eq!(
            "A refresh token that outlasts your session",
            words("offline_access").words
        );
        assert_eq!(
            "A refresh token while you stay signed in",
            words("online_access").words
        );
    }

    #[test]
    fn a_clinical_scope_names_its_compartment_resource_and_operations() {
        let read = words("user/Observation.rs?category=vital-signs");
        assert_eq!(
            "User · Measurements and test results (Observation)",
            read.words
        );
        assert_eq!(vec!["Read", "Search"], read.operations);
        let all = words("patient/Basic.*");
        assert_eq!("Patient · Basic", all.words);
        assert_eq!(
            vec!["Create", "Read", "Update", "Delete", "Search"],
            all.operations
        );
    }

    #[test]
    fn an_extension_scope_is_named_as_the_server_s_own() {
        assert_eq!(
            "Access this server defines for its own use: __reports",
            words("__reports").words
        );
    }

    #[test]
    fn an_unreadable_scope_says_what_the_grammar_expected() {
        for (raw, expected) in [
            (
                "others/Observation.rs",
                "Expected patient, user or system, then a slash.",
            ),
            (
                "user/.rs",
                "Expected a resource or * between the slash and the last dot.",
            ),
            (
                "user/Observation.sr",
                "Expected the permissions after the last dot: some of c, r, u, d and s in that order, or read, write or *.",
            ),
        ] {
            let read = words(raw);
            assert_eq!(expected, read.words, "{raw}");
            assert_eq!(Vec::<String>::new(), read.operations, "{raw}");
        }
    }

    #[test]
    fn the_language_is_the_first_the_catalog_holds_else_english() {
        assert_eq!("en", negotiated("nl-NL en-GB").to_string());
        assert_eq!("en", negotiated("").to_string());
        assert_eq!("en", negotiated("not a tag").to_string());
    }
}
