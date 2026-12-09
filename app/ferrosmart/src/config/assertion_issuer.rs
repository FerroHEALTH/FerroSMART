// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The trusted assertion issuers of `[[ferrosmart.assertion_issuer]]`.
//!
//! Each is a confidential client whose signed assertion of a professional
//! the token exchange takes as its `subject_token`, held to its subjects,
//! its openEHR bases, its scope ceiling and its assertion lifetime
//! (`docs/architecture.md` §13.35). No specification governs the model: our
//! own design over RFC 8693 §2.1.

use std::collections::BTreeMap;
use std::time::Duration;

use ferrohealth_config::units::Duration as Span;
use serde::{Deserialize, Serialize};

use crate::config::error::Error;
use crate::token::exchange::PROFESSIONAL_CEILING;

/// The longest an assertion may live from its `iat` to its `exp`.
pub const MAX_ASSERTION_LIFETIME: Duration = Duration::from_secs(300);

/// `[[ferrosmart.assertion_issuer]]`: one client trusted to assert the
/// professionals it acts for.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AssertionIssuerSection {
    /// The registered confidential client that signs and presents the
    /// assertions, with the keys of its registration.
    pub client_id: String,
    /// The openEHR bases its exchanged tokens may be for.
    pub audiences: Vec<String>,
    /// Its scope ceiling, each within `user/composition-*.r` and
    /// `user/aql-*.s`, which it is by default.
    pub scopes: Vec<String>,
    /// The subjects it may assert: each a `sub` as written, or a prefix
    /// ending in `*`; `*` alone is every professional.
    pub subjects: Vec<String>,
    /// The longest an assertion of it may live, at most five minutes, which
    /// it is by default.
    pub max_assertion_lifetime: Span,
}

impl Default for AssertionIssuerSection {
    fn default() -> Self {
        Self {
            client_id: String::new(),
            audiences: Vec::new(),
            scopes: PROFESSIONAL_CEILING
                .iter()
                .map(|scope| (*scope).to_owned())
                .collect(),
            subjects: Vec::new(),
            max_assertion_lifetime: Span::from_secs(300),
        }
    }
}

/// A trusted assertion issuer, resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionIssuer {
    /// The client that signs and presents the assertions.
    pub client_id: String,
    /// The openEHR bases its tokens may be for.
    pub audiences: Vec<String>,
    /// Its scope ceiling.
    pub scopes: Vec<String>,
    /// The subjects it may assert.
    pub subjects: Vec<String>,
    /// The longest an assertion of it may live.
    pub max_assertion_lifetime: Duration,
}

impl AssertionIssuer {
    /// Returns whether the issuer may assert `subject`.
    #[must_use]
    pub fn admits(&self, subject: &str) -> bool {
        self.subjects
            .iter()
            .any(|listed| match listed.strip_suffix('*') {
                Some(prefix) => subject.starts_with(prefix),
                None => listed == subject,
            })
    }
}

/// Returns the trusted assertion issuers of `sections` by client, each
/// checked against the openEHR bases `openehr`.
pub(super) fn assertion_issuers(
    sections: &[AssertionIssuerSection],
    openehr: &[String],
) -> Result<BTreeMap<String, AssertionIssuer>, Error> {
    let refused = |rule| Error::AssertionIssuer { rule };
    let ceiling: Vec<String> = PROFESSIONAL_CEILING
        .iter()
        .map(|scope| (*scope).to_owned())
        .collect();
    let mut issuers = BTreeMap::new();
    for section in sections {
        if section.client_id.trim().is_empty() {
            return Err(refused("an issuer names no client_id"));
        }
        if section.audiences.is_empty()
            || !section
                .audiences
                .iter()
                .all(|audience| openehr.contains(audience))
        {
            return Err(refused(
                "an issuer's audiences are not openEHR bases of ferrosmart.resource",
            ));
        }
        if section.scopes.is_empty()
            || !section
                .scopes
                .iter()
                .all(|scope| crate::scopes::admits(&ceiling, scope))
        {
            return Err(refused(
                "an issuer's scopes lie outside user/composition-*.r and user/aql-*.s",
            ));
        }
        // NOTE: no specification governs this: our own design; the subjects are named, and a
        // `*` stands only at the end of a prefix.
        let well_formed = |subject: &String| {
            let prefix = subject.strip_suffix('*').unwrap_or(subject);
            !subject.trim().is_empty() && !prefix.contains('*')
        };
        if section.subjects.is_empty() || !section.subjects.iter().all(well_formed) {
            return Err(refused(
                "an issuer names no subjects, or a `*` not at the end",
            ));
        }
        let lifetime = section.max_assertion_lifetime.get();
        if lifetime.is_zero() || lifetime > MAX_ASSERTION_LIFETIME {
            return Err(refused(
                "an issuer's max_assertion_lifetime is not within five minutes",
            ));
        }
        let issuer = AssertionIssuer {
            client_id: section.client_id.clone(),
            audiences: section.audiences.clone(),
            scopes: section.scopes.clone(),
            subjects: section.subjects.clone(),
            max_assertion_lifetime: lifetime,
        };
        if issuers.insert(section.client_id.clone(), issuer).is_some() {
            return Err(refused("a client is named by two issuers"));
        }
    }
    Ok(issuers)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "https://cdr.example.org/openehr";

    /// A change a case makes to a valid table.
    type Change = Box<dyn Fn(&mut AssertionIssuerSection)>;

    fn section() -> AssertionIssuerSection {
        AssertionIssuerSection {
            client_id: String::from("ferrotask"),
            audiences: vec![String::from(BASE)],
            subjects: vec![String::from("*")],
            ..AssertionIssuerSection::default()
        }
    }

    #[test]
    fn an_issuer_resolves_with_the_read_only_professional_ceiling() {
        let issuers = assertion_issuers(&[section()], &[String::from(BASE)]).expect("resolves");
        let issuer = issuers.get("ferrotask").expect("by client");
        assert_eq!(vec!["user/composition-*.r", "user/aql-*.s"], issuer.scopes);
        assert_eq!(MAX_ASSERTION_LIFETIME, issuer.max_assertion_lifetime);
        assert!(issuer.admits("anyone"));
    }

    #[test]
    fn the_subjects_are_a_list_or_a_prefix() {
        let mut listed = section();
        listed.subjects = vec![String::from("hp-1"), String::from("staff-*")];
        let issuers = assertion_issuers(&[listed], &[String::from(BASE)]).expect("resolves");
        let issuer = issuers.get("ferrotask").expect("by client");
        assert!(issuer.admits("hp-1"));
        assert!(issuer.admits("staff-42"));
        assert!(!issuer.admits("hp-2"));
        assert!(!issuer.admits("patient-staff-1"));
    }

    #[test]
    fn an_issuer_that_breaks_a_rule_is_refused() {
        let openehr = [String::from(BASE)];
        let cases: Vec<(&str, Change)> = vec![
            ("client", Box::new(|s| s.client_id.clear())),
            (
                "audience",
                Box::new(|s| s.audiences = vec![String::from("https://fhir.example.org")]),
            ),
            ("no audience", Box::new(|s| s.audiences.clear())),
            (
                "write scope",
                Box::new(|s| s.scopes = vec![String::from("user/composition-*.cru")]),
            ),
            (
                "patient scope",
                Box::new(|s| s.scopes = vec![String::from("patient/composition-*.r")]),
            ),
            ("no subjects", Box::new(|s| s.subjects.clear())),
            (
                "inner star",
                Box::new(|s| s.subjects = vec![String::from("a*b")]),
            ),
            (
                "lifetime",
                Box::new(|s| s.max_assertion_lifetime = Span::from_secs(301)),
            ),
            (
                "zero lifetime",
                Box::new(|s| s.max_assertion_lifetime = Span::from_secs(0)),
            ),
        ];
        for (name, change) in cases {
            let mut broken = section();
            change(&mut broken);
            assert!(
                matches!(
                    assertion_issuers(&[broken], &openehr),
                    Err(Error::AssertionIssuer { .. })
                ),
                "{name}"
            );
        }
        assert!(
            assertion_issuers(&[section(), section()], &openehr).is_err(),
            "one client twice"
        );
    }
}
