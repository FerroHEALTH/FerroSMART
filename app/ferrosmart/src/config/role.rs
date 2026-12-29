// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The roles of `[[ferrosmart.role]]` (`docs/architecture.md` §13.6 item 5).
//!
//! A role is a word its provider says, and two providers may say one word of
//! different people, so with more than one provider a role names those it
//! counts from; the same word from any other counts for nothing. No
//! specification governs the table: our own design.

use std::collections::BTreeMap;

use crate::config::RoleSection;
use crate::config::error::Error;
use crate::upstream::UpstreamSection;

/// The scopes each role grants, by the role's name.
pub type RoleTable = BTreeMap<String, Vec<String>>;

/// Returns the scopes of each role `sections` name: a role named once,
/// each scope a `user/` or `patient/` scope token or an extension scope
/// starting with `__` (SMART App Launch 2.2.0, Scopes and Launch Context,
/// Extensibility), since a person's role grants a person's access, never a
/// system's.
pub(super) fn roles(sections: &[RoleSection]) -> Result<RoleTable, Error> {
    let mut roles = RoleTable::new();
    for section in sections {
        if !ferrohealth_smart::roles::is_role(&section.name) {
            return Err(Error::Role {
                rule: "a role has no name, or one with a space",
            });
        }
        let person = section.scopes.iter().all(|scope| {
            ferrohealth_smart::scope::is_scope_token(scope)
                && (scope.starts_with("user/")
                    || scope.starts_with("patient/")
                    || crate::scopes::is_extension(scope))
        });
        if !person {
            return Err(Error::Role {
                rule: "a role grants a scope other than a user/, patient/ or __ extension one",
            });
        }
        if roles
            .insert(section.name.clone(), section.scopes.clone())
            .is_some()
        {
            return Err(Error::Role {
                rule: "a role is named twice",
            });
        }
    }
    Ok(roles)
}

/// Returns whether the role of `section` counts from the provider `name`.
pub(crate) fn counts_from(section: &RoleSection, name: &str) -> bool {
    section.upstreams.is_empty() || section.upstreams.iter().any(|named| named == name)
}

/// Returns, by the name of each provider of `upstreams`, the roles of
/// `sections` that count from it.
pub(super) fn by_provider(
    sections: &[RoleSection],
    upstreams: &[UpstreamSection],
) -> Result<BTreeMap<String, RoleTable>, Error> {
    for section in sections {
        if section.upstreams.is_empty() && upstreams.len() > 1 {
            return Err(Error::Role {
                rule: "with more than one `[[ferrosmart.upstream]]`, a role names its `upstreams`",
            });
        }
        let known = |name: &String| upstreams.iter().any(|entry| &entry.name == name);
        if !section.upstreams.iter().all(known) {
            return Err(Error::Role {
                rule: "a role's `upstreams` name a `[[ferrosmart.upstream]]` each",
            });
        }
    }
    let counted = |provider: &UpstreamSection| {
        let table = sections
            .iter()
            .filter(|section| counts_from(section, &provider.name))
            .map(|section| (section.name.clone(), section.scopes.clone()));
        (provider.name.clone(), table.collect())
    };
    Ok(upstreams.iter().map(counted).collect())
}
