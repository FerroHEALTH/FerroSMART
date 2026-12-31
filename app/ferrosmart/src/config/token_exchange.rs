// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `[ferrosmart.token_exchange]`: what a client may ask of the exchange of
//! a person's own token beyond the reads (`docs/architecture.md` §13.29).
//!
//! No specification governs the setting: our own design over RFC 8693 §2.1,
//! which leaves the scope of the issued token to the server.

use std::collections::{BTreeMap, BTreeSet};

use ferrohealth_smart::openehr::smart_scopes::{Compartment, ResourceSelector, SmartScope};
use serde::{Deserialize, Serialize};

use crate::clients::{Client, ClientKind, GrantType};
use crate::config::error::Error;
use crate::config::role::RoleTable;

/// `[ferrosmart.token_exchange]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct TokenExchangeSection {
    /// The `client_id` of each server that may ask for the write a person's
    /// consent needs in the CDR, `composition-*.cru`; empty for none.
    pub consent_writers: Vec<String>,
    /// `[[ferrosmart.token_exchange.onward]]`: the servers that may act for a
    /// professional at an onward resource beyond the reads; empty for none.
    pub onward: Vec<OnwardSection>,
}

/// One `[[ferrosmart.token_exchange.onward]]`: what one client may ask of the
/// exchange of a professional's token for one at one onward resource.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct OnwardSection {
    /// The `client_id` of the server that acts for the person.
    pub client_id: String,
    /// The onward openEHR base its tokens are for.
    pub resource: String,
    /// The widest scopes its tokens carry: `user/` scopes of SMART on
    /// openEHR, at least one.
    pub scopes: Vec<String>,
    /// The roles its tokens may carry, of those the person holds, at least
    /// one.
    pub roles: Vec<String>,
    /// Every other configured role, which its tokens never carry.
    pub roles_left_out: Vec<String>,
}

/// What a client may ask of the exchange for one onward resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnwardExchange {
    /// The widest scopes an issued token carries.
    pub scopes: Vec<String>,
    /// The roles an issued token may carry.
    pub roles: Vec<String>,
    /// The configured roles it never carries.
    pub roles_left_out: Vec<String>,
}

impl OnwardExchange {
    /// Returns why `client` cannot use all of this entry for `resource`, one of
    /// the `onward_resources` by the base each is onward from; none when its
    /// registration allows what the entry does.
    #[must_use]
    pub fn unusable_by(
        &self,
        client: &Client,
        resource: &str,
        onward_resources: &BTreeMap<String, Vec<String>>,
    ) -> Option<&'static str> {
        let serves_a_base = onward_resources.iter().any(|(base, onward)| {
            onward.iter().any(|named| named == resource) && client.reaches(base)
        });
        if client.kind() == ClientKind::Public {
            Some("the client is public")
        } else if !client.grant_types.contains(&GrantType::TokenExchange) {
            Some("the client has no token exchange grant")
        } else if !client.reaches(resource) {
            Some("the client's `resources` do not list the onward resource")
        } else if !serves_a_base {
            Some("the client's `resources` list no base the resource is onward from")
        } else if !self
            .scopes
            .iter()
            .all(|scope| crate::scopes::admits(&client.scopes, scope))
        {
            Some("the client's `scope` lacks a scope of the entry")
        } else {
            None
        }
    }
}

/// The onward exchanges the operator allows, by the `client_id` and the
/// onward resource.
pub type OnwardExchanges = BTreeMap<(String, String), OnwardExchange>;

/// Returns the clients of `section` that may ask for the write a person's
/// consent needs, each named once.
pub(super) fn consent_writers(section: &TokenExchangeSection) -> Result<BTreeSet<String>, Error> {
    let refused = |rule| Error::TokenExchange { rule };
    let mut writers = BTreeSet::new();
    for client_id in &section.consent_writers {
        if client_id.is_empty() || client_id.trim() != client_id {
            return Err(refused(
                "a consent writer is empty or has a space around its client_id",
            ));
        }
        if !writers.insert(client_id.clone()) {
            return Err(refused("a consent writer is named twice"));
        }
    }
    Ok(writers)
}

/// Returns the onward exchanges `section` allows.
///
/// Each names a client and an onward resource of `onward_resources` once,
/// `user/` scopes of SMART on openEHR with the permissions its families have,
/// and every role of `known` as carried or left out, so nobody drops a role
/// that restricts without saying so.
pub(super) fn onward_exchanges(
    section: &TokenExchangeSection,
    onward_resources: &BTreeMap<String, Vec<String>>,
    known: &RoleTable,
) -> Result<OnwardExchanges, Error> {
    let refused = |rule| Error::TokenExchange { rule };
    let mut exchanges = OnwardExchanges::new();
    for entry in &section.onward {
        if entry.client_id.is_empty() || entry.client_id.trim() != entry.client_id {
            return Err(refused(
                "an `onward` entry has no `client_id`, or one with a space around it",
            ));
        }
        if !onward_resources
            .values()
            .flatten()
            .any(|base| *base == entry.resource)
        {
            return Err(refused(
                "the `resource` of an `onward` entry is one of the `onward_resources` of a `ferrosmart.resource`",
            ));
        }
        if entry.scopes.is_empty() || !entry.scopes.iter().all(|scope| persons_own(scope)) {
            return Err(refused(
                "the `scopes` of an `onward` entry are `user/composition-`, `user/template-` or `user/aql-` scopes, at least one",
            ));
        }
        if entry.roles.is_empty() {
            return Err(refused(
                "an `onward` entry names the `roles` its tokens may carry",
            ));
        }
        let mut named = BTreeSet::new();
        for role in entry.roles.iter().chain(&entry.roles_left_out) {
            if !known.contains_key(role) {
                return Err(refused(
                    "a role of an `onward` entry is no `[[ferrosmart.role]]`",
                ));
            }
            if !named.insert(role) {
                return Err(refused(
                    "an `onward` entry names a role twice in `roles` and `roles_left_out`",
                ));
            }
        }
        let missing: Vec<String> = known
            .keys()
            .filter(|role| !named.contains(role))
            .map(|role| format!("`{role}`"))
            .collect();
        if !missing.is_empty() {
            return Err(Error::UnnamedRoles {
                client_id: entry.client_id.clone(),
                missing: missing.join(", "),
            });
        }
        let allowed = OnwardExchange {
            scopes: entry.scopes.clone(),
            roles: entry.roles.clone(),
            roles_left_out: entry.roles_left_out.clone(),
        };
        let key = (entry.client_id.clone(), entry.resource.clone());
        if exchanges.insert(key, allowed).is_some() {
            return Err(refused(
                "two `onward` entries name one `client_id` and `resource`",
            ));
        }
    }
    Ok(exchanges)
}

/// Returns whether `scope` is a `user/` scope of a family of SMART on
/// openEHR with permissions that family has.
fn persons_own(scope: &str) -> bool {
    let SmartScope::Resource(resource) = SmartScope::parse(scope) else {
        return false;
    };
    // NOTE: SMART on openEHR, master08 §Resource Scopes, the table of scopes: `s` is a
    // permission of the `aql-` family alone.
    let has_permissions = match resource.resource {
        ResourceSelector::Composition(_) | ResourceSelector::Template(_) => {
            !resource.permissions.search
        }
        ResourceSelector::Aql(_) => true,
        ResourceSelector::Extension(..) => false,
    };
    ferrohealth_smart::scope::is_scope_token(scope)
        && resource.compartment == Compartment::User
        && has_permissions
        && crate::scopes::covers(scope, scope)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(clients: &[&str]) -> TokenExchangeSection {
        TokenExchangeSection {
            consent_writers: clients.iter().map(|client| (*client).to_owned()).collect(),
            ..TokenExchangeSection::default()
        }
    }

    #[test]
    fn no_client_writes_by_default() {
        let writers = consent_writers(&TokenExchangeSection::default()).expect("resolves");
        assert!(writers.is_empty());
    }

    #[test]
    fn an_empty_a_padded_or_a_repeated_client_is_refused() {
        for clients in [&[""][..], &[" "], &["bridge "], &["bridge", "bridge"]] {
            assert!(
                matches!(
                    consent_writers(&section(clients)),
                    Err(Error::TokenExchange { .. })
                ),
                "{clients:?}"
            );
        }
    }

    const CDR: &str = "https://cdr.example.org/openehr/v1";

    /// Returns what a section with `entries` allows, at a server whose one
    /// onward resource is [`CDR`] and whose roles are `clinician` and `admin`.
    fn allowed(entries: Vec<OnwardSection>) -> Result<OnwardExchanges, Error> {
        let onward = BTreeMap::from([(
            String::from("https://task.example.org/openehr/v1"),
            vec![String::from(CDR)],
        )]);
        let known = ["clinician", "admin"]
            .into_iter()
            .map(|role| (role.to_owned(), Vec::new()))
            .collect();
        let section = TokenExchangeSection {
            onward: entries,
            ..TokenExchangeSection::default()
        };
        onward_exchanges(&section, &onward, &known)
    }

    /// Returns an entry that keeps every rule.
    fn entry() -> OnwardSection {
        OnwardSection {
            client_id: String::from("task"),
            resource: String::from(CDR),
            scopes: vec![
                String::from("user/composition-*.cru"),
                String::from("user/template-*.cr"),
                String::from("user/aql-*.s"),
            ],
            roles: vec![String::from("clinician")],
            roles_left_out: vec![String::from("admin")],
        }
    }

    #[test]
    fn an_onward_exchange_is_allowed_by_its_client_and_resource() {
        assert!(allowed(Vec::new()).expect("resolves").is_empty());
        let exchanges = allowed(vec![entry()]).expect("resolves");
        let key = (String::from("task"), String::from(CDR));
        assert_eq!(
            vec![(
                &key,
                &OnwardExchange {
                    scopes: entry().scopes,
                    roles: entry().roles,
                    roles_left_out: entry().roles_left_out,
                }
            )],
            exchanges.iter().collect::<Vec<_>>()
        );
    }

    #[test]
    fn an_onward_entry_that_breaks_a_rule_is_refused() {
        type Change = fn(&mut OnwardSection);
        let cases: [(&str, Change); 11] = [
            ("no client", |entry| entry.client_id.clear()),
            ("a client with a space", |entry| entry.client_id.push(' ')),
            ("no resource", |entry| entry.resource.clear()),
            ("a resource nothing names onward", |entry| {
                entry.resource = String::from("https://task.example.org/openehr/v1");
            }),
            ("no scope", |entry| entry.scopes.clear()),
            ("no role", |entry| entry.roles.clear()),
            ("a role twice", |entry| {
                entry.roles.push(String::from("clinician"));
            }),
            ("a role left out twice", |entry| {
                entry.roles_left_out.push(String::from("admin"));
            }),
            ("a role carried and left out", |entry| {
                entry.roles.push(String::from("admin"));
            }),
            ("a role no table names", |entry| {
                entry.roles_left_out.push(String::from("read-olny"));
            }),
            ("a role in other letters", |entry| {
                entry.roles = vec![String::from("Clinician")];
            }),
        ];
        for (name, change) in cases {
            let mut changed = entry();
            change(&mut changed);
            assert!(
                matches!(allowed(vec![changed]), Err(Error::TokenExchange { .. })),
                "{name}"
            );
        }
        assert!(
            matches!(
                allowed(vec![entry(), entry()]),
                Err(Error::TokenExchange { .. })
            ),
            "one client and resource twice"
        );
    }

    // NOTE: no specification governs this: our own design; a role can restrict, so one
    // left out unseen could widen what the person may do.
    #[test]
    fn an_entry_that_says_nothing_about_a_role_is_refused_and_names_it() {
        let mut silent = entry();
        silent.roles_left_out.clear();
        let refused = allowed(vec![silent]).expect_err("refused");
        assert_eq!(
            "`ferrosmart.token_exchange.onward` of `task`: neither `roles` nor `roles_left_out` names `admin`",
            refused.to_string()
        );
        let mut both = entry();
        both.roles.push(String::from("admin"));
        both.roles_left_out.clear();
        assert!(allowed(vec![both]).is_ok(), "every role is carried");
    }

    // NOTE: SMART on openEHR, master08 §Resource Scopes: only the `user` compartment is
    // a person's own, and `s` is a permission of the `aql-` family alone.
    #[test]
    fn a_scope_that_is_no_person_s_own_openehr_scope_is_refused() {
        for scope in [
            "system/composition-*.c",
            "patient/composition-*.c",
            "user/*.cruds",
            "user/Observation.rs",
            "user/composition-*.s",
            "user/template-*.rs",
            "user/composition-*.rc",
            "user/composition-*.write",
            "user/composition-*",
            "openid",
            "offline_access",
            "__ferroehr",
            "",
        ] {
            let mut changed = entry();
            changed.scopes.push(scope.to_owned());
            assert!(
                matches!(allowed(vec![changed]), Err(Error::TokenExchange { .. })),
                "{scope:?}"
            );
        }
    }
}
