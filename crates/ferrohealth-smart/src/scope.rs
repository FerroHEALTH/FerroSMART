// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The SMART App Launch 2.x clinical scopes an access token grants.
//!
//! A scope reads `<context>/<resource>.<permissions>`: the context is
//! `patient`, `user` or `system`, the resource a FHIR resource type or `*`,
//! and the permissions "a subset of the in-order string `.cruds`"
//! (SMART App Launch 2.2.0, Scopes and Launch Context, §Scopes for requesting
//! FHIR Resources). Every other scope token (`openid`, `launch/patient`,
//! `offline_access`, a product's own scope) grants no FHIR access
//! and is passed over here; [`crate::resource::Caller::has_scope`] reads
//! those. [`ScopeSet`] is the scope of an OAuth 2.0 request or grant as a
//! set of tokens.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

/// One letter of the SMART v2 permission string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Permission {
    /// `c`, the type-level `create` interaction.
    Create,
    /// `r`, the instance-level `read`, `vread` and `history` interactions.
    Read,
    /// `u`, the instance-level `update` and `patch` interactions.
    Update,
    /// `d`, the instance-level `delete` interaction.
    Delete,
    /// `s`, the type-level and system-level `search` and `history`
    /// interactions.
    Search,
}

impl Permission {
    /// The letters in the order the permission string requires.
    const ORDER: [(char, Self); 5] = [
        ('c', Self::Create),
        ('r', Self::Read),
        ('u', Self::Update),
        ('d', Self::Delete),
        ('s', Self::Search),
    ];

    /// Returns the letter of the permission string this permission is.
    #[must_use]
    pub const fn letter(self) -> char {
        match self {
            Self::Create => 'c',
            Self::Read => 'r',
            Self::Update => 'u',
            Self::Delete => 'd',
            Self::Search => 's',
        }
    }

    /// Returns the bit this permission occupies in a [`Permissions`] set.
    const fn bit(self) -> u8 {
        match self {
            Self::Create => 1,
            Self::Read => 2,
            Self::Update => 4,
            Self::Delete => 8,
            Self::Search => 16,
        }
    }
}

/// A set of [`Permission`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Permissions(u8);

impl Permissions {
    /// Returns whether the set holds `permission`.
    const fn holds(self, permission: Permission) -> bool {
        self.0 & permission.bit() != 0
    }

    /// Returns the set a permission string names, or `None` when the string
    /// is no SMART permission string.
    ///
    /// The v1 suffixes `read`, `write` and `*` read as `rs`, `cud` and
    /// `cruds`: "servers SHOULD process v1 scopes with the following
    /// semantics in v2" (SMART App Launch 2.2.0, Scopes and Launch Context,
    /// §Scopes for requesting FHIR Resources).
    fn parse(text: &str) -> Option<Self> {
        let letters = match text {
            "read" => "rs",
            "write" => "cud",
            "*" => "cruds",
            letters => letters,
        };
        if letters.is_empty() {
            return None;
        }
        let mut bits = 0u8;
        let mut next = 0usize;
        for letter in letters.chars() {
            let offset = Permission::ORDER
                .iter()
                .skip(next)
                .position(|(candidate, _)| *candidate == letter)?;
            let position = next.checked_add(offset)?;
            let (_, permission) = Permission::ORDER.get(position)?;
            bits |= permission.bit();
            next = position.checked_add(1)?;
        }
        Some(Self(bits))
    }
}

/// The context a clinical scope is granted in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Context {
    /// `patient/`: the data of the patient in the token's launch context.
    Patient,
    /// `user/`: the data the signed-in user may reach.
    User,
    /// `system/`: the data a backend service may reach.
    System,
}

/// How far one granted permission reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reach {
    /// Only the compartment of the patient in the launch context.
    Patient,
    /// Every resource of the type.
    Any,
}

/// The `?param=value&…` suffix of a granular scope (SMART App Launch 2.2.0,
/// Scopes and Launch Context, §Finer-grained resource constraints), parsed
/// as the pairs it names and nothing more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constraint {
    /// The parameters, in the order written.
    params: Vec<(String, String)>,
}

impl Constraint {
    /// Returns the parameters, each a name and a value, in the order
    /// written.
    #[must_use]
    pub fn params(&self) -> &[(String, String)] {
        &self.params
    }

    /// Returns the constraint `suffix` names, or `None` when a pair has no
    /// `=` or an empty name.
    fn parse(suffix: &str) -> Option<Self> {
        let params = suffix
            .split('&')
            .map(|pair| {
                let (name, value) = pair.split_once('=')?;
                (!name.is_empty()).then(|| (name.to_owned(), value.to_owned()))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self { params })
    }
}

/// An evaluator of a granular scope's constraint against the resource a
/// request addresses: `true` when the resource satisfies it.
pub type Evaluator<'a> = &'a dyn Fn(&Constraint) -> bool;

/// One clinical scope the token grants.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Grant {
    /// The context it was granted in.
    context: Context,
    /// The resource type, `None` for the `*` wildcard.
    resource_type: Option<String>,
    /// The interactions it permits.
    permissions: Permissions,
    /// The granular constraint, when the scope carries one.
    constraint: Option<Constraint>,
}

/// The clinical scopes of one access token.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scopes {
    /// Every clinical scope the `scope` claim named.
    grants: Vec<Grant>,
}

impl Scopes {
    /// Returns the clinical scopes of the space-delimited `scope` value
    /// (RFC 6749 §3.3).
    ///
    /// A token that is no clinical scope, names a resource that is not
    /// spelled like a FHIR resource type, or carries permissions out of order
    /// grants nothing: such requests "MAY be ignored" (SMART App Launch
    /// 2.2.0, Scopes and Launch Context, §Scopes for requesting FHIR
    /// Resources). A product that holds a resource table passes it to
    /// [`Scopes::parse_known`] instead.
    #[must_use]
    pub fn parse(scope: &str) -> Self {
        Self::parse_known(scope, resource_shaped)
    }

    /// Returns the clinical scopes of `scope` whose resource type `known`
    /// admits, the `*` wildcard always admitted.
    #[must_use]
    pub fn parse_known(scope: &str, known: impl Fn(&str) -> bool) -> Self {
        Self {
            grants: scope
                .split(' ')
                .filter_map(|token| grant(token, &known))
                .collect(),
        }
    }

    /// Adds the clinical scopes of `other`, which a caller is granted
    /// beside its own.
    pub(crate) fn extend(&mut self, other: Self) {
        self.grants.extend(other.grants);
    }

    /// Returns whether the token names no clinical scope at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }

    /// Returns how far `permission` on `resource_type` reaches, or `None`
    /// when no scope grants it.
    ///
    /// A `user/` or `system/` scope reaches every resource of the type, so it
    /// wins over a `patient/` scope for the same permission: scopes "can be
    /// combined to represent a union of access" (SMART App Launch 2.2.0,
    /// Scopes and Launch Context, §Scope Equivalence). A granular scope
    /// grants nothing here; [`Scopes::reach_with`] evaluates it.
    #[must_use]
    pub fn reach(&self, permission: Permission, resource_type: &str) -> Option<Reach> {
        self.reach_with(permission, resource_type, &|_constraint| false)
    }

    /// Returns how far `permission` on `resource_type` reaches, a granular
    /// scope admitted when `evaluate` says the resource satisfies its
    /// constraint.
    #[must_use]
    pub fn reach_with(
        &self,
        permission: Permission,
        resource_type: &str,
        evaluate: Evaluator<'_>,
    ) -> Option<Reach> {
        let mut reach = None;
        for grant in &self.grants {
            let names_type = grant
                .resource_type
                .as_deref()
                .is_none_or(|named| named == resource_type);
            if !names_type || !grant.permissions.holds(permission) {
                continue;
            }
            if let Some(constraint) = &grant.constraint
                && !evaluate(constraint)
            {
                continue;
            }
            match grant.context {
                Context::User | Context::System => return Some(Reach::Any),
                Context::Patient => reach = Some(Reach::Patient),
            }
        }
        reach
    }

    /// Returns whether any scope was granted in `context`.
    #[must_use]
    pub fn granted_in(&self, context: Context) -> bool {
        self.grants.iter().any(|grant| grant.context == context)
    }
}

/// Returns whether `name` is spelled like a FHIR resource type: an upper-case
/// ASCII letter followed by ASCII letters and digits.
///
/// No specification fixes the lexical shape outside a resource table: our
/// own design, over the names every FHIR release defines.
fn resource_shaped(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|first| first.is_ascii_uppercase())
        && chars.all(|rest| rest.is_ascii_alphanumeric())
}

/// Returns the clinical scope `token` names, or `None` for any other token.
fn grant(token: &str, known: &impl Fn(&str) -> bool) -> Option<Grant> {
    let (context, rest) = token.split_once('/')?;
    let context = match context {
        "patient" => Context::Patient,
        "user" => Context::User,
        "system" => Context::System,
        _ => return None,
    };
    let (rest, constraint) = match rest.split_once('?') {
        Some((rest, suffix)) => (rest, Some(Constraint::parse(suffix)?)),
        None => (rest, None),
    };
    let (resource, permissions) = rest.rsplit_once('.')?;
    let resource_type = match resource {
        "*" => None,
        named if known(named) => Some(named.to_owned()),
        _ => return None,
    };
    Some(Grant {
        context,
        resource_type,
        permissions: Permissions::parse(permissions)?,
        constraint,
    })
}

/// Returns whether `token` is one scope token of RFC 6749 §3.3,
/// `1*( %x21 / %x23-5B / %x5D-7E )`: not empty, no space, no quote and no
/// backslash.
#[must_use]
pub fn is_scope_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|byte| matches!(byte, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
}

/// Returns whether `scope` is a scope token in an extension form of SMART
/// App Launch 2.2.0, Scopes and Launch Context, §Extensibility: "a full URI
/// that you control", or "any string starting with `__`".
///
/// A product names its own scope in one of these forms, so it can never
/// collide with a scope SMART defines.
#[must_use]
pub fn is_extension_scope(scope: &str) -> bool {
    let underscored = scope.len() > 2 && scope.starts_with("__");
    is_scope_token(scope) && (underscored || is_full_uri(scope))
}

/// Returns whether `text` is an absolute URI with an authority, the reading
/// of SMART's "full URI that you control" this crate applies.
///
/// A URI with a host names a namespace someone controls; `scheme:opaque`
/// names none (no specification governs the reading: our own design).
pub(crate) fn is_full_uri(text: &str) -> bool {
    // NOTE: text that does not parse as a URL is legitimately no URI form,
    // so the failed parse is the answer.
    url::Url::parse(text).is_ok_and(|url| url.has_host())
}

/// The scope of an OAuth 2.0 request or grant: a set of scope tokens (RFC
/// 6749 §3.3).
///
/// The tokens are unordered and case-sensitive, and a token named twice is
/// one token; the set renders them space-delimited in byte order. The
/// `Debug` rendering names only how many tokens the set holds.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct ScopeSet {
    /// The scope tokens.
    tokens: BTreeSet<String>,
}

/// A `scope` value with a token outside the RFC 6749 §3.3 character set.
///
/// The value is never quoted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the scope holds a token outside the RFC 6749 §3.3 character set")]
pub struct ScopeError;

impl ScopeSet {
    /// Returns the scope tokens of the space-delimited `scope` value.
    ///
    /// A run of spaces delimits as one, so an empty or all-space value is
    /// the empty set.
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError`] when a token holds a byte outside
    /// `%x21 / %x23-5B / %x5D-7E`.
    pub fn parse(scope: &str) -> Result<Self, ScopeError> {
        scope
            .split(' ')
            .filter(|token| !token.is_empty())
            .map(|token| {
                is_scope_token(token)
                    .then(|| token.to_owned())
                    .ok_or(ScopeError)
            })
            .collect::<Result<_, _>>()
            .map(|tokens| Self { tokens })
    }

    /// Returns whether the set holds no token.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Returns how many tokens the set holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    /// Returns whether the set holds `token`.
    #[must_use]
    pub fn contains(&self, token: &str) -> bool {
        self.tokens.contains(token)
    }

    /// Returns the tokens in byte order.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.tokens.iter().map(String::as_str)
    }

    /// Returns whether every token of the set is in `other`.
    #[must_use]
    pub fn is_subset(&self, other: &Self) -> bool {
        self.tokens.is_subset(&other.tokens)
    }

    /// Returns the tokens of the set that `other` lacks, in byte order: of
    /// a requested scope, the tokens a grant narrowed away.
    pub fn difference<'a>(&'a self, other: &'a Self) -> impl Iterator<Item = &'a str> {
        self.tokens.difference(&other.tokens).map(String::as_str)
    }
}

impl FromStr for ScopeSet {
    type Err = ScopeError;

    fn from_str(scope: &str) -> Result<Self, Self::Err> {
        Self::parse(scope)
    }
}

impl fmt::Display for ScopeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut tokens = self.iter();
        if let Some(first) = tokens.next() {
            f.write_str(first)?;
        }
        tokens.try_for_each(|token| write!(f, " {token}"))
    }
}

impl fmt::Debug for ScopeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopeSet")
            .field("len", &self.tokens.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Context, Permission, Reach, ScopeError, ScopeSet, Scopes, is_extension_scope,
        is_scope_token,
    };

    #[test]
    fn a_v2_scope_grants_exactly_its_letters() {
        let scopes = Scopes::parse("system/Condition.crs");
        assert_eq!(
            Some(Reach::Any),
            scopes.reach(Permission::Create, "Condition")
        );
        assert_eq!(
            Some(Reach::Any),
            scopes.reach(Permission::Read, "Condition")
        );
        assert_eq!(
            Some(Reach::Any),
            scopes.reach(Permission::Search, "Condition")
        );
        assert_eq!(None, scopes.reach(Permission::Update, "Condition"));
        assert_eq!(None, scopes.reach(Permission::Delete, "Condition"));
        assert_eq!(None, scopes.reach(Permission::Read, "Observation"));
    }

    #[test]
    fn the_wildcard_names_every_type() {
        let scopes = Scopes::parse("system/*.r");
        assert_eq!(
            Some(Reach::Any),
            scopes.reach(Permission::Read, "Observation")
        );
        assert_eq!(None, scopes.reach(Permission::Create, "Observation"));
    }

    #[test]
    fn letters_out_of_order_or_repeated_grant_nothing() {
        for token in [
            "system/Condition.rc",
            "system/Condition.rr",
            "system/Condition.",
            "system/Condition.x",
        ] {
            assert!(Scopes::parse(token).is_empty(), "{token}");
        }
    }

    #[test]
    fn the_v1_suffixes_read_as_their_v2_letters() {
        let read = Scopes::parse("user/Condition.read");
        assert!(read.reach(Permission::Read, "Condition").is_some());
        assert!(read.reach(Permission::Search, "Condition").is_some());
        assert!(read.reach(Permission::Create, "Condition").is_none());
        let write = Scopes::parse("user/Condition.write");
        assert!(write.reach(Permission::Create, "Condition").is_some());
        assert!(write.reach(Permission::Update, "Condition").is_some());
        assert!(write.reach(Permission::Delete, "Condition").is_some());
        assert!(write.reach(Permission::Read, "Condition").is_none());
        let all = Scopes::parse("user/*.*");
        assert!(all.reach(Permission::Delete, "Condition").is_some());
    }

    #[test]
    fn a_patient_scope_reaches_the_compartment_and_a_system_scope_wins() {
        let patient = Scopes::parse("patient/Condition.rs");
        assert_eq!(
            Some(Reach::Patient),
            patient.reach(Permission::Read, "Condition")
        );
        assert!(patient.granted_in(Context::Patient));
        assert!(!patient.granted_in(Context::System));
        let both = Scopes::parse("patient/Condition.rs system/Condition.r");
        assert_eq!(Some(Reach::Any), both.reach(Permission::Read, "Condition"));
    }

    #[test]
    fn other_tokens_grant_nothing() {
        let scopes = Scopes::parse(
            "openid fhirUser launch/patient offline_access __operator \
             system/notAType.r system/9.r patient/Observation.rs?category",
        );
        assert!(scopes.is_empty());
    }

    #[test]
    fn a_granular_scope_grants_nothing_without_an_evaluator_and_its_pairs_with_one() {
        let scopes = Scopes::parse("patient/Observation.rs?category=laboratory&status=final");
        assert!(!scopes.is_empty(), "the constrained grant is carried");
        assert_eq!(None, scopes.reach(Permission::Read, "Observation"));
        let evaluate = |constraint: &super::Constraint| {
            constraint.params()
                == [
                    (String::from("category"), String::from("laboratory")),
                    (String::from("status"), String::from("final")),
                ]
        };
        assert_eq!(
            Some(Reach::Patient),
            scopes.reach_with(Permission::Read, "Observation", &evaluate)
        );
        assert_eq!(
            None,
            scopes.reach_with(Permission::Read, "Observation", &|_| false)
        );
    }

    #[test]
    fn a_resource_table_narrows_the_lexical_rule() {
        let scopes = Scopes::parse_known("system/Condition.r system/Imaginary.r", |name| {
            name == "Condition"
        });
        assert!(scopes.reach(Permission::Read, "Condition").is_some());
        assert!(scopes.reach(Permission::Read, "Imaginary").is_none());
    }

    #[test]
    fn a_letter_names_itself() {
        assert_eq!('c', Permission::Create.letter());
        assert_eq!('s', Permission::Search.letter());
    }

    #[test]
    fn a_scope_token_is_the_rfc_6749_character_set() {
        for token in ["system/*.rs", "openid", "__ferro.operator", "!"] {
            assert!(is_scope_token(token), "{token}");
        }
        for token in ["", "two words", "quo\"te", "back\\slash", "caf\u{e9}"] {
            assert!(!is_scope_token(token), "{token}");
        }
    }

    #[test]
    fn an_extension_scope_is_a_full_uri_or_starts_with_two_underscores() {
        for scope in [
            "__ferrobridge.operator",
            "https://bridge.example.org/scope/operator",
        ] {
            assert!(is_extension_scope(scope), "{scope}");
        }
        for scope in [
            "ferrobridge.operator",
            "bridge:operator",
            "__",
            "__two words",
            "",
            "system/*.rs",
        ] {
            assert!(!is_extension_scope(scope), "{scope}");
        }
    }

    #[test]
    fn a_scope_set_is_unordered_and_renders_in_byte_order() {
        let set = ScopeSet::parse("system/b.r  system/a.r system/b.r").expect("legal tokens");
        assert_eq!(2, set.len());
        assert_eq!("system/a.r system/b.r", set.to_string());
        assert_eq!(set, "system/a.r system/b.r".parse().expect("legal tokens"));
        assert!(ScopeSet::parse(" ").expect("no token").is_empty());
        assert_eq!(Err(ScopeError), ScopeSet::parse("system/a.r quo\"te"));
    }

    #[test]
    fn a_scope_set_names_what_another_lacks() {
        let asked = ScopeSet::parse("a b c").expect("legal tokens");
        let granted = ScopeSet::parse("c a").expect("legal tokens");
        assert!(granted.is_subset(&asked));
        assert!(!asked.is_subset(&granted));
        assert_eq!(vec!["b"], asked.difference(&granted).collect::<Vec<_>>());
        assert!(asked.contains("b") && !granted.contains("b"));
    }

    #[test]
    fn a_scope_set_debug_names_only_its_size() {
        let set = ScopeSet::parse("system/Patient.r").expect("a legal token");
        assert_eq!("ScopeSet { len: 1, .. }", format!("{set:?}"));
    }
}
