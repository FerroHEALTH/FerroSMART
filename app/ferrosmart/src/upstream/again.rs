// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! Asking the provider again about a person who holds lasting access.
//!
//! A person's roles are the provider's to say, so a refresh of a grant that
//! rests on them asks it: FerroSMART's own refresh at the provider (RFC 6749
//! §6; OpenID Connect Core 1.0 §12) answers with the roles as they are now,
//! or that the login ended there. What it is asked with is sealed with the
//! code, and then with the grant's refresh token, of which the store holds
//! the SHA-256 alone, so the store cannot ask. RFC 9700 §4.14.2 leaves the
//! life of a refresh token to the server; that it follows the roles is our
//! own design (`docs/architecture.md` §13.6 item 15).

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ferrohealth_secret::secret::Secret;
use ferrohealth_smart::oidc::{OidcError, Renewed};
use ferrohealth_smart::roles::{carried, from_claims};
use serde::{Deserialize, Serialize};

use crate::config::role::RoleTable;
use crate::store::Login;
use crate::upstream::{Identity, LoginProvider, Providers, Upstream};

/// What the sealing key is derived for, apart from any other use of the
/// value it is derived from.
const PURPOSE: &[u8] = b"ferrosmart upstream login";

/// What a provider is asked again with about a person.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamLogin {
    /// The provider's name in the configuration.
    provider: String,
    /// The person's identifier at the provider.
    subject: String,
    /// The refresh token the provider issued to FerroSMART.
    refresh_token: String,
}

impl std::fmt::Debug for UpstreamLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamLogin")
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

/// The value could not be sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the upstream login could not be sealed")]
pub struct SealError;

/// What the provider says of the roles of a person now.
#[derive(Debug)]
pub enum RolesNow {
    /// They hold these, and no other.
    Held(Vec<String>),
    /// Its answer carries neither an ID Token nor a role.
    Unsaid,
    /// Its ID Token names some role claim and not every role they held, and
    /// the UserInfo Endpoint, which completes it, gave no answer.
    Unsettled(OidcError),
}

/// What the provider answered to renewing a login.
#[derive(Debug)]
pub enum Renewal {
    /// The login still stands there.
    Stands {
        /// What the provider is asked with next, when that changed.
        next: Option<UpstreamLogin>,
        /// The answer, which tells who the person is now.
        renewed: Renewed,
    },
    /// The login ended at the provider.
    Ended,
    /// The configuration names the provider no more, or it cannot be asked.
    Unaskable,
}

impl UpstreamLogin {
    /// Returns what `upstream` is asked again with about the person of
    /// `identity`, when `login` offers lasting access that rests on a role
    /// and the provider issued a refresh token; otherwise nothing is kept.
    #[must_use]
    pub fn kept(upstream: &Upstream, identity: &Identity, login: &Login) -> Option<Self> {
        let refresh_token = identity.refresh_token.clone()?;
        (!login.roles.is_empty() && lasts(&login.offered_scope)).then(|| Self {
            provider: upstream.name.clone(),
            subject: identity.subject.clone(),
            refresh_token,
        })
    }

    /// Returns this sealed with a key derived from `holder`, a code or a
    /// refresh token of FerroSMART's, base64url.
    ///
    /// # Errors
    /// Returns [`SealError`] when the random source or the cipher fails.
    pub fn sealed(&self, holder: &str) -> Result<String, SealError> {
        let mut sealed = serde_json::to_vec(self).map_err(|_unwritable| SealError)?;
        let nonce = key(holder)?
            .seal_in_place_append_tag(Aad::empty(), &mut sealed)
            .map_err(|_unspecified| SealError)?;
        let mut out = nonce.as_ref().to_vec();
        out.append(&mut sealed);
        Ok(URL_SAFE_NO_PAD.encode(out))
    }

    /// Returns the login `sealed` holds, none when `holder` did not seal it.
    #[must_use]
    pub fn unsealed(sealed: &str, holder: &str) -> Option<Self> {
        let mut bytes = URL_SAFE_NO_PAD.decode(sealed).ok()?;
        let (nonce, text) = bytes.split_at_mut_checked(NONCE_LEN)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let text = key(holder)
            .ok()?
            .open_in_place(nonce, Aad::empty(), text)
            .ok()?;
        serde_json::from_slice(text).ok()
    }

    /// Renews the login at the provider among `providers` that issued it.
    ///
    /// # Errors
    /// Returns the [`OidcError`] of a provider that could not be reached or
    /// failed, which says nothing about the person.
    pub async fn renew(&self, providers: &Providers) -> Result<Renewal, OidcError> {
        let Some(party) = providers
            .named(&self.provider)
            .and_then(LoginProvider::oidc)
        else {
            return Ok(Renewal::Unaskable);
        };
        let renewed = match party.renew(&Secret::new(self.refresh_token.clone())).await {
            Ok(renewed) => renewed,
            // NOTE: RFC 6749 §5.2, invalid_grant: the refresh token "is invalid,
            // expired, revoked", so the login it stands for is over.
            Err(error) if error.oauth_error() == Some("invalid_grant") => {
                return Ok(Renewal::Ended);
            }
            Err(error) => return Err(error),
        };
        let next = renewed.refresh_token.as_ref().map(|token| Self {
            refresh_token: token.expose().to_owned(),
            ..self.clone()
        });
        Ok(Renewal::Stands { next, renewed })
    }

    /// Returns what the provider says of the roles of the person of the
    /// login, who held `before`, as `renewed` tells.
    ///
    /// An ID Token that names every role of `before` needs no UserInfo
    /// Response, and one that names fewer is no silence.
    ///
    /// # Errors
    /// Returns the [`OidcError`] of an answer that does not check or of a
    /// provider that gave none.
    pub async fn roles_now(
        &self,
        providers: &Providers,
        renewed: &Renewed,
        before: &[String],
    ) -> Result<RolesNow, OidcError> {
        let Some(provider) = providers.named(&self.provider) else {
            return Ok(RolesNow::Unsaid);
        };
        let Some(party) = provider.oidc() else {
            return Ok(RolesNow::Unsaid);
        };
        let now = party.person_now(renewed, &self.subject).await?;
        let paths = &provider.upstream().role_claims;
        let said = now.claims.is_some();
        let mut claims = now.claims.map_or_default(|claims| claims.other);
        let userinfo = match now.userinfo {
            Ok(userinfo) => userinfo.unwrap_or_default(),
            Err(error) if error.is_unanswered() && carried(&claims, paths) => {
                let held = from_claims(&claims, paths);
                let whole = before.iter().all(|role| held.contains(role));
                return Ok(if whole {
                    RolesNow::Held(held)
                } else {
                    RolesNow::Unsettled(error)
                });
            }
            Err(error) => return Err(error),
        };
        for (name, value) in userinfo {
            claims.entry(name).or_insert(value);
        }
        // NOTE: OpenID Connect Core 1.0 §12.2: the answer might carry no ID Token, and
        // the UserInfo Response alone says a person has no role only by naming some.
        let held = from_claims(&claims, paths);
        Ok(if said || !held.is_empty() {
            RolesNow::Held(held)
        } else {
            RolesNow::Unsaid
        })
    }
}

/// Returns whether `scope` asks for access that outlasts an access token.
#[must_use]
pub fn lasts(scope: &str) -> bool {
    scope
        .split(' ')
        .any(|scope| matches!(scope, "offline_access" | "online_access"))
}

/// Returns the roles of `before` the person still holds, each one `table`
/// still names: `now` as the provider says it, or `before` when it does not.
#[must_use]
pub fn still_held(before: &[String], now: Option<&[String]>, table: &RoleTable) -> Vec<String> {
    before
        .iter()
        .filter(|role| table.contains_key(role.as_str()))
        .filter(|role| now.is_none_or(|now| now.contains(role)))
        .cloned()
        .collect()
}

/// Returns what is left of `scope`, granted to a person holding `before`,
/// now that they hold `now`, by the scopes `table` gives each role.
///
/// It is never a scope that was not there. A `patient/` scope no role gives
/// stays only where the patient is the person themselves, `own_patient`
/// (`docs/architecture.md` §13.6 item 5).
#[must_use]
pub fn still_granted(scope: &str, now: &[String], table: &RoleTable, own_patient: bool) -> String {
    let given = |scope: &str| {
        now.iter()
            .filter_map(|role| table.get(role))
            .any(|scopes| crate::scopes::admits(scopes, scope))
    };
    scope
        .split(' ')
        .filter(|scope| {
            if scope.starts_with("patient/") {
                own_patient || given(scope)
            } else if scope.starts_with("user/") || crate::scopes::is_extension(scope) {
                given(scope)
            } else {
                true
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Returns the sealing key derived from `holder`, 256 random bits.
fn key(holder: &str) -> Result<RandomizedNonceKey, SealError> {
    let mut bytes = [0_u8; 32];
    Salt::new(HKDF_SHA256, &[])
        .extract(holder.as_bytes())
        .expand(&[PURPOSE], &AES_256_GCM)
        .and_then(|derived| derived.fill(&mut bytes))
        .map_err(|_unspecified| SealError)?;
    RandomizedNonceKey::new(&AES_256_GCM, &bytes).map_err(|_unspecified| SealError)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login() -> UpstreamLogin {
        UpstreamLogin {
            provider: String::from("idp"),
            subject: String::from("synthetic-person"),
            refresh_token: String::from("synthetic-upstream-refresh"),
        }
    }

    fn table() -> RoleTable {
        let scopes = |scopes: &[&str]| scopes.iter().map(|&scope| scope.to_owned()).collect();
        RoleTable::from([
            (
                String::from("clinician"),
                scopes(&["user/Observation.rs", "patient/Observation.rs"]),
            ),
            (
                String::from("pharmacist"),
                scopes(&["user/MedicationRequest.rs"]),
            ),
        ])
    }

    fn roles(roles: &[&str]) -> Vec<String> {
        roles.iter().map(|&role| role.to_owned()).collect()
    }

    #[test]
    fn a_sealed_login_opens_with_its_holder_alone_and_shows_nothing() {
        let sealed = login().sealed("a-refresh-token").expect("seals");
        assert!(!sealed.contains("synthetic"), "{sealed}");
        assert_eq!(
            Some(login()),
            UpstreamLogin::unsealed(&sealed, "a-refresh-token")
        );
        assert_eq!(None, UpstreamLogin::unsealed(&sealed, "another"));
        assert_eq!(None, UpstreamLogin::unsealed("c2hvcnQ", "a-refresh-token"));
        let shown = format!("{:?}", login());
        assert!(!shown.contains("synthetic"), "{shown}");
    }

    #[test]
    fn a_role_is_lost_and_never_gained() {
        let before = roles(&["clinician"]);
        let now = roles(&["clinician", "pharmacist"]);
        assert_eq!(before, still_held(&before, Some(&now), &table()));
        assert_eq!(before, still_held(&before, None, &table()));
        assert_eq!(
            Vec::<String>::new(),
            still_held(&before, Some(&[]), &table())
        );
        assert_eq!(
            Vec::<String>::new(),
            still_held(&before, None, &RoleTable::new()),
            "a role the configuration names no more"
        );
    }

    #[test]
    fn a_lost_role_takes_its_scopes_and_leaves_the_rest() {
        let scope = "openid user/Observation.rs user/MedicationRequest.rs offline_access";
        let before = roles(&["clinician", "pharmacist"]);
        assert_eq!(
            "openid user/Observation.rs offline_access",
            still_granted(scope, &roles(&["clinician"]), &table(), false)
        );
        assert_eq!(scope, still_granted(scope, &before, &table(), false));
        let patient = "patient/Observation.rs patient/Condition.rs";
        let clinician = roles(&["clinician"]);
        assert_eq!(
            "patient/Observation.rs",
            still_granted(patient, &clinician, &table(), false),
            "a scope the table gives no role any more"
        );
        assert_eq!(
            patient,
            still_granted(patient, &clinician, &table(), true),
            "the person's own record"
        );
    }
}
