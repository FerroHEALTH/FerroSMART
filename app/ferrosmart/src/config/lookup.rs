// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The `fhirUser` lookups of `[[ferrosmart.resource]]`.
//!
//! Each finds a person at a FHIR base by an identifier: a claim's text in
//! one system (`docs/architecture.md` §13.6 item 9). A claim is its
//! provider's own, so with more than one provider a lookup names the one
//! whose logins it is for. An administrative
//! number of a wallet's PID is unique in its issuing country only, so a
//! lookup by it names a system the wallet entry gives a country
//! (`docs/architecture.md` §13.32). No specification governs the lookups:
//! our own design.

use std::collections::BTreeMap;

use url::Url;

use crate::config::error::Error;
use crate::config::{FhirUserLookupSection, ResourceKind, ResourceSection};
use crate::upstream::UpstreamSection;

/// Returns the `fhirUser` lookups of each FHIR base in `sections` that names
/// any, each for one provider of `upstreams`, with a claim and an absolute
/// URI as its system.
pub(super) fn fhir_user_lookups(
    sections: &[ResourceSection],
    upstreams: &[UpstreamSection],
) -> Result<BTreeMap<String, Vec<FhirUserLookupSection>>, Error> {
    let refused = |rule| Error::Resource { rule };
    let mut lookups = BTreeMap::new();
    for section in sections
        .iter()
        .filter(|section| !section.fhir_user_lookup.is_empty())
    {
        if section.kind != ResourceKind::Fhir {
            return Err(refused("a `fhir_user_lookup` is for a FHIR base"));
        }
        for lookup in &section.fhir_user_lookup {
            if lookup.claim.trim().is_empty() {
                return Err(refused("a `fhir_user_lookup` names its `claim`"));
            }
            // NOTE: FHIR R4 Identifier.system is a uri, "an absolute URI".
            if Url::parse(&lookup.system).is_err() {
                return Err(refused("a `fhir_user_lookup` `system` is an absolute URI"));
            }
            let provider = provider_of(lookup, upstreams)?;
            if section.patient_index.is_none()
                && let Some(provider) = provider
            {
                of_a_wallet(lookup, provider)?;
            }
        }
        lookups.insert(section.base.clone(), section.fhir_user_lookup.clone());
    }
    Ok(lookups)
}

/// Returns the provider of `upstreams` whose logins `lookup` is for, none
/// when the configuration has no provider.
fn provider_of<'u>(
    lookup: &FhirUserLookupSection,
    upstreams: &'u [UpstreamSection],
) -> Result<Option<&'u UpstreamSection>, Error> {
    match (&lookup.upstream, upstreams) {
        (Some(name), _) => upstreams
            .iter()
            .find(|entry| &entry.name == name)
            .map(Some)
            .ok_or(Error::Resource {
                rule: "a `fhir_user_lookup` `upstream` names a `[[ferrosmart.upstream]]`",
            }),
        (None, []) => Ok(None),
        (None, [only]) => Ok(Some(only)),
        (None, _) => Err(Error::Resource {
            rule: "with more than one `[[ferrosmart.upstream]]`, a `fhir_user_lookup` names \
                   its `upstream`",
        }),
    }
}

/// Checks that `lookup`, when `provider` is a wallet, is by the wallet's
/// identifier claim, in a system it names for a country.
fn of_a_wallet(lookup: &FhirUserLookupSection, provider: &UpstreamSection) -> Result<(), Error> {
    let Some(wallet) = &provider.openid4vp else {
        return Ok(());
    };
    if lookup.claim != wallet.identifier_claim {
        return Err(Error::Resource {
            rule: "a `fhir_user_lookup` of a wallet is by its `identifier_claim`",
        });
    }
    let mut systems = wallet.identifier_systems.values();
    if !systems.any(|system| system == &lookup.system) {
        return Err(Error::Resource {
            rule: "a `fhir_user_lookup` of a wallet has a `system` its `identifier_systems` \
                   names for a country",
        });
    }
    Ok(())
}
