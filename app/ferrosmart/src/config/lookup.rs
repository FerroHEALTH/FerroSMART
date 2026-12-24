// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The `fhirUser` lookups of `[[ferrosmart.resource]]`.
//!
//! Each finds a person at a FHIR base by an identifier: a claim's text in
//! one system (`docs/architecture.md` §13.6 item 9). An administrative
//! number of a wallet's PID is unique in its issuing country only, so a
//! lookup by it names a system the wallet entry gives a country
//! (`docs/architecture.md` §13.32). No specification governs the lookups:
//! our own design.

use std::collections::BTreeMap;

use url::Url;

use crate::config::error::Error;
use crate::config::{FhirUserLookupSection, ResourceKind, ResourceSection};
use crate::upstream::UpstreamSection;
use crate::upstream::wallet::WalletSection;

/// Returns the `fhirUser` lookups of each FHIR base in `sections` that names
/// any, each with a claim and an absolute URI as its system, which for a
/// lookup by the identifier claim of a wallet among `upstreams` is a system
/// that wallet names for a country.
pub(super) fn fhir_user_lookups(
    sections: &[ResourceSection],
    upstreams: &[UpstreamSection],
) -> Result<BTreeMap<String, Vec<FhirUserLookupSection>>, Error> {
    let wallets = || {
        upstreams
            .iter()
            .filter_map(|entry| entry.openid4vp.as_ref())
    };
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
            let unnamed = |wallet: &WalletSection| {
                wallet.identifier_claim == lookup.claim
                    && !wallet
                        .identifier_systems
                        .values()
                        .any(|system| system == &lookup.system)
            };
            if section.patient_index.is_none() && wallets().any(unnamed) {
                return Err(refused(
                    "a `fhir_user_lookup` by a wallet's `identifier_claim` has a `system` \
                     its `identifier_systems` names for a country",
                ));
            }
        }
        lookups.insert(section.base.clone(), section.fhir_user_lookup.clone());
    }
    Ok(lookups)
}
