// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The onward openEHR resources of `[[ferrosmart.resource]]`.
//!
//! A server that serves an openEHR API to a professional, such as a task
//! planning server, reads the CDR as that professional: the token exchange
//! takes their token for the server's base and issues one for a CDR the
//! base names here (RFC 8693 §2.1, `docs/architecture.md` §13.29). No
//! specification governs which targets a subject token may be exchanged
//! for: our own design.

use std::collections::BTreeMap;

use crate::config::error::Error;
use crate::config::{ResourceKind, ResourceSection};

/// Returns the onward resources of each openEHR base in `sections` that
/// names any: each another configured openEHR base, named once.
pub(super) fn onward_resources(
    sections: &[ResourceSection],
) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let refused = |rule| Error::Resource { rule };
    let mut onward = BTreeMap::new();
    for section in sections
        .iter()
        .filter(|section| !section.onward_resources.is_empty())
    {
        if section.kind != ResourceKind::Openehr {
            return Err(refused("`onward_resources` is for an openEHR base"));
        }
        for (at, target) in section.onward_resources.iter().enumerate() {
            let openehr = sections
                .iter()
                .any(|other| other.kind == ResourceKind::Openehr && &other.base == target);
            if !openehr {
                return Err(refused(
                    "an onward resource is a configured openEHR `ferrosmart.resource` base",
                ));
            }
            if target == &section.base {
                return Err(refused("an onward resource is another base"));
            }
            if section
                .onward_resources
                .iter()
                .take(at)
                .any(|seen| seen == target)
            {
                return Err(refused("an onward resource is named once"));
            }
        }
        onward.insert(section.base.clone(), section.onward_resources.clone());
    }
    Ok(onward)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TASK: &str = "https://task.example.org/openehr/v1";
    const CDR: &str = "https://cdr.example.org/openehr/v1";
    const FHIR: &str = "https://ehr.example.org/fhir";

    fn resource(base: &str, kind: ResourceKind, onward: &[&str]) -> ResourceSection {
        ResourceSection {
            base: base.to_owned(),
            kind,
            onward_resources: onward.iter().map(|base| (*base).to_owned()).collect(),
            ..ResourceSection::default()
        }
    }

    #[test]
    fn an_openehr_base_names_another_openehr_base_onward() {
        let onward = onward_resources(&[
            resource(TASK, ResourceKind::Openehr, &[CDR]),
            resource(CDR, ResourceKind::Openehr, &[]),
            resource(FHIR, ResourceKind::Fhir, &[]),
        ])
        .expect("resolves");
        assert_eq!(
            BTreeMap::from([(String::from(TASK), vec![String::from(CDR)])]),
            onward
        );
    }

    #[test]
    fn an_onward_resource_that_breaks_a_rule_is_refused() {
        for (name, sections) in [
            (
                "at a FHIR base",
                vec![
                    resource(FHIR, ResourceKind::Fhir, &[CDR]),
                    resource(CDR, ResourceKind::Openehr, &[]),
                ],
            ),
            (
                "to a FHIR base",
                vec![
                    resource(TASK, ResourceKind::Openehr, &[FHIR]),
                    resource(FHIR, ResourceKind::Fhir, &[]),
                ],
            ),
            (
                "to an unconfigured base",
                vec![resource(TASK, ResourceKind::Openehr, &[CDR])],
            ),
            (
                "to itself",
                vec![resource(TASK, ResourceKind::Openehr, &[TASK])],
            ),
            (
                "twice",
                vec![
                    resource(TASK, ResourceKind::Openehr, &[CDR, CDR]),
                    resource(CDR, ResourceKind::Openehr, &[]),
                ],
            ),
        ] {
            assert!(
                matches!(onward_resources(&sections), Err(Error::Resource { .. })),
                "{name}"
            );
        }
    }
}
