// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The launch picker's view models: the patient, encounter and purpose a
//! consent needs before its decision (`docs/architecture.md` 13.34, The
//! patient, encounter and purpose).
//!
//! A patient is named by their name, birth date and sex. Their identifier
//! reaches the browser masked, and in full only sealed to the challenge
//! with the console's key, so the page shows it only when the person asks
//! and the console logs that it did. No specification governs the shape:
//! our own design.

use serde::{Deserialize, Serialize};

use crate::interaction::{
    Challenge, ConsentChallenge, Encounter, Need, Patient, PurposeOfUse, SearchBy,
};

/// What a consent needs chosen first, and what the picker offers for it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Picker {
    /// Whether a patient is chosen first.
    pub needs_patient: bool,
    /// Whether an encounter of the patient is chosen next.
    pub needs_encounter: bool,
    /// The purposes of use to choose from; empty when none is to be chosen.
    pub purposes: Vec<PurposeOfUse>,
    /// The purpose of use every search and the accept name, when it is
    /// fixed: the one the request kept, or the one the server lists.
    pub purpose: Option<PurposeOfUse>,
    /// What a search may name.
    pub search_by: Vec<SearchBy>,
    /// The patients the person chose lately.
    pub recent: Vec<PatientShown>,
    /// The patients assigned to the person.
    pub assigned: Vec<PatientShown>,
    /// Whether more patients are assigned to the person than those.
    pub assigned_more: bool,
    /// The patient already in context, whose encounter is still needed.
    pub patient: Option<String>,
}

impl Picker {
    /// The picker of `document`, or none when it needs nothing chosen.
    ///
    /// # Errors
    /// Fails when an identifier cannot be sealed.
    pub fn new(
        challenge: &Challenge,
        document: &ConsentChallenge,
    ) -> laravel::Result<Option<Self>> {
        if document.needs.is_empty() {
            return Ok(None);
        }
        let needs = |need| document.needs.contains(&need);
        let chooses_purpose = needs(Need::Purpose);
        let purpose = match (&document.purpose, document.purposes.as_slice()) {
            (Some(kept), listed) => Some(
                listed
                    .iter()
                    .find(|purpose| &purpose.code == kept)
                    .cloned()
                    .unwrap_or_else(|| PurposeOfUse {
                        code: kept.clone(),
                        display: kept.clone(),
                    }),
            ),
            (None, [only]) => Some(only.clone()),
            (None, _) => None,
        };
        let shown = |patients: &[Patient]| {
            patients
                .iter()
                .map(|patient| PatientShown::new(challenge, patient))
                .collect::<laravel::Result<Vec<_>>>()
        };
        let (recent, assigned) = match &document.patients {
            Some(shortcuts) => (shown(&shortcuts.recent)?, shown(&shortcuts.assigned)?),
            None => (Vec::new(), Vec::new()),
        };
        Ok(Some(Self {
            needs_patient: needs(Need::Patient),
            needs_encounter: needs(Need::Encounter),
            purposes: if chooses_purpose {
                document.purposes.clone()
            } else {
                Vec::new()
            },
            purpose: purpose.filter(|_| !chooses_purpose),
            search_by: document.search_by.clone(),
            recent,
            assigned,
            assigned_more: document
                .patients
                .as_ref()
                .is_some_and(|shortcuts| shortcuts.assigned_more),
            patient: document.patient.as_ref().map(|patient| patient.0.clone()),
        }))
    }
}

/// A patient as the picker names them.
#[derive(Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PatientShown {
    /// What the accept names.
    pub id: String,
    /// The patient's name.
    pub name: Option<String>,
    /// The patient's birth date.
    pub birth_date: Option<String>,
    /// The patient's administrative gender (FHIR `AdministrativeGender`).
    pub sex: Option<String>,
    /// The patient's identifier, masked.
    pub identifier: Option<SealedIdentifier>,
    /// When the patient's EHR was created, at an openEHR server.
    pub created: Option<String>,
    /// Whether the server says the record is not in active use.
    pub inactive: bool,
    /// Whether the record was merged into another, so it is no choice.
    pub merged: bool,
    /// The record to choose in place of a merged one; none when the person
    /// may not see it.
    pub merged_into: Option<Box<PatientShown>>,
}

impl std::fmt::Debug for PatientShown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PatientShown(..)")
    }
}

impl PatientShown {
    /// The patient `patient` as the picker of `challenge` names them.
    ///
    /// # Errors
    /// Fails when the identifier cannot be sealed.
    pub fn new(challenge: &Challenge, patient: &Patient) -> laravel::Result<Self> {
        let identifier = patient
            .identifier
            .as_deref()
            .map(|identifier| SealedIdentifier::new(challenge, identifier))
            .transpose()?;
        Ok(Self {
            id: patient.id.clone(),
            name: patient.name.clone(),
            birth_date: patient.birth_date.clone(),
            sex: patient.gender.clone(),
            identifier,
            created: patient.time_created.clone(),
            inactive: patient.active == Some(false),
            merged: patient.merged == Some(true),
            merged_into: patient
                .merged_into
                .as_deref()
                .map(|into| Self::new(challenge, into).map(Box::new))
                .transpose()?,
        })
    }
}

/// An identifier as the browser holds it: masked, and sealed with the
/// console's key to the challenge it was found for.
#[derive(Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SealedIdentifier {
    /// Its last characters, which the browser draws after the mask; empty
    /// for a short identifier.
    pub last: String,
    /// The identifier and its challenge, encrypted (AES-256-GCM).
    pub sealed: String,
}

impl std::fmt::Debug for SealedIdentifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SealedIdentifier(..)")
    }
}

/// What a sealed identifier holds.
#[derive(Serialize, Deserialize)]
struct Seal {
    challenge: String,
    identifier: String,
}

/// How many characters of an identifier stay visible.
const VISIBLE: usize = 3;

impl SealedIdentifier {
    /// `identifier`, found for `challenge`, masked and sealed.
    ///
    /// # Errors
    /// Fails when the console's key cannot encrypt.
    pub fn new(challenge: &Challenge, identifier: &str) -> laravel::Result<Self> {
        let sealed = laravel::crypt::encrypt(Seal {
            challenge: challenge.as_str().to_owned(),
            identifier: identifier.to_owned(),
        })?;
        Ok(Self {
            last: last(identifier),
            sealed,
        })
    }

    /// The identifier `sealed` holds, when it was sealed for `challenge`.
    #[must_use]
    pub fn open(challenge: &Challenge, sealed: &str) -> Option<String> {
        // NOTE: our own design: a seal that does not open, or opens for another
        // challenge, is the absent identifier, answered with the reveal refused.
        laravel::crypt::decrypt::<Seal>(sealed)
            .ok()
            .filter(|seal| seal.challenge == challenge.as_str())
            .map(|seal| seal.identifier)
    }
}

/// The last characters of `identifier` that stay visible.
fn last(identifier: &str) -> String {
    let chars: Vec<char> = identifier.chars().collect();
    // NOTE: our own design: a short identifier is masked whole, so the mask never shows
    // most of it.
    if chars.len() <= VISIBLE * 2 {
        return String::new();
    }
    chars
        .iter()
        .skip(chars.len().saturating_sub(VISIBLE))
        .collect()
}

/// An encounter as the picker names it.
#[derive(Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EncounterShown {
    /// What the accept names.
    pub id: String,
    /// The kind of encounter, in words.
    pub kind: String,
    /// When it started.
    pub start: Option<String>,
    /// Its status.
    pub status: Option<String>,
}

impl std::fmt::Debug for EncounterShown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncounterShown(..)")
    }
}

impl From<Encounter> for EncounterShown {
    fn from(encounter: Encounter) -> Self {
        Self {
            id: encounter.id,
            kind: encounter.kind,
            start: encounter.start,
            status: encounter.status,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_identifier_shows_its_last_three_characters() {
        assert_eq!(last("400-118-77"), "-77");
    }

    #[test]
    fn a_short_identifier_is_masked_whole() {
        assert_eq!(last("4001"), "");
    }
}
