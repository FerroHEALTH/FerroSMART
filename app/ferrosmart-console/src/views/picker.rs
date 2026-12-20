// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The launch picker's view models: the patient, encounter and purpose a
//! consent needs before its decision (`docs/architecture.md` 13.34, The
//! patient, encounter and purpose).
//!
//! A patient is named by their name, birth date and sex. The patient
//! travels from step to step sealed to the challenge with the console's
//! key, and their identifier reaches the browser masked, in full only
//! sealed, so the page shows it only when the person asks and the console
//! logs that it did. No specification governs the shape: our own design.

use serde::de::DeserializeOwned;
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
}

impl Picker {
    /// The picker of `document`, or none when it needs nothing chosen.
    ///
    /// # Errors
    /// Fails when a patient cannot be sealed.
    pub fn new(
        challenge: &Challenge,
        document: &ConsentChallenge,
    ) -> laravel::Result<Option<Self>> {
        if document.needs.is_empty() {
            return Ok(None);
        }
        let needs = |need| document.needs.contains(&need);
        let chooses_purpose = needs(Need::Purpose);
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
            purpose: fixed_purpose(document).filter(|_| !chooses_purpose),
            search_by: document.search_by.clone(),
            recent,
            assigned,
        }))
    }

    /// The purpose of use a step names: the fixed one, else the listed one
    /// the person `chosen`.
    #[must_use]
    pub fn purpose_of(&self, chosen: Option<&str>) -> Option<String> {
        if self.purposes.is_empty() {
            return self.purpose.as_ref().map(|purpose| purpose.code.clone());
        }
        chosen
            .filter(|code| self.purposes.iter().any(|purpose| purpose.code == *code))
            .map(str::to_owned)
    }
}

/// The purpose of use a request kept, or the only one the server lists.
fn fixed_purpose(document: &ConsentChallenge) -> Option<PurposeOfUse> {
    match (&document.purpose, document.purposes.as_slice()) {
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
    }
}

/// Why a step asks again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Problem {
    /// FerroSMART refused the lookup.
    Refused,
    /// FerroSMART failed or could not be reached.
    Unavailable,
    /// The search came before the purpose of use.
    PurposeFirst,
    /// The search named nothing.
    EmptySearch,
    /// Continue came before a patient was chosen.
    ChoosePatient,
    /// Continue came before an encounter was chosen.
    ChooseEncounter,
}

/// A patients search as the page shows it again: what was searched for and
/// what it found.
#[derive(Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Searched {
    /// The name searched for.
    pub name: Option<String>,
    /// The identifier searched for.
    pub identifier: Option<String>,
    /// The patients found; none when the search did not run.
    pub found: Option<Vec<PatientShown>>,
}

impl std::fmt::Debug for Searched {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Searched(..)")
    }
}

/// Where the consent stands: the step the page draws and what the earlier
/// steps chose. The console answers each step's form with the next step,
/// so a browser that runs no script walks the same steps.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(
    tag = "name",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Step {
    /// The patient is chosen, by a search or from a list.
    Patient {
        /// The purpose of use chosen.
        purpose: Option<String>,
        /// The search made, with what it found.
        search: Option<Searched>,
        /// Why the step asks again.
        problem: Option<Problem>,
    },
    /// An encounter of the patient is chosen.
    Encounter {
        /// The patient chosen; none for the patient already in context.
        patient: Option<PatientShown>,
        /// The purpose of use chosen.
        purpose: Option<String>,
        /// The patient's encounters the person may see, the latest first.
        encounters: Vec<EncounterShown>,
        /// Why the step asks again.
        problem: Option<Problem>,
    },
    /// The decision, with what the earlier steps chose.
    Allow {
        /// The patient chosen.
        patient: Option<PatientShown>,
        /// The encounter chosen.
        encounter: Option<String>,
        /// The purpose of use chosen.
        purpose: Option<String>,
    },
}

/// A patient as the picker names them.
#[derive(Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PatientShown {
    /// The patient, sealed, which the next step posts.
    pub sealed: String,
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
    /// Fails when the patient or the identifier cannot be sealed.
    pub fn new(challenge: &Challenge, patient: &Patient) -> laravel::Result<Self> {
        let identifier = patient
            .identifier
            .as_deref()
            .map(|identifier| SealedIdentifier::new(challenge, identifier))
            .transpose()?;
        Ok(Self {
            sealed: seal(challenge, patient)?,
            name: patient.name.clone(),
            birth_date: patient.birth_date.clone(),
            sex: patient.gender.clone(),
            identifier,
            created: patient.time_created.clone(),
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

impl SealedIdentifier {
    /// `identifier`, found for `challenge`, masked and sealed.
    ///
    /// # Errors
    /// Fails when the console's key cannot encrypt.
    pub fn new(challenge: &Challenge, identifier: &str) -> laravel::Result<Self> {
        Ok(Self {
            last: last(identifier),
            sealed: seal(challenge, identifier)?,
        })
    }
}

/// What a seal holds: a value and the challenge it was sealed for.
#[derive(Serialize, Deserialize)]
struct Seal<T> {
    challenge: String,
    value: T,
}

/// `value`, sealed to `challenge` with the console's key (AES-256-GCM).
fn seal<T: Serialize + ?Sized>(challenge: &Challenge, value: &T) -> laravel::Result<String> {
    laravel::crypt::encrypt(Seal {
        challenge: challenge.as_str().to_owned(),
        value,
    })
}

/// The value `sealed` holds, when it was sealed for `challenge`: a patient
/// a step posts, or an identifier a reveal asks for.
#[must_use]
pub fn open<T: DeserializeOwned>(challenge: &Challenge, sealed: &str) -> Option<T> {
    // NOTE: our own design: a seal that does not open, or opens for another challenge,
    // is the absent value, which the caller answers as a choice refused.
    laravel::crypt::decrypt::<Seal<T>>(sealed)
        .ok()
        .filter(|seal| seal.challenge == challenge.as_str())
        .map(|seal| seal.value)
}

/// How many characters of an identifier stay visible.
const VISIBLE: usize = 3;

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
