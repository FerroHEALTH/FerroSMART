// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The launch picker's lookups (`docs/architecture.md` 13.34, The patient,
//! encounter and purpose): a patients search, a patient's encounters and
//! the reveal of a masked identifier.
//!
//! Each answers the consent page's script with JSON and leaves the page
//! where it is. The challenge, the search and the patient travel in the
//! request body, never in a path or a query, so neither a request span, a
//! log line nor the browser's history holds them. FerroSMART runs every
//! search as the person and records it. No specification governs the
//! lookups: our own design.

use http::StatusCode;
use laravel::prelude::*;
use serde::Serialize;

use crate::admin::AdminError;
use crate::interaction::{Challenge, Interaction, InteractionError, REASON_REQUIRED, Search};
use crate::reason::Reason;
use crate::views::picker::{EncounterShown, PatientShown, SealedIdentifier};

/// A patients search.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct PatientsInput {
    /// The challenge the page was drawn for.
    #[validate(required.message("challenge"))]
    challenge: String,
    /// The name searched for.
    name: Option<String>,
    /// The identifier searched for.
    identifier: Option<String>,
    /// The purpose of use's code.
    purpose: Option<String>,
    /// Why the person opens the record, once its server asked them.
    reason: Option<Reason>,
}

/// The encounters of a patient.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct EncountersInput {
    /// The challenge the page was drawn for.
    #[validate(required.message("challenge"))]
    challenge: String,
    /// The patient whose encounters are listed.
    #[validate(required.message("patient"))]
    patient: String,
}

/// A masked identifier to show.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct RevealInput {
    /// The challenge the page was drawn for.
    #[validate(required.message("challenge"))]
    challenge: String,
    /// The identifier as the page holds it, sealed.
    #[validate(required.message("identifier"))]
    sealed: String,
}

/// The patients a search found.
#[derive(Debug, Serialize)]
pub struct Patients {
    /// The patients, as the picker names them.
    patients: Vec<PatientShown>,
    /// Whether the search has more than these.
    more: bool,
}

/// The encounters of a patient.
#[derive(Debug, Serialize)]
pub struct Encounters {
    /// The encounters, the latest start first.
    encounters: Vec<EncounterShown>,
    /// Whether the patient has older ones.
    more: bool,
}

/// A revealed identifier.
#[derive(Serialize)]
pub struct Revealed {
    /// The identifier.
    value: String,
}

impl std::fmt::Debug for Revealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Revealed(..)")
    }
}

/// Why a lookup has no answer, as the page's script reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Unanswered {
    /// FerroSMART refused the lookup, the challenge left live.
    Refused,
    /// The server that keeps the record refuses the person this patient.
    Denied,
    /// The server that keeps the record asks why the person opens it.
    Reason,
    /// The person looked up too many numbers that opened nothing.
    Limited,
    /// The challenge is unknown, expired or used.
    Ended,
    /// FerroSMART failed or could not be reached.
    Unavailable,
}

/// A lookup's answer: what it found, or why it found nothing.
#[derive(Debug)]
pub enum Lookup<T> {
    /// What the lookup found.
    Found(T),
    /// Why it found nothing.
    Unanswered(Unanswered),
}

#[derive(Serialize)]
struct Problem {
    error: Unanswered,
}

impl IntoResponse for Unanswered {
    fn into_response(self) -> Response {
        let status = match self {
            Self::Refused => StatusCode::BAD_REQUEST,
            Self::Denied | Self::Reason => StatusCode::FORBIDDEN,
            Self::Limited => StatusCode::TOO_MANY_REQUESTS,
            Self::Ended => StatusCode::NOT_FOUND,
            Self::Unavailable => StatusCode::BAD_GATEWAY,
        };
        (status, Json(Problem { error: self })).into_response()
    }
}

impl<T: Serialize> IntoResponse for Lookup<T> {
    fn into_response(self) -> Response {
        match self {
            Self::Found(found) => Json(found).into_response(),
            Self::Unanswered(why) => why.into_response(),
        }
    }
}

impl<T> From<InteractionError> for Lookup<T> {
    fn from(error: InteractionError) -> Self {
        match error {
            InteractionError::Refused { status, .. } if status == StatusCode::TOO_MANY_REQUESTS => {
                Self::Unanswered(Unanswered::Limited)
            }
            InteractionError::Refused { error, .. } if error == REASON_REQUIRED => {
                Self::Unanswered(Unanswered::Reason)
            }
            InteractionError::Refused { status, .. } if status == StatusCode::FORBIDDEN => {
                Self::Unanswered(Unanswered::Denied)
            }
            InteractionError::Refused { .. } => Self::Unanswered(Unanswered::Refused),
            InteractionError::Lapsed => Self::Unanswered(Unanswered::Ended),
            error => {
                tracing::warn!(error = %error, "a lookup at FerroSMART's interaction API failed");
                Self::Unanswered(Unanswered::Unavailable)
            }
        }
    }
}

/// A change the operator asked of the admin API that FerroSMART refused or
/// could not make: `refused` for its `400` or `404`, which name what was
/// asked, and `unavailable` for any other failure. The log line names no
/// part of FerroSMART's answer.
impl<T> From<AdminError> for Lookup<T> {
    fn from(error: AdminError) -> Self {
        match error {
            AdminError::Refused { status }
                if status == StatusCode::BAD_REQUEST || status == StatusCode::NOT_FOUND =>
            {
                Self::Unanswered(Unanswered::Refused)
            }
            error => {
                tracing::warn!(kind = error.kind(), status = %error.status(), "a change at FerroSMART's admin API failed");
                Self::Unanswered(Unanswered::Unavailable)
            }
        }
    }
}

/// `POST /interaction/patients`: the patients the person may see that the
/// search finds.
///
/// # Errors
/// Fails validation when the input names no challenge, and when a found
/// identifier cannot be sealed.
pub async fn patients(
    interaction: Inject<Interaction>,
    Valid(input): Valid<PatientsInput>,
) -> laravel::Result<Lookup<Patients>> {
    let Some(challenge) = Challenge::parse(&input.challenge) else {
        return Ok(Lookup::Unanswered(Unanswered::Ended));
    };
    let search = Search {
        name: input.name.as_deref(),
        identifier: input.identifier.as_deref(),
        purpose: input.purpose.as_deref(),
        reason: input.reason.as_ref(),
    };
    let found = match interaction.patients(&challenge, search).await {
        Ok(found) => found,
        Err(error) => return Ok(error.into()),
    };
    let patients = found
        .patients
        .iter()
        .map(|patient| PatientShown::new(&challenge, patient))
        .collect::<laravel::Result<_>>()?;
    Ok(Lookup::Found(Patients {
        patients,
        more: found.more,
    }))
}

/// `POST /interaction/encounters`: the encounters of the chosen patient the
/// person may see.
///
/// # Errors
/// Fails validation when the input names no challenge or patient.
pub async fn encounters(
    interaction: Inject<Interaction>,
    Valid(input): Valid<EncountersInput>,
) -> Lookup<Encounters> {
    let Some(challenge) = Challenge::parse(&input.challenge) else {
        return Lookup::Unanswered(Unanswered::Ended);
    };
    match interaction.encounters(&challenge, &input.patient).await {
        Ok(found) => Lookup::Found(Encounters {
            encounters: found
                .encounters
                .into_iter()
                .map(EncounterShown::from)
                .collect(),
            more: found.more,
        }),
        Err(error) => error.into(),
    }
}

/// `POST /interaction/reveal`: the identifier a sealed one holds, for the
/// challenge it was found for. The log line records the reveal and names
/// no patient.
///
/// # Errors
/// Fails validation when the input names no challenge or identifier.
pub async fn reveal(Valid(input): Valid<RevealInput>) -> Lookup<Revealed> {
    let opened = Challenge::parse(&input.challenge)
        .and_then(|challenge| SealedIdentifier::open(&challenge, &input.sealed));
    match opened {
        Some(value) => {
            tracing::info!(
                target: "ferrosmart_console::audit",
                "a patient's identifier was revealed on the launch picker"
            );
            Lookup::Found(Revealed { value })
        }
        None => Lookup::Unanswered(Unanswered::Refused),
    }
}
