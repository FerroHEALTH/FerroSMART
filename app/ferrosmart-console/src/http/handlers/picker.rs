// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The launch picker's steps and the reveal of a masked identifier.
//!
//! The steps are the patient, the encounter and the purpose a consent
//! needs before its decision (`docs/architecture.md` 13.34, The patient,
//! encounter and purpose).
//!
//! Each step is a form the console answers with the consent page at the
//! next step, so a browser that runs no script walks the same steps. The
//! form posts to the page's own address, so the address bar holds the
//! challenge alone, and the search and the chosen patient travel in the
//! request body, the patient sealed to the challenge. FerroSMART runs
//! every search as the person and records it. No specification governs
//! the steps: our own design.

use http::StatusCode;
use laravel::inertia::{self, Page, props};
use laravel::prelude::*;
use serde::Serialize;

use crate::http::handlers::interaction::{ended, failed, language, page};
use crate::http::middleware::content_security_policy::ImageSource;
use crate::interaction::{
    Challenge, ConsentChallenge, Document, Interaction, InteractionError, Patient, Search,
};
use crate::preferences::Locale;
use crate::views::ConsentPage;
use crate::views::picker::{self, EncounterShown, PatientShown, Picker, Problem, Searched, Step};

/// A step's form, posted to the consent page's own address.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct StepInput {
    /// The challenge the page was drawn for.
    #[validate(required.message("challenge"))]
    challenge: String,
    /// The button the person pressed.
    #[validate(required.message("step"))]
    step: Posted,
    /// The name searched for.
    name: Option<String>,
    /// The identifier searched for.
    identifier: Option<String>,
    /// The purpose of use's code.
    purpose: Option<String>,
    /// The patient chosen, sealed.
    patient: Option<String>,
    /// The encounter chosen.
    encounter: Option<String>,
}

/// The button a step's form was posted with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, Enum)]
#[serde(rename_all = "camelCase")]
pub enum Posted {
    /// Search for patients.
    Search,
    /// Go on with the chosen patient.
    Patient,
    /// Go on with the chosen encounter.
    Encounter,
    /// Go on without an encounter.
    NoEncounter,
}

/// `POST /interaction`: answers a step's form with the consent page at the
/// next step, or with the page the challenge now needs.
///
/// # Errors
/// Fails validation when the input names no challenge or step, and when a
/// patient cannot be sealed.
pub async fn step(interaction: Inject<Interaction>, request: Request) -> laravel::Result<Page> {
    let input: StepInput = request.validate().await?;
    let Some(challenge) = Challenge::parse(&input.challenge) else {
        return Ok(ended());
    };
    match interaction.challenge(&challenge).await {
        Ok(Document::Consent(document)) => {
            consent(&interaction, &challenge, *document, Some(&input), &request).await
        }
        Ok(document) => page(&interaction, &challenge, document, &request).await,
        Err(error) => Ok(failed(&error)),
    }
}

/// The consent page of `document`: at its first step, or at the step
/// `posted` leads to. A request's `ui_locales` picks the language when the
/// person chose none (OpenID Connect Core 1.0 §3.1.2.1).
///
/// # Errors
/// Fails when a patient cannot be sealed.
pub(crate) async fn consent(
    interaction: &Interaction,
    challenge: &Challenge,
    document: ConsentChallenge,
    posted: Option<&StepInput>,
    request: &Request,
) -> laravel::Result<Page> {
    let asked = Locale::parse(&document.locale);
    let context = document.patient.as_ref().map(|patient| patient.0.clone());
    let consent = ConsentPage::new(challenge, document, request.extension::<ImageSource>())?;
    let steps = Steps {
        interaction,
        challenge,
    };
    let step = match (consent.picker.as_ref(), posted) {
        (None, _) => Ok(Step::Allow {
            patient: None,
            encounter: None,
            purpose: None,
        }),
        (Some(picker), None) => steps.first(picker, context.as_deref()).await,
        (Some(picker), Some(input)) => steps.next(picker, context.as_deref(), input).await,
    };
    let step = match step {
        Ok(step) => step,
        Err(Stop::Ended) => return Ok(ended()),
        Err(Stop::Failed(error)) => return Err(error),
    };
    let locale = language(request, asked);
    Ok(inertia::render(
        "Auth/Consent",
        props! { consent => consent, step => step, locale => locale },
    ))
}

/// Why a step draws no consent page.
enum Stop {
    /// The challenge ended.
    Ended,
    /// A patient could not be sealed.
    Failed(laravel::Error),
}

impl From<laravel::Error> for Stop {
    fn from(error: laravel::Error) -> Self {
        Self::Failed(error)
    }
}

/// The steps of one challenge's picker.
struct Steps<'a> {
    interaction: &'a Interaction,
    challenge: &'a Challenge,
}

impl Steps<'_> {
    /// The step the picker starts from: the patient, else the encounter of
    /// the patient already in context, else the decision.
    async fn first(&self, picker: &Picker, context: Option<&str>) -> Result<Step, Stop> {
        if picker.needs_patient {
            return Ok(Step::Patient {
                purpose: picker.purpose_of(None),
                search: None,
                problem: None,
            });
        }
        match context.filter(|_| picker.needs_encounter) {
            Some(context) => self.encounters(None, context, None, None).await,
            None => Ok(Step::Allow {
                patient: None,
                encounter: None,
                purpose: None,
            }),
        }
    }

    /// The step `input` leads to.
    async fn next(
        &self,
        picker: &Picker,
        context: Option<&str>,
        input: &StepInput,
    ) -> Result<Step, Stop> {
        if input.step == Posted::Search {
            return self.search(picker, input).await;
        }
        let purpose = picker.purpose_of(input.purpose.as_deref());
        let choosing = |problem| Step::Patient {
            purpose: purpose.clone(),
            search: None,
            problem: Some(problem),
        };
        let chosen = input
            .patient
            .as_deref()
            .and_then(|sealed| picker::open::<Patient>(self.challenge, sealed));
        // NOTE: 13.34, The patient, encounter and purpose: an accept names a patient and a
        // purpose of use only when the request asks the person to choose a patient.
        let (patient, id, purpose) = match (picker.needs_patient, chosen) {
            (false, _) => (None, context.map(str::to_owned), None),
            (true, None) => return Ok(choosing(Problem::ChoosePatient)),
            (true, Some(_)) if purpose.is_none() => return Ok(choosing(Problem::PurposeFirst)),
            (true, Some(patient)) => (
                Some(PatientShown::new(self.challenge, &patient)?),
                Some(patient.id),
                purpose.clone(),
            ),
        };
        let encounter = input
            .encounter
            .clone()
            .filter(|encounter| !encounter.is_empty());
        let asks_encounter = picker.needs_encounter;
        match (input.step, id) {
            (Posted::Patient, Some(id)) if asks_encounter => {
                self.encounters(patient, &id, purpose, None).await
            }
            (Posted::Encounter, Some(id)) if asks_encounter && encounter.is_none() => {
                self.encounters(patient, &id, purpose, Some(Problem::ChooseEncounter))
                    .await
            }
            (posted, _) => Ok(Step::Allow {
                patient,
                encounter: encounter.filter(|_| posted == Posted::Encounter),
                purpose,
            }),
        }
    }

    /// The patient step with the patients `input`'s search finds.
    async fn search(&self, picker: &Picker, input: &StepInput) -> Result<Step, Stop> {
        let purpose = picker.purpose_of(input.purpose.as_deref());
        let term = |value: Option<&str>| {
            value
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        };
        let name = term(input.name.as_deref());
        let identifier = term(input.identifier.as_deref());
        let unasked = if !picker.purposes.is_empty() && purpose.is_none() {
            Some(Problem::PurposeFirst)
        } else if name.is_none() && identifier.is_none() {
            Some(Problem::EmptySearch)
        } else {
            None
        };
        let asked = Search {
            name: name.as_deref(),
            identifier: identifier.as_deref(),
            purpose: purpose.as_deref(),
        };
        let (found, problem) = match unasked {
            Some(problem) => (None, Some(problem)),
            None => match self.interaction.patients(self.challenge, asked).await {
                Ok(found) => {
                    let shown = found
                        .iter()
                        .map(|patient| PatientShown::new(self.challenge, patient))
                        .collect::<laravel::Result<Vec<_>>>()?;
                    (Some(shown), None)
                }
                Err(error) => (None, Some(problem(error)?)),
            },
        };
        Ok(Step::Patient {
            purpose,
            search: Some(Searched {
                name,
                identifier,
                found,
            }),
            problem,
        })
    }

    /// The encounter step for the patient `id`, with the encounters the
    /// person may see.
    async fn encounters(
        &self,
        patient: Option<PatientShown>,
        id: &str,
        purpose: Option<String>,
        asked: Option<Problem>,
    ) -> Result<Step, Stop> {
        let (encounters, problem) = match self.interaction.encounters(self.challenge, id).await {
            Ok(found) => (found.into_iter().map(EncounterShown::from).collect(), asked),
            Err(error) => (Vec::new(), Some(problem(error)?)),
        };
        Ok(Step::Encounter {
            patient,
            purpose,
            encounters,
            problem,
        })
    }
}

/// The problem a failed lookup shows, or the ended page for a challenge
/// that is gone. The log line names the failure's kind and status alone.
fn problem(error: InteractionError) -> Result<Problem, Stop> {
    match error {
        InteractionError::Refused { .. } => Ok(Problem::Refused),
        InteractionError::Lapsed => Err(Stop::Ended),
        error => {
            tracing::warn!(error = %error, "a lookup at FerroSMART's interaction API failed");
            Ok(Problem::Unavailable)
        }
    }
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

/// A reveal's answer: the identifier, or the reveal refused.
#[derive(Debug)]
pub enum Reveal {
    /// The identifier the seal holds.
    Shown(Revealed),
    /// The seal does not open for the challenge.
    Refused,
}

#[derive(Serialize)]
struct Refusal {
    error: &'static str,
}

impl IntoResponse for Reveal {
    fn into_response(self) -> Response {
        match self {
            Self::Shown(revealed) => Json(revealed).into_response(),
            Self::Refused => {
                (StatusCode::BAD_REQUEST, Json(Refusal { error: "refused" })).into_response()
            }
        }
    }
}

/// `POST /interaction/reveal`: the identifier a sealed one holds, for the
/// challenge it was found for, as JSON for the page's script. The log line
/// records the reveal and names no patient.
///
/// # Errors
/// Fails validation when the input names no challenge or identifier.
pub async fn reveal(Valid(input): Valid<RevealInput>) -> Reveal {
    let opened = Challenge::parse(&input.challenge)
        .and_then(|challenge| picker::open::<String>(&challenge, &input.sealed));
    match opened {
        Some(value) => {
            tracing::info!(
                target: "ferrosmart_console::audit",
                "a patient's identifier was revealed on the launch picker"
            );
            Reveal::Shown(Revealed { value })
        }
        None => Reveal::Refused,
    }
}
