// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The changes a person makes on the connected apps page
//! (`docs/architecture.md` 13.34, The management page): disconnect an app,
//! forget the recent patients, and end the visit.
//!
//! Each is passed on to FerroSMART, which commits it with its record. A
//! change goes back to the page with a notice; a refused one keeps the
//! challenge live.

use laravel::inertia::{self, props};
use laravel::prelude::*;

use crate::http::handlers::interaction::{Outcome, ended, failed};
use crate::http::middleware::handle_inertia_requests::NOTICE;
use crate::interaction::{Challenge, Interaction, InteractionError, Management};

/// The session key of the app whose disconnect the page asks to confirm.
pub const CONFIRMING: &str = "confirming";

/// An app to disconnect.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct DisconnectInput {
    /// The challenge the page was drawn for.
    #[validate(required.message("challenge"))]
    challenge: String,
    /// The app's client id.
    #[validate(required.message("app"))]
    client_id: String,
    /// Whether the person only asked to disconnect, from a page that runs no
    /// script: the page is drawn again with the confirmation open.
    #[serde(default)]
    ask: bool,
}

/// A change that names only its challenge.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct VisitInput {
    /// The challenge the page was drawn for.
    #[validate(required.message("challenge"))]
    challenge: String,
}

/// `POST /interaction/disconnect`: disconnects an app from the person.
///
/// An ask from a page that runs no script goes back to the page with the
/// confirmation open, drawn in place of the dialog.
///
/// # Errors
/// Fails validation when the input names no challenge or app.
pub async fn disconnect(
    interaction: Inject<Interaction>,
    Valid(input): Valid<DisconnectInput>,
) -> Outcome {
    if input.ask {
        let Some(challenge) = Challenge::parse(&input.challenge) else {
            return Outcome::Page(ended());
        };
        let again = format!("/interaction?challenge={}", challenge.as_str());
        return Outcome::Again(Redirect::to(again).with(CONFIRMING, input.client_id));
    }
    let change = Management::Disconnect(&input.client_id);
    changed(&interaction, &input.challenge, change, "disconnected").await
}

/// `POST /interaction/forget`: forgets the person's recent patients.
///
/// # Errors
/// Fails validation when the input names no challenge.
pub async fn forget(interaction: Inject<Interaction>, Valid(input): Valid<VisitInput>) -> Outcome {
    changed(
        &interaction,
        &input.challenge,
        Management::Forget,
        "forgotten",
    )
    .await
}

/// `POST /interaction/done`: ends the visit and draws the page that says
/// the person is done.
///
/// # Errors
/// Fails validation when the input names no challenge.
pub async fn done(interaction: Inject<Interaction>, Valid(input): Valid<VisitInput>) -> Outcome {
    let Some(challenge) = Challenge::parse(&input.challenge) else {
        return Outcome::Page(ended());
    };
    match interaction.manage(&challenge, Management::Done).await {
        Ok(()) | Err(InteractionError::Lapsed) => {
            Outcome::Page(inertia::render("Auth/ManageDone", props! {}))
        }
        Err(error) => Outcome::Page(failed(&error)),
    }
}

/// Passes `change` on the visit `posted` names, and goes back to its page
/// with `notice`, or with the refusal's notice.
async fn changed(
    interaction: &Interaction,
    posted: &str,
    change: Management<'_>,
    notice: &'static str,
) -> Outcome {
    let Some(challenge) = Challenge::parse(posted) else {
        return Outcome::Page(ended());
    };
    let again = format!("/interaction?challenge={}", challenge.as_str());
    match interaction.manage(&challenge, change).await {
        Ok(()) => Outcome::Again(Redirect::to(again).with(NOTICE, notice)),
        // NOTE: 13.34, The management page: an app that holds nothing of the person's is
        // a `403 access_denied`, and the challenge stays live.
        Err(InteractionError::Refused { error, .. }) => {
            let refused = if error == "access_denied" {
                "nothingHeld"
            } else {
                "changeRefused"
            };
            Outcome::Again(Redirect::to(again).with(NOTICE, refused))
        }
        Err(error) => Outcome::Page(failed(&error)),
    }
}
