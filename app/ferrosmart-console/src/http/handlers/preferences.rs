// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The language a person chooses on a page, and the operator's Preferences
//! page, which keeps every display choice in the same cookie.

use laravel::inertia::{self, props};
use laravel::prelude::*;

use crate::preferences::{DateFormat, Density, Locale, Preferences, TimeZoneName};

/// The language a person chose on a page.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
pub struct LanguageInput {
    /// One of the languages the console ships.
    #[validate(required.message("language"))]
    locale: Locale,
}

/// `PUT /language`: keeps the chosen language and goes back.
///
/// # Errors
/// Fails validation when the language is not one the console ships, and
/// with a `500` when the choices do not encode.
pub async fn language(request: Request) -> laravel::Result<Redirect> {
    let input: LanguageInput = request.validate().await?;
    let chosen = Preferences {
        language: Some(input.locale),
        ..Preferences::of(&request)
    };
    Ok(Redirect::back().with_cookie(chosen.cookie()?))
}

/// Everything the Preferences page saves.
#[laravel::input]
#[validate(anyone)]
#[derive(Debug)]
#[serde(rename_all = "camelCase")]
pub struct PreferencesInput {
    /// One of the languages the console ships.
    #[validate(required.message("language"))]
    language: Locale,
    /// How dense lists are drawn.
    #[validate(required.message("density"))]
    density: Density,
    /// How dates are written.
    #[validate(required.message("dateFormat"))]
    date_format: DateFormat,
    /// A time zone of the IANA database, else the site's.
    time_zone: Option<TimeZoneName>,
    /// Whether single keys act as shortcuts.
    #[validate(required.message("singleKeyShortcuts"))]
    single_key_shortcuts: bool,
}

/// `GET /preferences`: the operator's choices, which every page shares.
pub async fn show() -> Response {
    inertia::render("Preferences", props! {}).into_response()
}

/// `PUT /preferences`: keeps the operator's choices in their cookie and
/// goes back.
///
/// # Errors
/// Fails validation for a choice the console does not offer, and with a
/// `500` when the choices do not encode.
pub async fn update(request: Request) -> laravel::Result<Response> {
    let input: PreferencesInput = request.validate().await?;
    let chosen = Preferences {
        language: Some(input.language),
        density: input.density,
        date_format: input.date_format,
        time_zone: input.time_zone,
        single_key_shortcuts: input.single_key_shortcuts,
    };
    Ok(Redirect::back()
        .status(303)
        .with_cookie(chosen.cookie()?)
        .into_response())
}
