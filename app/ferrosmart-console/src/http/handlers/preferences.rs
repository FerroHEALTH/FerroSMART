// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The language a person chooses on a page.

use laravel::prelude::*;

use crate::preferences::{Locale, Preferences};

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
