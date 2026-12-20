// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The console's routes. A path holds no challenge and no identifier, so
//! no request line, span or log line carries one.

use laravel::routing::Router;

use crate::http::handlers::{ended, errors, interaction, manage, picker, preferences};

/// The `web` routes: the pages of a challenge, the pages with none, the
/// language switch, and the fallback that answers every other path with
/// the not-found page.
pub fn web(route: &mut Router) {
    route.get("/interaction", interaction::show);
    route.post("/interaction/login", interaction::login);
    route.post("/interaction/consent", interaction::consent);
    route.post("/interaction/logout", interaction::logout);
    route.post("/interaction/step-up", interaction::step_up);
    route.post("/interaction/disconnect", manage::disconnect);
    route.post("/interaction/forget", manage::forget);
    route.post("/interaction/done", manage::done);
    route.post("/interaction/patients", picker::patients);
    route.post("/interaction/encounters", picker::encounters);
    route.post("/interaction/reveal", picker::reveal);
    route.get("/signed-out", ended::signed_out);
    route.get("/stayed", ended::stayed);
    route.get("/error", ended::fault);
    route.put("/language", preferences::language);
    route.fallback(errors::not_found);
}
