// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The console's routes. A path holds no challenge and no identifier, so
//! no request line, span or log line carries one.

use ferrohealth_session::paths::{CALLBACK, LOGIN, LOGOUT, SESSION};
use ferrohealth_session::routes::{callback, login, logout, watch};
use http::Method;
use laravel::routing::Router;

use crate::http::handlers::{
    apps, audit, auth, console, ended, errors, interaction, launches, manage, overview, people,
    picker, policy, preferences, registration, sessions, settings, trust,
};
use crate::http::middleware::signed_in::signed_in;
use crate::sign_in::{ConsolePages, EXPIRED, SIGN_IN, SIGNED_OUT};

/// The `web` routes.
///
/// They hold the pages of a challenge, the pages with none, the operator's
/// sign-in, the operator's pages behind a live session, and the fallback
/// that answers every other path with the not-found page.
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
    route.get(SIGNED_OUT, ended::signed_out);
    route.get("/stayed", ended::stayed);
    route.get("/error", ended::fault);
    route.put("/language", preferences::language);
    route.get(LOGIN, login::<ConsolePages>);
    route.get(CALLBACK, callback::<ConsolePages>);
    route.post(LOGOUT, logout::<ConsolePages>);
    route.on(&[Method::GET, Method::POST], SESSION, watch::<ConsolePages>);
    route.get(SIGN_IN, auth::sign_in);
    route.get(EXPIRED, auth::expired);
    route.middleware(signed_in).group(|route| {
        route.get("/", overview::show);
        route.get("/apps", apps::index);
        route.get("/apps/register", registration::page);
        route.post("/apps", registration::register);
        route.get("/apps/{client_id}", apps::show);
        route.post("/apps/{client_id}", registration::update);
        route.post("/apps/{client_id}/disable", apps::disable);
        route.post("/apps/{client_id}/enable", apps::enable);
        route.post("/apps/{client_id}/secret", apps::secret);
        route.post("/apps/{client_id}/delete", apps::delete);
        route.get("/audit", audit::index);
        route.get("/audit/{id}", audit::show);
        route.get("/launches", launches::index);
        route.get("/people", people::index);
        route.post("/people/person", people::person);
        route.post("/people/revoke", people::revoke);
        route.post("/people/withdraw", people::withdraw);
        route.post("/people/end-sessions", people::end_sessions);
        route.get("/sessions", sessions::index);
        route.get("/scopes", policy::index);
        route.get("/scopes/preview", policy::preview);
        route.get("/roles", policy::roles);
        route.get("/upstreams", trust::upstreams);
        route.get("/upstreams/{name}", trust::upstream);
        route.get("/keys", trust::index);
        route.get("/keys/set", trust::key_set);
        route.get("/keys/{kid}", trust::show);
        route.get("/settings", settings::index);
        route.get("/help", console::help);
        route.get("/profile", console::profile);
        route.get("/preferences", preferences::show);
        route.put("/preferences", preferences::update);
    });
    route.fallback(errors::not_found);
}
