// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The FerroSMART console: the pages a person meets during an
//! authorization, and the operator's console behind a sign-in at
//! FerroSMART, a Laravel for Rust app whose pages are Inertia React pages
//! over FerroSMART's interaction API (`docs/architecture.md` 13.34) and
//! admin API (13.27).
//!
//! The console keeps no record and no database. Every decision of an
//! authorization stays in FerroSMART: a page reads its challenge
//! ([`interaction`]) and posts the person's choice. An operator's page reads
//! the admin API with the operator's own token ([`admin`]), which the
//! session keeps in this process ([`sign_in`]). Each page gets only what a
//! typed view model lets through ([`views`]).

pub mod about;
pub mod admin;
pub mod caller;
pub mod config;
pub mod console;
pub mod healthcheck;
pub mod http;
pub mod interaction;
pub mod log;
pub mod preferences;
pub mod reason;
pub mod routes;
pub mod sign_in;
pub mod testing;
pub mod views;
