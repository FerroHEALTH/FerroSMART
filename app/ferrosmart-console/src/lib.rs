// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The FerroSMART console: the pages a person meets during an
//! authorization, a Laravel for Rust app whose pages are Inertia React
//! pages over FerroSMART's interaction API (`docs/architecture.md` 13.34).
//!
//! The console keeps no record and no database. Every decision of an
//! authorization stays in FerroSMART: a page reads its challenge
//! ([`interaction`]) and posts the person's choice, and each page gets only
//! what a typed view model lets through ([`views`]).

pub mod config;
pub mod console;
pub mod healthcheck;
pub mod http;
pub mod interaction;
pub mod preferences;
pub mod routes;
pub mod testing;
pub mod views;
