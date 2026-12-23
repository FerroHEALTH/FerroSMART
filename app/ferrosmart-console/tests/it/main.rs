// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The console's integration suite: each page of a challenge and each
//! decision over a `wiremock` FerroSMART, and the privacy guarantees every
//! answer keeps.
//!
//! The modules carry `#[cfg(test)]`, which an integration test always has, so
//! the test-scoped relaxations of `clippy.toml` reach their helpers too.

#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod apps;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod audit;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod challenge;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod consent;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod decision;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod launches;
#[cfg(test)]
mod log;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod manage;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod operator;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod people;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod picker;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod plain;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod policy;
#[cfg(test)]
mod privacy;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod registration;
#[cfg(test)]
mod served;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod sessions;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod settings;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod step_up;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod support;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod trust;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "the stub FerroSMART answers JSON documents written inline, a test's wire seam"
)]
mod wallet;
