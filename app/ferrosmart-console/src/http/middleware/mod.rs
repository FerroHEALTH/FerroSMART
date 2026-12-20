// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The console's middleware.
//!
//! It sets the CSP with a nonce, `no-store`, no referrer and no framing on
//! every response, shares the Inertia props, answers a plain form post's
//! redirect with a `303`, and gates every operator page.

pub mod content_security_policy;
pub mod handle_inertia_requests;
pub mod privacy_headers;
pub mod see_other;
pub mod signed_in;
