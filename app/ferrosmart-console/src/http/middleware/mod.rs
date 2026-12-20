// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The console's middleware: the CSP with a nonce, `no-store`, no referrer
//! and no framing on every response, the shared Inertia props, and a `303`
//! for the redirect that answers a plain form post.

pub mod content_security_policy;
pub mod handle_inertia_requests;
pub mod privacy_headers;
pub mod see_other;
