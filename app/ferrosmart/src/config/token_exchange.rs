// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `[ferrosmart.token_exchange]`: what a client may ask of the exchange of
//! a person's own token beyond the reads (`docs/architecture.md` §13.29).
//!
//! No specification governs the setting: our own design over RFC 8693 §2.1,
//! which leaves the scope of the issued token to the server.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::config::error::Error;

/// `[ferrosmart.token_exchange]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct TokenExchangeSection {
    /// The `client_id` of each server that may ask for the write a person's
    /// consent needs in the CDR, `composition-*.cru`; empty for none.
    pub consent_writers: Vec<String>,
}

/// Returns the clients of `section` that may ask for the write a person's
/// consent needs, each named once.
pub(super) fn consent_writers(section: &TokenExchangeSection) -> Result<BTreeSet<String>, Error> {
    let refused = |rule| Error::TokenExchange { rule };
    let mut writers = BTreeSet::new();
    for client_id in &section.consent_writers {
        if client_id.is_empty() || client_id.trim() != client_id {
            return Err(refused(
                "a consent writer is empty or has a space around its client_id",
            ));
        }
        if !writers.insert(client_id.clone()) {
            return Err(refused("a consent writer is named twice"));
        }
    }
    Ok(writers)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(clients: &[&str]) -> TokenExchangeSection {
        TokenExchangeSection {
            consent_writers: clients.iter().map(|client| (*client).to_owned()).collect(),
        }
    }

    #[test]
    fn no_client_writes_by_default() {
        let writers = consent_writers(&TokenExchangeSection::default()).expect("resolves");
        assert!(writers.is_empty());
    }

    #[test]
    fn an_empty_a_padded_or_a_repeated_client_is_refused() {
        for clients in [&[""][..], &[" "], &["bridge "], &["bridge", "bridge"]] {
            assert!(
                matches!(
                    consent_writers(&section(clients)),
                    Err(Error::TokenExchange { .. })
                ),
                "{clients:?}"
            );
        }
    }
}
