// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A client's assertion, signed: the `private_key_jwt` of a token request.
//!
//! A system sends it to the token endpoint (RFC 7523 §2.2; SMART App Launch
//! 2.2.0, Client Authentication: Asymmetric). FerroSMART signs its own with it
//! ([`crate::backend`]), and `ferrosmart client assertion` signs one with a
//! key file, for a person at a shell who has no JOSE library.

use std::path::Path;

use ferrohealth_smart::client::assertion::{AssertionError, AssertionKey};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Serialize;

/// The longest a client assertion lives, in seconds: SMART App Launch 2.2.0,
/// Client Authentication: Asymmetric, has `exp` "no more than five minutes in
/// the future".
pub const LONGEST_SECONDS: u16 = 300;

/// Why no assertion was signed. No message names the key's content.
#[derive(Debug, thiserror::Error)]
pub enum SignError {
    /// The key file cannot be read.
    #[error("the key file cannot be read")]
    Read(#[source] std::io::Error),
    /// The key cannot sign, or the assertion could not be signed.
    #[error("the assertion could not be signed")]
    Sign(#[source] AssertionError),
}

/// What an assertion says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statement<'a> {
    /// The client it is of, its `iss` and `sub`.
    pub client_id: &'a str,
    /// The authorization server it is for, its `aud`: the token endpoint, or
    /// the issuer (RFC 10070 §4).
    pub audience: &'a str,
    /// How long it lives, in seconds.
    pub seconds: u16,
}

/// The claims of a client assertion (RFC 7523 §3).
#[derive(Debug, Serialize)]
struct Claims<'a> {
    /// The client.
    iss: &'a str,
    /// The client.
    sub: &'a str,
    /// The authorization server.
    aud: &'a str,
    /// The expiry.
    exp: i64,
    /// The issue time.
    iat: i64,
    /// The assertion's id.
    jti: &'a str,
}

/// Returns the assertion `statement` makes, signed now by `key` under a `jti`
/// of its own.
///
/// # Errors
/// Returns [`AssertionError::Random`] when no `jti` could be drawn, and
/// [`AssertionError::Sign`] when the signature failed.
pub fn sign(key: &AssertionKey, statement: &Statement<'_>) -> Result<String, AssertionError> {
    let jti = crate::authorize::random().map_err(|_unspecified| AssertionError::Random)?;
    let now = jiff::Timestamp::now().as_second();
    let claims = Claims {
        iss: statement.client_id,
        sub: statement.client_id,
        aud: statement.audience,
        exp: now.saturating_add(i64::from(statement.seconds)),
        iat: now,
        jti: &jti,
    };
    // NOTE: SMART App Launch 2.2.0, Client Authentication: Asymmetric, the
    // assertion's header names `typ` `JWT` and the `kid` of the signing key.
    key.sign("JWT", &claims)
}

/// Returns the assertion `statement` makes, signed by the private key in the
/// PEM file `key`, whose public half the client registered under `kid`, or
/// under its RFC 7638 thumbprint when there is none.
///
/// # Errors
/// Returns [`SignError::Read`] for a file that cannot be read, and
/// [`SignError::Sign`] for one that holds no key that signs an assertion.
pub fn sign_with_file(
    key: &Path,
    kid: Option<String>,
    statement: &Statement<'_>,
) -> Result<String, SignError> {
    let pem = std::fs::read_to_string(key).map_err(SignError::Read)?;
    let pem = SecretString::from(pem);
    let key = AssertionKey::from_pem(pem.expose_secret().as_bytes(), None, kid)
        .map_err(SignError::Sign)?;
    sign(&key, statement).map_err(SignError::Sign)
}

#[cfg(test)]
mod tests {
    use super::{SignError, Statement, sign_with_file};

    /// What the cases sign.
    const STATEMENT: Statement<'_> = Statement {
        client_id: "first-system",
        audience: "https://smart.example.org/token",
        seconds: 300,
    };

    #[test]
    fn a_file_that_holds_no_key_is_refused_and_never_quoted() {
        let dir = tempfile::tempdir().expect("a directory");
        let path = dir.path().join("key.pem");
        assert!(matches!(
            sign_with_file(&path, None, &STATEMENT),
            Err(SignError::Read(_))
        ));
        std::fs::write(&path, "synthetic text that is no key").expect("written");
        let refused = sign_with_file(&path, None, &STATEMENT).expect_err("refused");
        let told = ferrohealth_server::run::chain(&refused);
        assert!(!told.contains("synthetic text"), "{told}");
    }
}
