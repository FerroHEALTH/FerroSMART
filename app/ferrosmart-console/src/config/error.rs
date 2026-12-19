// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! Why the console's file, or the start that reads it, is refused.

/// A refusal of the console's file or of its start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The loader refused the file or an override.
    #[error("the configuration could not be read: {0}")]
    Load(#[source] Box<ferrohealth_config::error::ConfigError>),
    /// A URL that does not parse.
    #[error("`{key}` is not a URL")]
    Url {
        /// The key.
        key: &'static str,
        /// The parser's refusal.
        #[source]
        source: url::ParseError,
    },
    /// A URL of the wrong shape.
    #[error("`{key}` {reason}")]
    UrlShape {
        /// The key.
        key: &'static str,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// A duration that must not be zero.
    #[error("`{key}` must be more than zero")]
    Zero {
        /// The key.
        key: &'static str,
    },
    /// A time zone the bundled IANA database does not hold.
    #[error("`site.time_zone` names no time zone of the IANA database")]
    TimeZone,
    /// The console's client is not a `private_key_jwt` client asking for
    /// `system/interaction`.
    #[error(
        "`ferrosmart.oauth` must use `client_auth = \"private_key_jwt\"` and ask for `system/interaction`"
    )]
    ClientAuth,
    /// `ferrohealth-smart` refused the client credentials grant.
    #[error("`ferrosmart.oauth` is refused: {0}")]
    Credentials(#[source] Box<ferrohealth_smart::config::ConfigError>),
    /// The client of FerroSMART could not be built.
    #[error("the client of FerroSMART could not be built")]
    Client(#[source] crate::interaction::InteractionError),
}

impl From<ferrohealth_config::error::ConfigError> for Error {
    fn from(error: ferrohealth_config::error::ConfigError) -> Self {
        Self::Load(Box::new(error))
    }
}
