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
    /// `ferrohealth-session` refused `[oidc]` or `[session]`.
    #[error("the sign-in configuration is refused: {0}")]
    Session(#[source] Box<ferrohealth_session::config::ConfigError>),
    /// `[oidc]` does not sign the operator in at FerroSMART for its admin
    /// API.
    #[error(
        "`oidc.issuer` and `oidc.launch.audience` must be `ferrosmart.issuer`, and `oidc.scopes` must hold `user/admin`"
    )]
    Operator,
    /// FerroSMART's metadata could not be read at start.
    #[error("FerroSMART's metadata could not be read for the operator's sign-in")]
    Provider(#[source] Box<ferrohealth_session::config::ConfigError>),
    /// The runtime the metadata is read on could not start.
    #[error("the start-up runtime could not be built")]
    Runtime(#[source] std::io::Error),
    /// The framework refused the app or its `APP_*`, `SERVER_*` or `LOG_*`
    /// variables.
    #[error("the console could not be built: {0}")]
    App(#[source] Box<laravel::foundation::StartupError>),
    /// The log could not start.
    #[error("the console has no log")]
    Log(#[source] crate::log::LogError),
    /// The client of the admin API could not be built.
    #[error("the client of FerroSMART's admin API could not be built")]
    Admin(#[source] reqwest::Error),
}

impl From<ferrohealth_session::config::ConfigError> for Error {
    fn from(error: ferrohealth_session::config::ConfigError) -> Self {
        Self::Session(Box::new(error))
    }
}

impl From<ferrohealth_config::error::ConfigError> for Error {
    fn from(error: ferrohealth_config::error::ConfigError) -> Self {
        Self::Load(Box::new(error))
    }
}
