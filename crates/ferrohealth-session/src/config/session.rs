// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The `[session]` section: the store and the lifetimes of the console's
//! sessions.

#![cfg_attr(
    feature = "schema",
    expect(
        clippy::disallowed_types,
        reason = "the `schema` feature's schemars derive expands to serde_json::Map"
    )
)]

use std::fmt;
use std::time::Duration;

use ferrohealth_config::units::Duration as ConfigDuration;
use serde::{Deserialize, Serialize};

use super::ConfigError;
use crate::lifetime::Lifetimes;

/// Where a console keeps its sessions.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreKind {
    /// In the console's process, bounded; the cookie carries an opaque id.
    #[default]
    Memory,
}

/// `[session]`: the store and the lifetimes of the console's sessions.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SessionSection {
    /// Where the sessions are kept.
    pub store: StoreKind,
    /// Whether the cookies carry `Secure`, and with it the `__Host-` prefix.
    pub secure_cookie: bool,
    /// How long a pending sign-in waits for the provider's redirect back.
    pub sign_in_timeout: ConfigDuration,
    /// How many pending sign-ins a `memory` store holds; past it the oldest
    /// is dropped.
    pub max_sign_ins: usize,
    /// How long a session lives with no request that counts as activity.
    pub idle_timeout: ConfigDuration,
    /// How long a session lives from its sign-in, whatever the activity.
    pub absolute_timeout: ConfigDuration,
    /// How many sessions a `memory` store holds; past it a new one is
    /// refused.
    pub max_sessions: usize,
}

impl Default for SessionSection {
    fn default() -> Self {
        Self {
            store: StoreKind::Memory,
            secure_cookie: true,
            sign_in_timeout: ConfigDuration::from_mins(5),
            max_sign_ins: 1000,
            idle_timeout: ConfigDuration::from_mins(30),
            absolute_timeout: ConfigDuration::from_hours(12),
            max_sessions: 10_000,
        }
    }
}

/// The checked `[session]`.
#[derive(Clone)]
pub struct SessionSettings {
    pub(crate) max_sign_ins: usize,
    pub(crate) max_sessions: usize,
    pub(crate) secure_cookie: bool,
    pub(crate) sign_in_timeout: Duration,
    pub(crate) lifetimes: Lifetimes,
}

impl fmt::Debug for SessionSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSettings")
            .field("max_sign_ins", &self.max_sign_ins)
            .field("max_sessions", &self.max_sessions)
            .field("secure_cookie", &self.secure_cookie)
            .field("sign_in_timeout", &self.sign_in_timeout)
            .field("lifetimes", &self.lifetimes)
            .finish_non_exhaustive()
    }
}

impl SessionSettings {
    /// The lifetimes of every session.
    #[must_use]
    pub const fn lifetimes(&self) -> Lifetimes {
        self.lifetimes
    }

    /// Whether the cookies carry `Secure` and the `__Host-` prefix.
    #[must_use]
    pub const fn secure_cookie(&self) -> bool {
        self.secure_cookie
    }
}

impl SessionSection {
    /// Checks the section.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Zero`] for a zero lifetime or bound, and
    /// [`ConfigError::AbsoluteBeforeIdle`] for an absolute lifetime shorter
    /// than the idle one.
    pub fn check(&self) -> Result<SessionSettings, ConfigError> {
        for (key, value) in [
            ("session.sign_in_timeout", self.sign_in_timeout),
            ("session.idle_timeout", self.idle_timeout),
            ("session.absolute_timeout", self.absolute_timeout),
        ] {
            if value.is_zero() {
                return Err(ConfigError::Zero { key });
            }
        }
        if self.absolute_timeout < self.idle_timeout {
            return Err(ConfigError::AbsoluteBeforeIdle);
        }
        for (key, value) in [
            ("session.max_sign_ins", self.max_sign_ins),
            ("session.max_sessions", self.max_sessions),
        ] {
            if value == 0 {
                return Err(ConfigError::Zero { key });
            }
        }
        Ok(SessionSettings {
            max_sign_ins: self.max_sign_ins,
            max_sessions: self.max_sessions,
            secure_cookie: self.secure_cookie,
            sign_in_timeout: self.sign_in_timeout.get(),
            lifetimes: Lifetimes {
                idle: self.idle_timeout.get(),
                absolute: self.absolute_timeout.get(),
            },
        })
    }
}
#[cfg(test)]
mod tests {
    use super::{ConfigError, SessionSection};

    #[test]
    fn the_section_refuses_an_unknown_key() {
        let refused = toml::from_str::<SessionSection>("idle_minutes = 5");
        assert!(refused.is_err(), "deny_unknown_fields");
    }

    #[test]
    fn the_defaults_are_a_memory_store_with_secure_cookies() {
        let section: SessionSection = toml::from_str("").expect("all defaults");
        let settings = section.check().expect("valid");
        assert!(settings.secure_cookie(), "Secure by default");
        assert_eq!(1800, settings.lifetimes().idle.as_secs(), "idle");
        assert_eq!(43_200, settings.lifetimes().absolute.as_secs(), "absolute");
    }

    #[test]
    fn an_absolute_lifetime_shorter_than_the_idle_one_is_refused() {
        let section = SessionSection {
            absolute_timeout: ferrohealth_config::units::Duration::from_secs(10),
            idle_timeout: ferrohealth_config::units::Duration::from_secs(20),
            ..SessionSection::default()
        };
        assert!(matches!(
            section.check(),
            Err(ConfigError::AbsoluteBeforeIdle)
        ));
    }

    #[test]
    fn the_sealed_store_and_its_keys_are_unknown() {
        for text in [
            "store = \"sealed\"",
            "key = \"a-sealing-key\"",
            "key_file = \"/run/secrets/session-key\"",
        ] {
            assert!(
                toml::from_str::<SessionSection>(text).is_err(),
                "{text} reads"
            );
        }
    }

    #[test]
    fn a_memory_store_refuses_a_zero_bound() {
        for (key, section) in [
            (
                "session.max_sign_ins",
                SessionSection {
                    max_sign_ins: 0,
                    ..SessionSection::default()
                },
            ),
            (
                "session.max_sessions",
                SessionSection {
                    max_sessions: 0,
                    ..SessionSection::default()
                },
            ),
        ] {
            let refused = section.check();
            assert!(
                matches!(refused, Err(ConfigError::Zero { key: named }) if named == key),
                "{key}: {refused:?}"
            );
        }
    }

    #[test]
    fn the_retired_keys_are_unknown_keys() {
        for retired in [
            "sign_in_timeout_s = 60",
            "idle_timeout_s = 60",
            "absolute_timeout_s = 600",
        ] {
            assert!(
                toml::from_str::<SessionSection>(retired).is_err(),
                "{retired} is no key of [session]"
            );
        }
        assert!(toml::from_str::<SessionSection>("idle_timeout = 60").is_err());
    }
}
