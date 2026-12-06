// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The transport rule of the database URL.
//!
//! A connection that crosses the network verifies the server's certificate
//! and host name. No specification governs the rule: our own design, the
//! FerroHEALTH family's one rule for every PostgreSQL connection.

use std::net::IpAddr;
use std::str::FromStr as _;

use sqlx::postgres::{PgConnectOptions, PgSslMode};

use crate::config::error::Error;

/// Returns the `sslmode` of `url` that `accepted` lets through, `None` when
/// the connection verifies the server or reaches no network.
///
/// `key` names the URL in every refusal; the URL itself is never quoted,
/// since it may carry a password.
///
/// # Examples
///
/// ```
/// use ferrosmart::config::transport::transport;
///
/// let verified = "postgresql://smart@db.example.org/smart?sslmode=verify-full";
/// assert_eq!(None, transport("ferrosmart.database.url", verified, false)?);
/// let loopback = "postgresql://smart@127.0.0.1/smart?sslmode=disable";
/// assert_eq!(None, transport("ferrosmart.database.url", loopback, false)?);
/// let encrypted = "postgresql://smart@db.example.org/smart?sslmode=require";
/// assert!(transport("ferrosmart.database.url", encrypted, false).is_err());
/// assert_eq!(Some("require"), transport("ferrosmart.database.url", encrypted, true)?);
/// # Ok::<(), ferrosmart::config::error::Error>(())
/// ```
///
/// # Errors
/// Returns [`Error::DatabaseUrl`] for a URL the PostgreSQL driver does not
/// read, and [`Error::UnverifiedDatabase`] for an `sslmode` short of
/// `verify-full` to a host on the network that `accepted` does not let
/// through.
pub fn transport(
    key: &'static str,
    url: &str,
    accepted: bool,
) -> Result<Option<&'static str>, Error> {
    // NOTE: the driver's parse error may quote the URL, password included, so only the key is named.
    let options = PgConnectOptions::from_str(url).map_err(|_unread| Error::DatabaseUrl { key })?;
    // NOTE: PostgreSQL 19 documentation, section 32.19.1 and Table 32.4: only verify-full checks the
    // chain and the host name; a loopback host or a Unix socket crosses no network to intercept.
    let mode = match options.get_ssl_mode() {
        PgSslMode::VerifyFull => return Ok(None),
        _ if is_local(&options) => return Ok(None),
        PgSslMode::Disable => "disable",
        PgSslMode::Allow => "allow",
        PgSslMode::Prefer => "prefer",
        PgSslMode::Require => "require",
        PgSslMode::VerifyCa => "verify-ca",
    };
    if accepted {
        Ok(Some(mode))
    } else {
        Err(Error::UnverifiedDatabase { key, mode })
    }
}

/// Whether `options` reach PostgreSQL over a Unix socket or a loopback host.
fn is_local(options: &PgConnectOptions) -> bool {
    let host = options.get_host();
    options.get_socket().is_some()
        || host.starts_with('/')
        || host == "localhost"
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::transport;
    use crate::config::error::Error;

    const KEY: &str = "ferrosmart.database.url";

    #[test]
    fn every_mode_short_of_verify_full_to_a_network_host_is_refused() {
        for mode in ["disable", "allow", "prefer", "require", "verify-ca"] {
            let url = format!("postgresql://smart:pw@db.example.org:5432/smart?sslmode={mode}");
            match transport(KEY, &url, false) {
                Err(Error::UnverifiedDatabase { key, mode: named }) => {
                    assert_eq!(KEY, key);
                    assert_eq!(mode, named);
                }
                other => panic!("{mode}: {other:?}"),
            }
            assert_eq!(Some(mode), transport(KEY, &url, true).expect("accepted"));
        }
    }

    #[test]
    fn a_url_naming_no_sslmode_is_prefer_and_refused() {
        let refused = transport(KEY, "postgresql://smart@10.0.0.7/smart", false);
        assert!(
            matches!(
                refused,
                Err(Error::UnverifiedDatabase { mode: "prefer", .. })
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn verify_full_a_loopback_host_and_a_socket_pass() {
        for url in [
            "postgresql://smart@db.example.org/smart?sslmode=verify-full&sslrootcert=/ca.pem",
            "postgresql://smart@localhost/smart?sslmode=disable",
            "postgresql://smart@127.0.0.1:5432/smart",
            "postgresql://smart@[::1]:5432/smart?sslmode=require",
            "postgresql://smart@%2Fvar%2Frun%2Fpostgresql/smart",
            "postgresql:///smart?host=/var/run/postgresql",
        ] {
            assert_eq!(None, transport(KEY, url, false).expect(url), "{url}");
        }
    }

    #[test]
    fn a_url_the_driver_does_not_read_names_the_key_and_not_the_url() {
        let error = transport(KEY, "postgresql://smart:s3cret@db:notaport/smart", false)
            .expect_err("no port");
        assert!(
            matches!(error, Error::DatabaseUrl { key: KEY }),
            "{error:?}"
        );
        assert!(!error.to_string().contains("s3cret"), "{error}");
    }

    #[test]
    fn the_refusal_names_the_key_and_the_mode_and_never_the_password() {
        let error = transport(
            KEY,
            "postgresql://smart:s3cret@db.example.org/smart?sslmode=require",
            false,
        )
        .expect_err("refused");
        let text = error.to_string();
        assert!(
            text.contains(KEY) && text.contains("sslmode=require"),
            "{text}"
        );
        assert!(!text.contains("s3cret"), "{text}");
    }
}
