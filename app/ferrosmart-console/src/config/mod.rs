// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The console's own file: `[site]`, what the pages name, and
//! `[ferrosmart]`, the authorization server whose interaction UI the
//! console is.
//!
//! The file is the one `FERROSMART_CONSOLE_CONFIG` names, with
//! `FERROSMART_CONSOLE__<SECTION>__<KEY>` overrides and the `_file` rule for
//! every secret (`ferrohealth-config`). What Laravel for Rust owns (the
//! listener, `APP_KEY`, `APP_URL`, the log) is read from its own `APP_*`,
//! `SERVER_*` and `LOG_*` variables. No specification governs the shape:
//! our own design.
//!
//! ```toml
//! [site]
//! organisation = "Acme Hospital"
//! time_zone = "Europe/Amsterdam"
//!
//! [ferrosmart]
//! issuer = "https://smart.example.org"
//! timeout = "10s"
//!
//! [ferrosmart.oauth]
//! issuer = "https://smart.example.org"
//! client_id = "ferrosmart-console"
//! client_auth = "private_key_jwt"
//! private_key_file = "/run/secrets/console-key.pem"
//! scope = "system/interaction"
//! resource = "https://smart.example.org"
//! ```

pub mod error;

use std::collections::BTreeMap;
use std::time::Duration;

use ferrohealth_config::loader::Loader;
use ferrohealth_config::units::Duration as Span;
use ferrohealth_smart::client::{ClientAuth, ClientCredentials};
use ferrohealth_smart::config::credentials::OauthSection;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::error::Error;

/// The prefix of the console's variables: `FERROSMART_CONSOLE_CONFIG`
/// names the file and `FERROSMART_CONSOLE__` overrides a key.
pub const PREFIX: &str = "FERROSMART_CONSOLE";

/// The scope the console's client holds to read and answer challenges
/// (`docs/architecture.md` 13.34, The configuration).
pub const INTERACTION_SCOPE: &str = "system/interaction";

/// The console's file as written.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// `[site]`: the organisation and its time zone.
    pub site: Site,
    /// `[ferrosmart]`: the authorization server and the console's client.
    pub ferrosmart: Ferrosmart,
}

/// `[site]`, which every page shows. It holds no secret and no identity,
/// so it reaches the browser as written.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Site {
    /// The organisation's name, beside FerroSMART's on every page.
    pub organisation: String,
    /// The IANA time zone a page's times are shown in.
    pub time_zone: String,
}

impl Default for Site {
    fn default() -> Self {
        Self {
            organisation: String::new(),
            time_zone: String::from("UTC"),
        }
    }
}

/// `[ferrosmart]` as written.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ferrosmart {
    /// FerroSMART's issuer, the base of its interaction API.
    pub issuer: String,
    /// How long one call to FerroSMART may take.
    pub timeout: Span,
    /// The console's client: an administrator's registration with
    /// `private_key_jwt` and [`INTERACTION_SCOPE`] in its ceiling.
    pub oauth: OauthSection,
}

impl Default for Ferrosmart {
    fn default() -> Self {
        Self {
            issuer: String::new(),
            timeout: Span::from_secs(10),
            oauth: OauthSection::default(),
        }
    }
}

/// The checked settings the console runs on.
#[derive(Debug, Clone)]
pub struct Settings {
    /// What the pages name.
    pub site: Site,
    /// FerroSMART's issuer, with a closing slash.
    pub issuer: Url,
    /// How long one call to FerroSMART may take.
    pub timeout: Duration,
    /// The console's client credentials grant.
    pub credentials: ClientCredentials,
}

impl Config {
    /// Reads the file `FERROSMART_CONSOLE_CONFIG` names and the process
    /// environment; without the variable only the defaults and the
    /// environment stand.
    ///
    /// # Errors
    /// Returns [`Error::Load`] with every refusal of the loader.
    pub fn load() -> Result<Self, Error> {
        Ok(Loader::new(PREFIX)?.load::<Self>(None)?.into_parts().0)
    }

    /// Reads `text` as the file and `environment` over it, for a test that
    /// states both.
    ///
    /// # Errors
    /// Returns [`Error::Load`] with every refusal of the loader.
    pub fn from_sources(
        text: Option<&str>,
        environment: &BTreeMap<String, String>,
    ) -> Result<Self, Error> {
        Ok(Loader::new(PREFIX)?
            .load_sources::<Self>(text, None, environment)?
            .into_parts()
            .0)
    }

    /// Checks every section into the settings the console runs on.
    ///
    /// # Errors
    /// Returns [`Error::Url`] or [`Error::UrlShape`] for an issuer that is
    /// not an https root (http on loopback alone), [`Error::Zero`] for a
    /// zero timeout, [`Error::TimeZone`] for a zone the IANA database does
    /// not hold, [`Error::ClientAuth`] for a client that does not
    /// authenticate with `private_key_jwt` or does not ask for
    /// [`INTERACTION_SCOPE`], and [`Error::Credentials`] for a grant
    /// `ferrohealth-smart` refuses.
    pub fn resolve(&self) -> Result<Settings, Error> {
        let issuer = issuer_url(&self.ferrosmart.issuer)?;
        if self.ferrosmart.timeout.is_zero() {
            return Err(Error::Zero {
                key: "ferrosmart.timeout",
            });
        }
        if jiff::tz::TimeZone::get(&self.site.time_zone).is_err() {
            return Err(Error::TimeZone);
        }
        let oauth = &self.ferrosmart.oauth;
        // NOTE: docs/architecture.md 13.34, The configuration: the UI's client is an
        // administrator's private_key_jwt registration holding system/interaction.
        if oauth.client_auth != ClientAuth::PrivateKeyJwt
            || !oauth
                .scope
                .split(' ')
                .any(|scope| scope == INTERACTION_SCOPE)
        {
            return Err(Error::ClientAuth);
        }
        let credentials = oauth
            .resolve()
            .map_err(|source| Error::Credentials(Box::new(source)))?;
        Ok(Settings {
            site: self.site.clone(),
            issuer,
            timeout: self.ferrosmart.timeout.get(),
            credentials,
        })
    }
}

/// The issuer as a base URL: https (or http on a loopback host, for a
/// test), a host, no userinfo, no query or fragment, a closing slash.
fn issuer_url(text: &str) -> Result<Url, Error> {
    const KEY: &str = "ferrosmart.issuer";
    let mut url = Url::parse(text).map_err(|source| Error::Url { key: KEY, source })?;
    let shape = |reason| Error::UrlShape { key: KEY, reason };
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => return Err(shape("must be an https URL")),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(shape("must not carry userinfo"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(shape("must not carry a query or a fragment"));
    }
    // NOTE: RFC 3986 §5.2.3: a reference merges with the base path up to its
    // last `/`, so the base ends in one or its last segment would be dropped.
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: &str = "[ferrosmart.oauth]\nissuer = \"https://smart.example.org\"\n\
        client_id = \"console\"\nclient_auth = \"private_key_jwt\"\n\
        private_key_file = \"/nonexistent/key.pem\"\nscope = \"system/interaction\"\n";

    fn resolved(head: &str, client: &str) -> Result<Settings, Error> {
        Config::from_sources(Some(&format!("{head}{client}")), &BTreeMap::new())?.resolve()
    }

    fn issuer(url: &str) -> String {
        format!("[ferrosmart]\nissuer = \"{url}\"\n")
    }

    #[test]
    fn an_http_issuer_off_loopback_is_refused() {
        let refused = resolved(&issuer("http://smart.example.org"), CLIENT);
        assert!(
            matches!(
                refused,
                Err(Error::UrlShape {
                    key: "ferrosmart.issuer",
                    ..
                })
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn an_issuer_with_userinfo_is_refused() {
        let refused = resolved(&issuer("https://a:b@smart.example.org"), CLIENT);
        assert!(
            matches!(refused, Err(Error::UrlShape { .. })),
            "{refused:?}"
        );
    }

    #[test]
    fn a_zero_timeout_is_refused() {
        let head = format!("{}timeout = \"0s\"\n", issuer("https://smart.example.org"));
        let refused = resolved(&head, CLIENT);
        assert!(
            matches!(
                refused,
                Err(Error::Zero {
                    key: "ferrosmart.timeout"
                })
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn a_time_zone_the_database_does_not_hold_is_refused() {
        let head = format!(
            "[site]\ntime_zone = \"Europe/Atlantis\"\n{}",
            issuer("https://smart.example.org")
        );
        let refused = resolved(&head, CLIENT);
        assert!(matches!(refused, Err(Error::TimeZone)), "{refused:?}");
    }

    #[test]
    fn a_client_without_private_key_jwt_is_refused() {
        let client = "[ferrosmart.oauth]\nissuer = \"https://smart.example.org\"\n\
            client_id = \"console\"\nclient_secret = \"invented\"\nscope = \"system/interaction\"\n";
        let refused = resolved(&issuer("https://smart.example.org"), client);
        assert!(matches!(refused, Err(Error::ClientAuth)), "{refused:?}");
    }

    #[test]
    fn a_client_without_the_interaction_scope_is_refused() {
        let client = CLIENT.replace("system/interaction", "system/admin");
        let refused = resolved(&issuer("https://smart.example.org"), &client);
        assert!(matches!(refused, Err(Error::ClientAuth)), "{refused:?}");
    }

    #[test]
    fn an_unknown_key_is_refused() {
        let refused = Config::from_sources(Some("[ferrosmart]\nbase = \"x\"\n"), &BTreeMap::new());
        assert!(matches!(refused, Err(Error::Load(_))), "{refused:?}");
    }
}
