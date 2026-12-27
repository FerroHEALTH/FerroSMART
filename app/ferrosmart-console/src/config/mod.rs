// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The console's own file.
//!
//! It holds `[server]`, the proxies in front of the console, `[site]`, what
//! the pages name, `[ferrosmart]`, the authorization
//! server whose interaction UI the console is, and `ferrohealth-session`'s
//! `[oidc]` and `[session]`, the operator's sign-in at that same server
//! (`docs/architecture.md` 13.27).
//!
//! The file is the one `FERROSMART_CONSOLE_CONFIG` names, with
//! `FERROSMART_CONSOLE__<SECTION>__<KEY>` overrides and the `_file` rule for
//! every secret (`ferrohealth-config`). What Laravel for Rust owns (the
//! listener, `APP_KEY`, `APP_URL`, the log) is read from its own `APP_*`,
//! `SERVER_*` and `LOG_*` variables. No specification governs the shape:
//! our own design.
//!
//! ```toml
//! [server]
//! trusted_proxies = ["10.0.0.5"]
//!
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
//!
//! [oidc]
//! issuer = "https://smart.example.org"
//! client_id = "ferrosmart-console"
//! private_key_file = "/run/secrets/console-key.pem"
//! kid = "console"
//! redirect_uri = "https://console.example.org/auth/callback"
//! post_logout_redirect_uri = "https://console.example.org/signed-out"
//! scopes = ["openid", "user/admin"]
//!
//! [oidc.launch]
//! audience = "https://smart.example.org"
//! ```

pub mod error;

use std::collections::BTreeMap;
use std::time::Duration;

use ferrohealth_config::loader::Loader;
use ferrohealth_config::units::Duration as Span;
use ferrohealth_server::client_address::TrustedProxy;
use ferrohealth_session::config::client::OidcSettings;
use ferrohealth_session::config::oidc::OidcSection;
use ferrohealth_session::config::session::{SessionSection, SessionSettings};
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

/// The scope an operator's sign-in asks for to read the admin API
/// (`docs/architecture.md` 13.27, The guard).
pub const ADMIN_SCOPE: &str = "user/admin";

/// The console's file as written.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// `[server]`: the proxies in front of the console.
    pub server: Server,
    /// `[site]`: the organisation and its time zone.
    pub site: Site,
    /// `[ferrosmart]`: the authorization server and the console's client.
    pub ferrosmart: Ferrosmart,
    /// `[oidc]`: the operator's sign-in at FerroSMART; without it the
    /// console draws the pages of an authorization alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcSection>,
    /// `[session]`: the store and the lifetimes of an operator's session.
    pub session: SessionSection,
}

/// `[server]`, what the console knows of the proxy that ends its TLS.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Server {
    /// The proxies whose `X-Forwarded-For` and `X-Forwarded-Proto` headers are
    /// believed, each an address or a CIDR block. Empty, the headers of every
    /// request are ignored. No other forwarded header is read.
    pub trusted_proxies: Vec<TrustedProxy>,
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
    /// The other FerroHEALTH products the site runs, for the switcher.
    pub products: Vec<Sibling>,
}

/// A FerroHEALTH product beside FerroSMART.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Sibling {
    /// Its id, such as `ferroterm`.
    pub id: String,
    /// Its name, such as `FerroTERM`.
    pub name: String,
    /// Its console's address.
    pub url: String,
}

impl Default for Site {
    fn default() -> Self {
        Self {
            organisation: String::new(),
            time_zone: String::from("UTC"),
            products: Vec::new(),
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
    /// The proxies in front of the console.
    pub server: Server,
    /// What the pages name.
    pub site: Site,
    /// FerroSMART's issuer, with a closing slash.
    pub issuer: Url,
    /// How long one call to FerroSMART may take.
    pub timeout: Duration,
    /// The console's client credentials grant.
    pub credentials: ClientCredentials,
    /// The operator's sign-in, when `[oidc]` is configured.
    pub oidc: Option<OidcSettings>,
    /// The store and the lifetimes of an operator's session.
    pub session: SessionSettings,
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
    /// [`INTERACTION_SCOPE`], [`Error::Credentials`] for a grant
    /// `ferrohealth-smart` refuses, [`Error::UrlShape`] for a sibling
    /// product whose address is no http or https URL, [`Error::Session`]
    /// for a refused `[oidc]` or `[session]`, and [`Error::Operator`] for an
    /// `[oidc]` that does not sign in at the issuer for its admin API.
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
        for sibling in &self.site.products {
            sibling_url(&sibling.url)?;
        }
        let oidc = self
            .oidc
            .as_ref()
            .map(|oidc| operator_sign_in(oidc, &issuer))
            .transpose()?;
        Ok(Settings {
            server: self.server.clone(),
            site: self.site.clone(),
            issuer,
            timeout: self.ferrosmart.timeout.get(),
            credentials,
            oidc,
            session: self.session.check()?,
        })
    }
}

/// The operator's sign-in `oidc`, checked: its provider is FerroSMART at
/// `issuer`, its standalone launch names that issuer as `aud`, and it asks
/// for [`ADMIN_SCOPE`], so the token it yields is one the admin API takes.
fn operator_sign_in(oidc: &OidcSection, issuer: &Url) -> Result<OidcSettings, Error> {
    let settings = oidc.check_with_tls(&ferrohealth_smart::config::ServerTls)?;
    let same = |text: &str| text.trim_end_matches('/') == issuer.as_str().trim_end_matches('/');
    // NOTE: docs/architecture.md 13.27, The guard: the operator signs in with `aud`
    // FerroSMART's own issuer and calls the admin API holding `user/admin`.
    let at_issuer = same(oidc.issuer.expose())
        && settings
            .launch()
            .is_some_and(|launch| same(launch.audience().as_str()))
        && oidc.scopes.iter().any(|scope| scope == ADMIN_SCOPE);
    if at_issuer {
        Ok(settings)
    } else {
        Err(Error::Operator)
    }
}

/// Checks a sibling product's address: http or https, with a host.
fn sibling_url(text: &str) -> Result<(), Error> {
    const KEY: &str = "site.products.url";
    let url = Url::parse(text).map_err(|source| Error::Url { key: KEY, source })?;
    if matches!(url.scheme(), "http" | "https") && url.host().is_some() {
        Ok(())
    } else {
        Err(Error::UrlShape {
            key: KEY,
            reason: "must be an http or https URL with a host",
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
