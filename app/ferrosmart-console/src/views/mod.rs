// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The typed view models every page's props are built from.
//!
//! A page's props reach the browser, so each view model names exactly what
//! its page shows and nothing FerroSMART sent beside it: no token, no
//! subject and no error body. The challenge itself is a prop of the page
//! it belongs to, because the page posts it back; it never reaches a URL
//! path or a log line. No specification governs the shape: our own design.

use serde::Serialize;

use crate::interaction::{
    ClientDisplay, Fault, LoginChallenge, LogoutChallenge, Protocol, RegisteredBy,
};

/// The app a page names, from its RFC 7591 §2 display metadata.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct App {
    /// The app's client id, which the supplier's details quote.
    pub client_id: String,
    /// The app's name.
    pub name: String,
    /// The app's home page.
    pub home: Option<String>,
    /// The app's logo, drawn only from the origin the console's CSP admits.
    pub logo: Option<String>,
    /// The app's privacy policy.
    pub policy: Option<String>,
    /// The app's terms of service.
    pub terms: Option<String>,
    /// Whether an administrator registered the app, else the app itself.
    pub registered_by_admin: bool,
}

impl From<ClientDisplay> for App {
    fn from(client: ClientDisplay) -> Self {
        Self {
            client_id: client.client_id,
            name: client.client_name,
            home: client.client_uri,
            logo: client.logo_uri,
            policy: client.policy_uri,
            terms: client.tos_uri,
            registered_by_admin: client.registered_by == RegisteredBy::Admin,
        }
    }
}

/// One way to sign in that the chooser offers.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Way {
    /// What the choice posts.
    pub name: String,
    /// The words the deployment gave the provider.
    pub label: String,
    /// Whether it is the EUDI Wallet.
    pub wallet: bool,
}

/// The sign-in chooser's props.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignIn {
    /// The challenge the choice posts back.
    pub challenge: String,
    /// The app that asked, or none for a management visit.
    pub app: Option<App>,
    /// The providers, in FerroSMART's order.
    pub ways: Vec<Way>,
}

impl SignIn {
    /// The chooser of `document`, posting `challenge`.
    #[must_use]
    pub fn new(challenge: String, document: LoginChallenge) -> Self {
        Self {
            challenge,
            app: document.client.map(App::from),
            ways: document
                .upstreams
                .into_iter()
                .map(|upstream| Way {
                    wallet: upstream.protocol == Protocol::Openid4vp,
                    name: upstream.name,
                    label: upstream.label,
                })
                .collect(),
        }
    }
}

/// The logout confirmation's props.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LogoutConfirm {
    /// The challenge the decision posts back.
    pub challenge: String,
    /// The deployment the person logs out of.
    pub deployment: String,
    /// Whether an app asked for the logout.
    pub app_asked: bool,
    /// Whether the browser goes back to the app afterwards.
    pub returns_to_app: bool,
}

impl LogoutConfirm {
    /// The confirmation of `document`, posting `challenge`.
    #[must_use]
    pub fn new(challenge: String, document: LogoutChallenge) -> Self {
        Self {
            challenge,
            deployment: document.deployment,
            app_asked: document.client_id.is_some(),
            returns_to_app: document.returns_to_app,
        }
    }
}

/// The props of a fault of a live request.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Refused {
    /// The fault, which picks the page's words.
    pub fault: Fault,
    /// The app whose request failed.
    pub app: App,
    /// The roles that would grant a scope, on the no-scope fault.
    pub roles: Vec<String>,
    /// Where the browser goes to tell the app, when it may.
    pub back: Option<String>,
}
