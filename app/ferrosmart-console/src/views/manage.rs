// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The connected apps page's view model (`docs/architecture.md` 13.34, The
//! management page). No specification governs the shape: our own design.

use serde::Serialize;

use crate::interaction::{Access, ManageChallenge};
use crate::views::ScopeShown;

/// What an app may do at one resource server.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServerShown {
    /// The resource server's address.
    pub address: String,
    /// The resource scopes given there, in words.
    pub scopes: Vec<ScopeShown>,
}

/// An app the person allowed, as the page lists it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConnectedAppShown {
    /// The app's client id, which Disconnect posts.
    pub client_id: String,
    /// The app's name.
    pub name: String,
    /// Whether the person's consent for it is remembered.
    pub remembered: bool,
    /// The resource servers where it holds a resource scope.
    pub servers: Vec<ServerShown>,
    /// The refresh access it holds now, if any.
    pub access: Option<Access>,
    /// Whether it holds its access on its registration, which disconnecting
    /// leaves in place.
    pub organisation: bool,
    /// Whether it is the organisation's own app.
    pub first_party: bool,
}

/// The connected apps page's props.
#[derive(Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConnectedApps {
    /// The challenge every change posts back.
    pub challenge: String,
    /// The person's name, as their login states it.
    pub person: Option<String>,
    /// The person's own FerroSMART subject, which an administrator may ask
    /// for.
    pub subject: String,
    /// The apps.
    pub apps: Vec<ConnectedAppShown>,
    /// How many recent patients the person keeps.
    pub recent_patients: u32,
    /// Within how many minutes the access a disconnected app already holds
    /// ends.
    pub ends_within: u32,
    /// The app whose disconnect the page asks to confirm, when the person
    /// asked from a page that runs no script.
    pub confirming: Option<String>,
}

impl std::fmt::Debug for ConnectedApps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectedApps")
            .field("apps", &self.apps)
            .finish_non_exhaustive()
    }
}

impl ConnectedApps {
    /// The page of `document`, posting `challenge`.
    #[must_use]
    pub fn new(challenge: String, document: ManageChallenge) -> Self {
        Self {
            challenge,
            person: document.person.name,
            subject: document.person.sub,
            apps: document
                .apps
                .into_iter()
                .map(|app| ConnectedAppShown {
                    client_id: app.client_id,
                    name: app.client_name,
                    remembered: app.remembered,
                    servers: app
                        .servers
                        .into_iter()
                        .map(|server| ServerShown {
                            address: server.aud,
                            scopes: server
                                .scopes
                                .into_iter()
                                .filter(|scope| !scope.fixed)
                                .map(ScopeShown::from)
                                .collect(),
                        })
                        .filter(|server| !server.scopes.is_empty())
                        .collect(),
                    access: app.access,
                    organisation: app.organisation,
                    first_party: app.first_party,
                })
                .collect(),
            recent_patients: document.recent_patients,
            ends_within: document.access_token_lifetime.div_ceil(60),
            confirming: None,
        }
    }
}
