// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The signed-in operator as every page shows them: a name and whether
//! they administer FerroSMART, never a token or a subject.

use std::future::ready;

use axum::extract::FromRequestParts;
use ferrohealth_session::record::{Credential, Held, Session};
use http::request::Parts;
use laravel::prelude::*;
use serde::Serialize;

use crate::admin::AccessToken;
use crate::config::ADMIN_SCOPE;

/// The operator's role in the console.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// A security administrator, whose sign-in was granted `user/admin`.
    Admin,
    /// A person signed in without it, who sees their own account alone.
    Person,
}

/// The signed-in operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Operator {
    /// The name FerroSMART's ID Token gave.
    pub name: Option<String>,
    /// The role.
    pub role: Role,
}

impl Operator {
    /// The operator of a live session, `None` for any other.
    #[must_use]
    pub fn of(held: &Held) -> Option<Self> {
        let Held::SignedIn(session) = held else {
            return None;
        };
        Some(Self::from_session(session))
    }

    /// The operator of `session`, an administrator when it holds
    /// [`ADMIN_SCOPE`].
    #[must_use]
    pub fn from_session(session: &Session) -> Self {
        let admin = session.scopes().iter().any(|scope| scope == ADMIN_SCOPE);
        Self {
            name: session.operator().map(str::to_owned),
            role: if admin { Role::Admin } else { Role::Person },
        }
    }
}

/// The signed-in operator's access token, which every handler that reads
/// the admin API takes as an extractor; a request without one answers
/// `401`.
#[derive(Debug)]
pub struct SignedIn(pub AccessToken);

impl<S: Send + Sync> FromRequestParts<S> for SignedIn {
    type Rejection = laravel::Error;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl Future<Output = laravel::Result<Self>> + Send {
        let token = match parts.extensions.get::<Held>() {
            Some(Held::SignedIn(session)) => match session.credential() {
                Credential::Bearer(token) => Some(AccessToken::new(token.clone())),
                Credential::Basic { .. } => None,
            },
            _ => None,
        };
        ready(token.map(Self).or_abort(401))
    }
}
