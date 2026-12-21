// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `GET /sessions`: the Sessions and tokens page (`docs/architecture.md`
//! 13.27).
//!
//! It shows the grants that hold live access, the live access tokens, the
//! refresh token chains or the sessions at the identity providers, one
//! view at a time with how many each holds.
//! No row holds a token or a hash: a token is named by its `jti` and a
//! grant by its id. No specification governs the page: our own design.

use laravel::inertia::{self, props};
use laravel::prelude::*;
use serde::Serialize;

use crate::admin::Admin;
use crate::http::handlers::people::listed;
use crate::http::paging::Paging;
use crate::views::operator::SignedIn;
use crate::views::people::{
    ChainRow, ChainsPage, GrantRow, GrantsPage, SessionRow, SessionsPage, Shown, TokenRow,
    TokensPage,
};

/// The page's address as the browser sends it.
#[laravel::query]
#[derive(Debug)]
#[serde(deny_unknown_fields)]
pub struct SessionsQuery {
    /// The view: `access`, `refresh` or `provider`; the grants when none.
    view: Option<String>,
    /// The page, from 1.
    page: Option<String>,
    /// The rows a page holds.
    size: Option<String>,
}

/// One of the page's views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum View {
    /// The grants that hold live access.
    Grants,
    /// The live access tokens.
    Access,
    /// The refresh token chains.
    Refresh,
    /// The sessions at the identity providers.
    Provider,
}

impl View {
    /// The view `name` names, the grants when it names none.
    ///
    /// # Errors
    /// Fails with `422` for a view the page does not have.
    fn read(name: Option<&str>) -> laravel::Result<Self> {
        match name.filter(|name| !name.is_empty()) {
            None => Ok(Self::Grants),
            Some("access") => Ok(Self::Access),
            Some("refresh") => Ok(Self::Refresh),
            Some("provider") => Ok(Self::Provider),
            Some(_) => Err(laravel::abort(422)),
        }
    }

    /// The `_count` and `_offset` of this view's read when `shown` is the
    /// view the page shows: its page, else one row for its count alone.
    fn window(self, shown: Self, paging: Paging) -> (u64, u64) {
        if self == shown {
            (paging.size(), paging.offset())
        } else {
            (1, 0)
        }
    }
}

/// How many rows each view holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Counts {
    grants: u64,
    access: u64,
    refresh: u64,
    provider: u64,
}

/// `GET /sessions`: the view the address names, a page of its rows, and
/// how many rows each view holds.
///
/// # Errors
/// Fails with `400` for a filter the page does not have, `422` for a view
/// or a page it does not offer, with FerroSMART's `401` or `403`, and `503`
/// when a list cannot be read.
pub async fn index(
    admin: Inject<Admin>,
    SignedIn(token): SignedIn,
    Query(query): Query<SessionsQuery>,
) -> laravel::Result<Response> {
    let view = View::read(query.view.as_deref())?;
    let paging = Paging::read(query.page, query.size)?;
    let at = |of: View| of.window(view, paging);
    let ((grants_count, grants_offset), (access_count, access_offset)) =
        (at(View::Grants), at(View::Access));
    let ((refresh_count, refresh_offset), (provider_count, provider_offset)) =
        (at(View::Refresh), at(View::Provider));
    let (grants, tokens, chains, sessions) = tokio::join!(
        listed::<GrantsPage>(&admin, &token, "grants", grants_count, grants_offset),
        listed::<TokensPage>(&admin, &token, "access-tokens", access_count, access_offset),
        listed::<ChainsPage>(
            &admin,
            &token,
            "refresh-tokens",
            refresh_count,
            refresh_offset
        ),
        listed::<SessionsPage>(&admin, &token, "sessions", provider_count, provider_offset),
    );
    let (grants, tokens, chains, sessions) = (grants?, tokens?, chains?, sessions?);
    let counts = Counts {
        grants: grants.total,
        access: tokens.total,
        refresh: chains.total,
        provider: sessions.total,
    };
    let grants = (view == View::Grants).then_some(Shown::<GrantRow> {
        total: grants.total,
        rows: grants.grants,
    });
    let tokens = (view == View::Access).then_some(Shown::<TokenRow> {
        total: tokens.total,
        rows: tokens.tokens,
    });
    let chains = (view == View::Refresh).then_some(Shown::<ChainRow> {
        total: chains.total,
        rows: chains.chains,
    });
    let sessions = (view == View::Provider).then_some(Shown::<SessionRow> {
        total: sessions.total,
        rows: sessions.sessions,
    });
    Ok(inertia::render(
        "Sessions/Index",
        props! {
            view => view,
            counts => counts,
            grants => grants,
            tokens => tokens,
            chains => chains,
            sessions => sessions,
            paging => paging,
        },
    )
    .into_response())
}
