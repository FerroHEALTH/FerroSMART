// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The purpose of use a professional's lookup at an openEHR resource server
//! declares (`docs/architecture.md` §13.6 item 4).
//!
//! An openEHR server such as FerroEHR decides a professional's request by
//! their roles and by the purpose of use the request declares in a header.
//! The person chooses one of the purposes the server's
//! `[[ferrosmart.resource]]` table lists on the picker page, the lookup and
//! the look-up-again of the choice send it in the table's header, and the
//! pending request keeps it in between, so the two declare the same one. A
//! patient's own lookup declares none. No specification governs a picker's
//! purpose: our own design.

use http::HeaderName;

use super::reason::Reason;
use crate::config::settings::PurposeOfUse;
use crate::server::AppState;
use crate::store::Pending;

/// The form field that carries the chosen purpose's code.
pub const FIELD: &str = "purpose_of_use";

/// A purpose a lookup declares, and the header its server reads it from.
#[derive(Debug, Clone, Copy)]
pub struct Declared<'a> {
    /// The header.
    pub header: &'a HeaderName,
    /// The purpose.
    pub purpose: &'a PurposeOfUse,
    /// The header its server reads a reason from.
    pub reason_header: &'a HeaderName,
    /// Why the person opens the record, once the server asked them.
    pub reason: Option<&'a Reason>,
}

/// Why no purpose could be declared.
#[derive(Debug, thiserror::Error)]
pub enum Undecided {
    /// No purpose was sent while several are listed, or the code sent is
    /// not listed or not the one the request kept.
    #[error("the purpose of use is refused")]
    Refused,
    /// The store failed.
    #[error("the purpose of use could not be kept")]
    Store(#[source] crate::store::StoreError),
}

/// Returns the purpose the lookups of `pending` declare, `sent` being the
/// code chosen, kept on the request from its first lookup on, with the
/// `reason` the person states, which nothing keeps.
///
/// # Errors
/// Returns [`Undecided`] for a choice refused or a store that failed.
pub(crate) async fn decide<'s>(
    state: &'s AppState,
    pending: &Pending,
    sent: Option<&str>,
    reason: Option<&'s Reason>,
) -> Result<(Pending, Option<Declared<'s>>), Undecided> {
    let Some(purposes) = state.settings().purposes.get(&pending.audience) else {
        return Ok((pending.clone(), None));
    };
    let refuse = || Undecided::Refused;
    let code = match (
        pending.purpose_of_use.as_deref(),
        sent,
        purposes.codes.as_slice(),
    ) {
        (Some(kept), Some(sent), _) if kept != sent => return Err(refuse()),
        (Some(kept), _, _) => kept,
        (None, Some(sent), _) => sent,
        (None, None, [only]) => only.code.as_str(),
        (None, None, _) => return Err(refuse()),
    };
    let purpose = purposes.get(code).ok_or_else(refuse)?;
    match state
        .store()
        .keep_purpose_of_use(&pending.id, &purpose.code)
        .await
    {
        Ok(true) => Ok((
            Pending {
                purpose_of_use: Some(purpose.code.clone()),
                ..pending.clone()
            },
            Some(Declared {
                header: &purposes.header,
                purpose,
                reason_header: &purposes.reason_header,
                reason,
            }),
        )),
        Ok(false) => Err(refuse()),
        Err(error) => Err(Undecided::Store(error)),
    }
}

/// The person has yet to choose among the purposes a server lists.
#[derive(Debug, Clone, Copy)]
pub(super) struct Unchosen;

/// Returns the purpose a lookup of `pending` declares with no choice on a
/// form: none when the server lists none, else the one the request kept or
/// the only one listed.
///
/// # Errors
/// Returns [`Unchosen`] while the person has yet to choose one.
pub(super) fn kept<'s>(
    state: &'s AppState,
    pending: &Pending,
) -> Result<Option<Declared<'s>>, Unchosen> {
    let Some(purposes) = state.settings().purposes.get(&pending.audience) else {
        return Ok(None);
    };
    let code = match (pending.purpose_of_use.as_deref(), purposes.codes.as_slice()) {
        (Some(kept), _) => kept,
        (None, [only]) => only.code.as_str(),
        (None, _) => return Err(Unchosen),
    };
    let purpose = purposes.get(code).ok_or(Unchosen)?;
    Ok(Some(Declared {
        header: &purposes.header,
        purpose,
        reason_header: &purposes.reason_header,
        reason: None,
    }))
}
