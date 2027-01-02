// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! Why a person opens a patient's record, in their own words, passed on to
//! FerroSMART for the record server that asked (13.34, The patient, encounter
//! and purpose). The console keeps none of it.

use http::HeaderValue;
use http::header::InvalidHeaderValue;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

/// The header a patients search carries the reason to FerroSMART in, so that
/// no URL holds it.
pub const HEADER: &str = "x-access-reason";

// NOTE: RFC 3986 §2.3, the unreserved characters stand for themselves.
/// What the header encodes: all but the unreserved characters.
const ENCODED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// A reason as the person typed it. FerroSMART decides whether it is one.
#[derive(Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize, laravel::Newtype)]
#[serde(transparent)]
pub struct Reason(String);

impl Reason {
    /// Returns the header's value: percent-encoded UTF-8, marked sensitive.
    ///
    /// # Errors
    /// Returns the error of a value no header can carry.
    pub fn header_value(&self) -> Result<HeaderValue, InvalidHeaderValue> {
        let encoded = utf8_percent_encode(&self.0, ENCODED).to_string();
        let mut value = HeaderValue::try_from(encoded)?;
        value.set_sensitive(true);
        Ok(value)
    }
}

impl std::fmt::Debug for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Reason(..)")
    }
}
