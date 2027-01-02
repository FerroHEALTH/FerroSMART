// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! Why a professional opens a patient's record, in their own words.
//!
//! An openEHR server such as FerroEHR admits some look-ups only with a
//! reason, and says so in its refusal. The picker then asks the person, and
//! the look-up carries the answer in the header the server's
//! `[[ferrosmart.resource]]` table names (`docs/architecture.md` §13.6 item
//! 4). The server's access record keeps the reason; FerroSMART keeps none. No
//! specification governs it: our own design, as FerroEHR reads it.

use http::HeaderValue;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode, utf8_percent_encode};

/// The header a patients search of the interaction API carries the reason in,
/// so that no URL holds it.
pub const HEADER: &str = "x-access-reason";

/// The most characters a reason holds, FerroEHR's own bound.
pub const MAX_CHARS: usize = 1000;

// NOTE: RFC 3986 §2.3, the unreserved characters stand for themselves.
/// What a reason's header encodes: all but the unreserved characters.
const ENCODED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// A reason as its header carries it: percent-encoded UTF-8, marked
/// sensitive, so neither a log nor a `Debug` rendering shows it.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(try_from = "String")]
pub struct Reason(HeaderValue);

/// A text that is no reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a reason is 1 to 1000 characters of percent-encoded UTF-8 with no control character")]
pub struct NoReason;

impl Reason {
    /// Returns the reason `text` states, trimmed.
    ///
    /// # Errors
    /// Returns [`NoReason`] for a text that is blank, holds a control
    /// character or is longer than [`MAX_CHARS`] characters.
    pub fn new(text: &str) -> Result<Self, NoReason> {
        let text = text.trim();
        if text.is_empty() || text.chars().any(char::is_control) || text.chars().count() > MAX_CHARS
        {
            return Err(NoReason);
        }
        let encoded = utf8_percent_encode(text, ENCODED).to_string();
        let mut value = HeaderValue::try_from(encoded).map_err(|_unencoded| NoReason)?;
        value.set_sensitive(true);
        Ok(Self(value))
    }

    /// Returns the reason the header `value` carries.
    ///
    /// # Errors
    /// Returns [`NoReason`] for a value that is no percent-encoded UTF-8, and
    /// as [`Reason::new`] for what it decodes to.
    pub fn from_header(value: &HeaderValue) -> Result<Self, NoReason> {
        let raw = value.as_bytes();
        // NOTE: RFC 3986 §2.1, a percent sign starts a triplet with two hexadecimal digits.
        let mut parts = raw.split(|byte| *byte == b'%');
        let plain = parts.next().unwrap_or_default();
        let encoded = plain.iter().all(u8::is_ascii_graphic)
            && parts.all(|part| {
                part.first_chunk::<2>()
                    .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
                    && part.iter().all(u8::is_ascii_graphic)
            });
        if !encoded {
            return Err(NoReason);
        }
        let text = percent_decode(raw)
            .decode_utf8()
            .map_err(|_not_utf8| NoReason)?;
        Self::new(&text)
    }

    /// Returns the value of the header that carries the reason.
    #[must_use]
    pub const fn header_value(&self) -> &HeaderValue {
        &self.0
    }
}

impl TryFrom<String> for Reason {
    type Error = NoReason;

    fn try_from(text: String) -> Result<Self, NoReason> {
        Self::new(&text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(value: &str) -> Result<Reason, NoReason> {
        Reason::from_header(&HeaderValue::from_str(value).expect("a header value"))
    }

    #[test]
    fn a_reason_is_percent_encoded_utf_8_and_never_shown() {
        let reason = Reason::new("  Bewusteloos, één arts: 50% kans\u{1f691} ").expect("a reason");
        assert_eq!(
            "Bewusteloos%2C%20%C3%A9%C3%A9n%20arts%3A%2050%25%20kans%F0%9F%9A%91",
            reason.header_value()
        );
        assert_eq!("Reason(Sensitive)", format!("{reason:?}"));
    }

    #[test]
    fn a_header_is_read_back_to_the_same_reason() {
        let reason = Reason::new("second opinion, één").expect("a reason");
        let read = Reason::from_header(reason.header_value()).expect("reads");
        assert_eq!(reason.header_value(), read.header_value());
        assert!(header("second+opinion").is_ok(), "a plus is a plus");
    }

    #[test]
    fn a_header_that_is_no_percent_encoded_utf_8_is_refused() {
        for value in [
            "a%2",
            "a%zz",
            "%",
            "two words",
            "%FF",
            "%20",
            "%0A",
            "",
            "a%0Ab",
        ] {
            assert_eq!(Some(NoReason), header(value).err(), "{value:?}");
        }
    }

    #[test]
    fn a_reason_counts_characters_up_to_its_bound() {
        assert!(Reason::new(&"é".repeat(MAX_CHARS)).is_ok());
        assert_eq!(
            Some(NoReason),
            Reason::new(&"é".repeat(MAX_CHARS + 1)).err()
        );
        for blank in ["", "   ", "\u{a0}"] {
            assert_eq!(Some(NoReason), Reason::new(blank).err(), "{blank:?}");
        }
        assert_eq!(Some(NoReason), Reason::new("one\ntwo").err());
    }
}
