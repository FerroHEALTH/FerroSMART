// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! How long a key set the issuer answered with stays fresh, by the
//! freshness model of RFC 9111 §4.2: its freshness lifetime (§4.2.1) less
//! the age it arrived with (§4.2.3).
//!
//! The resource server is a private cache of one response, so `s-maxage`
//! does not apply (§4.2.1); `no-store` (§5.2.2.5) and an unqualified
//! `no-cache` (§5.2.2.4) leave the response no freshness at all.

use std::time::{Duration, SystemTime};

use http::HeaderMap;
use http::header::{AGE, CACHE_CONTROL, DATE, EXPIRES};

/// The largest delta-seconds a recipient keeps, "2147483648 (2^31)" (RFC
/// 9111 §1.2.2).
const DELTA_SECONDS_CEILING: u64 = 2_147_483_648;

/// Returns how long the response with `headers`, received at
/// `received`, stays fresh, or `None` when it gives no explicit expiration
/// time (RFC 9111 §4.2.1, the last rule).
pub(super) fn remaining(headers: &HeaderMap, received: SystemTime) -> Option<Duration> {
    let directives = directives(headers);
    let named = |name: &str| {
        directives
            .iter()
            .find(|(directive, _)| directive.eq_ignore_ascii_case(name))
    };
    if named("no-store").is_some()
        || named("no-cache").is_some_and(|(_, argument)| argument.is_none())
    {
        return Some(Duration::ZERO);
    }
    let lifetime = if let Some((_, argument)) = named("max-age") {
        // NOTE: RFC 9111 §4.2.1, a max-age "with non-integer content" is
        // invalid freshness information, which a cache considers stale.
        argument
            .as_deref()
            .and_then(delta_seconds)
            .unwrap_or(Duration::ZERO)
    } else {
        let expires = headers.get(EXPIRES)?;
        // NOTE: RFC 9111 §5.3, an invalid Expires, "especially the value
        // "0"", is a time in the past; §4.2.1, the Date or else the time
        // the response was received.
        let expires = http_date(expires.to_str().ok()).unwrap_or(SystemTime::UNIX_EPOCH);
        let date = date(headers).unwrap_or(received);
        expires.duration_since(date).unwrap_or(Duration::ZERO)
    };
    Some(lifetime.saturating_sub(age(headers, received)))
}

/// Returns the response's corrected initial age (RFC 9111 §4.2.3): the
/// larger of its apparent age and its `Age` (§5.1), the delay of the
/// response itself left out, as a call takes at most its timeout.
fn age(headers: &HeaderMap, received: SystemTime) -> Duration {
    let apparent = date(headers)
        .and_then(|date| received.duration_since(date).ok())
        .unwrap_or(Duration::ZERO);
    // NOTE: RFC 9111 §5.1, the first member of a list-based Age, and an
    // invalid one ignored.
    let corrected = headers
        .get(AGE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .and_then(|value| delta_seconds(value.trim()))
        .unwrap_or(Duration::ZERO);
    apparent.max(corrected)
}

/// Returns the `Date` of the response (RFC 9110 §6.6.1).
fn date(headers: &HeaderMap) -> Option<SystemTime> {
    http_date(headers.get(DATE).and_then(|value| value.to_str().ok()))
}

/// Returns the timestamp `value` names in any of the three HTTP-date
/// formats a recipient MUST accept (RFC 9110 §5.6.7).
fn http_date(value: Option<&str>) -> Option<SystemTime> {
    // NOTE: RFC 9110 §5.6.7, an HTTP-date that does not parse is no date;
    // each caller says what that means.
    value.and_then(|value| httpdate::parse_http_date(value.trim()).ok())
}

/// Returns the delta-seconds `value` (RFC 9111 §1.2.2), one too large for
/// the recipient taken as 2^31.
fn delta_seconds(value: &str) -> Option<Duration> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let seconds = value
        .parse::<u64>()
        .map_or(DELTA_SECONDS_CEILING, |seconds| {
            seconds.min(DELTA_SECONDS_CEILING)
        });
    Some(Duration::from_secs(seconds))
}

/// Returns the directives of every `Cache-Control` field line (RFC 9111
/// §5.2), each name with its argument, a quoted-string argument unquoted;
/// a directive that repeats keeps its first occurrence (§4.2.1).
fn directives(headers: &HeaderMap) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    for line in headers.get_all(CACHE_CONTROL) {
        // NOTE: RFC 9110 §5.5, a field value that is no visible ASCII carries
        // no directive this cache reads.
        let Ok(line) = line.to_str() else { continue };
        for item in split_list(line) {
            let (name, argument) = match item.split_once('=') {
                Some((name, argument)) => (name.trim(), Some(unquoted(argument.trim()))),
                None => (item.trim(), None),
            };
            if name.is_empty() || out.iter().any(|(seen, _)| seen.eq_ignore_ascii_case(name)) {
                continue;
            }
            out.push((name.to_owned(), argument));
        }
    }
    out
}

/// Returns the members of the list `line` (RFC 9110 §5.6.1), split at each
/// comma outside a quoted-string (§5.6.4).
fn split_list(line: &str) -> Vec<&str> {
    let mut members = Vec::new();
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    for (at, character) in line.char_indices() {
        match character {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ',' if !quoted => {
                members.push(line.get(start..at).unwrap_or_default());
                start = at + 1;
            }
            _ => {}
        }
    }
    members.push(line.get(start..).unwrap_or_default());
    members
        .into_iter()
        .filter(|member| !member.trim().is_empty())
        .collect()
}

/// Returns `argument` without its quotes and with each quoted-pair
/// resolved when it is a quoted-string (RFC 9110 §5.6.4), else as it is.
fn unquoted(argument: &str) -> String {
    let Some(inner) = argument
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    else {
        return argument.to_owned();
    };
    let mut out = String::with_capacity(inner.len());
    let mut escaped = false;
    for character in inner.chars() {
        if escaped || character != '\\' {
            out.push(character);
            escaped = false;
        } else {
            escaped = true;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use http::HeaderMap;
    use http::header::{AGE, CACHE_CONTROL, DATE, EXPIRES, HeaderValue};

    use super::remaining;

    fn headers(fields: &[(http::header::HeaderName, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in fields {
            headers.append(name, HeaderValue::from_str(value).expect("a field value"));
        }
        headers
    }

    fn at(date: &str) -> SystemTime {
        httpdate::parse_http_date(date).expect("an HTTP-date")
    }

    const NOW: &str = "Tue, 01 Dec 2026 12:00:00 GMT";

    #[test]
    fn max_age_is_the_lifetime_and_comes_before_expires() {
        // NOTE: RFC 9111 §4.2.1, max-age is used before Expires, and §5.3 has
        // Expires ignored beside it.
        let answer = headers(&[
            (CACHE_CONTROL, "public, max-age=300"),
            (EXPIRES, "Tue, 01 Dec 2026 13:00:00 GMT"),
        ]);
        assert_eq!(Some(Duration::from_secs(300)), remaining(&answer, at(NOW)));
        let quoted = headers(&[(CACHE_CONTROL, "Max-Age=\"120\"")]);
        assert_eq!(Some(Duration::from_secs(120)), remaining(&quoted, at(NOW)));
    }

    #[test]
    fn no_store_and_an_unqualified_no_cache_leave_no_freshness() {
        // NOTE: RFC 9111 §5.2.2.5 and §5.2.2.4; §4.2.1, the most restrictive
        // of conflicting directives.
        for value in ["no-store", "max-age=600, no-cache", "NO-CACHE"] {
            let answer = headers(&[(CACHE_CONTROL, value)]);
            assert_eq!(Some(Duration::ZERO), remaining(&answer, at(NOW)), "{value}");
        }
        let qualified = headers(&[(CACHE_CONTROL, "no-cache=\"set-cookie, x-a\", max-age=60")]);
        assert_eq!(
            Some(Duration::from_secs(60)),
            remaining(&qualified, at(NOW))
        );
    }

    #[test]
    fn an_invalid_max_age_is_stale_and_a_huge_one_is_capped() {
        // NOTE: RFC 9111 §4.2.1 (invalid content is stale) and §1.2.2 (2^31).
        let invalid = headers(&[(CACHE_CONTROL, "max-age=5.5")]);
        assert_eq!(Some(Duration::ZERO), remaining(&invalid, at(NOW)));
        let huge = headers(&[(CACHE_CONTROL, "max-age=99999999999999999999999")]);
        assert_eq!(
            Some(Duration::from_secs(2_147_483_648)),
            remaining(&huge, at(NOW))
        );
        let repeated = headers(&[(CACHE_CONTROL, "max-age=10"), (CACHE_CONTROL, "max-age=99")]);
        assert_eq!(Some(Duration::from_secs(10)), remaining(&repeated, at(NOW)));
    }

    #[test]
    fn expires_counts_from_the_date_and_an_invalid_one_has_expired() {
        // NOTE: RFC 9111 §4.2.1 (Expires minus Date) and §5.3 ("0" expired);
        // RFC 9110 §5.6.7, all three HTTP-date formats.
        let answer = headers(&[
            (DATE, "Tue, 01 Dec 2026 11:59:00 GMT"),
            (EXPIRES, "Tuesday, 01-Dec-26 12:09:00 GMT"),
        ]);
        assert_eq!(Some(Duration::from_secs(540)), remaining(&answer, at(NOW)));
        let undated = headers(&[(EXPIRES, "Tue Dec  1 12:05:00 2026")]);
        assert_eq!(Some(Duration::from_secs(300)), remaining(&undated, at(NOW)));
        let invalid = headers(&[(EXPIRES, "0")]);
        assert_eq!(Some(Duration::ZERO), remaining(&invalid, at(NOW)));
    }

    #[test]
    fn the_age_it_arrived_with_is_taken_off() {
        // NOTE: RFC 9111 §4.2.3, the larger of the apparent age and Age.
        let aged = headers(&[(CACHE_CONTROL, "max-age=300"), (AGE, "100, 7")]);
        assert_eq!(Some(Duration::from_secs(200)), remaining(&aged, at(NOW)));
        let dated = headers(&[
            (CACHE_CONTROL, "max-age=300"),
            (DATE, "Tue, 01 Dec 2026 11:58:00 GMT"),
            (AGE, "60"),
        ]);
        assert_eq!(Some(Duration::from_secs(180)), remaining(&dated, at(NOW)));
        let invalid_age = headers(&[(CACHE_CONTROL, "max-age=300"), (AGE, "soon")]);
        assert_eq!(
            Some(Duration::from_secs(300)),
            remaining(&invalid_age, at(NOW))
        );
    }

    #[test]
    fn a_response_without_an_expiration_time_has_none() {
        // NOTE: RFC 9111 §4.2.1, the last rule: no explicit expiration time.
        let plain = headers(&[(CACHE_CONTROL, "public, must-revalidate")]);
        assert_eq!(None, remaining(&plain, at(NOW)));
        assert_eq!(None, remaining(&HeaderMap::new(), at(NOW)));
    }
}
