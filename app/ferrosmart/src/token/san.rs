// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The comparison of a certificate's subject alternative name with the one
//! a `tls_client_auth` client registers (RFC 8705 §2.1.2), by the rules of
//! RFC 5280 §7 with §7.2 and §7.5 as RFC 9549 §2.3 and §2.5 replace them.
//!
//! RFC 8705 §2.1.2 registers the value of the entry itself, and each of
//! these entries is an `IA5String` (RFC 5280 §4.2.1.6) whose internationalized
//! domain names are carried as A-labels (RFC 9549 §2.3), so a registered
//! value is compared as ASCII and one with any other character matches no
//! certificate.

/// Returns whether the dNSName `presented` matches `registered`: "a
/// case-insensitive exact match on the entire DNS name" (RFC 5280 §7.2, as
/// RFC 9549 §2.3 replaces it).
pub(super) fn dns_matches(presented: &str, registered: &str) -> bool {
    presented.eq_ignore_ascii_case(registered)
}

/// Returns whether the rfc822Name `presented` matches `registered`: the
/// local-part an exact match and the host-part a case-insensitive ASCII
/// one (RFC 5280 §7.5.1, as RFC 9549 §2.5 replaces §7.5).
pub(super) fn email_matches(presented: &str, registered: &str) -> bool {
    // NOTE: RFC 5280 §4.2.1.6, an rfc822Name is a Mailbox, whose domain holds
    // no "@", so the last "@" separates the local-part from the host-part.
    match (presented.rsplit_once('@'), registered.rsplit_once('@')) {
        (Some((local, host)), Some((expected_local, expected_host))) => {
            local == expected_local && host.eq_ignore_ascii_case(expected_host)
        }
        _ => presented == registered,
    }
}

/// Returns whether the uniformResourceIdentifier `presented` matches
/// `registered`: each prepared as RFC 5280 §7.4 says, then "a
/// case-sensitive exact match".
pub(super) fn uri_matches(presented: &str, registered: &str) -> bool {
    match (prepared(presented), prepared(registered)) {
        (Some(presented), Some(registered)) => presented == registered,
        // NOTE: RFC 5280 §4.2.1.6, the name "MUST NOT be a relative URI"; one
        // without a scheme is no URI to normalize and is compared as it is.
        _ => presented == registered,
    }
}

/// Returns `uri` prepared for comparison by RFC 5280 §7.4 steps 2 to 5,
/// or `None` when it has no scheme (RFC 3986 §3).
///
/// Step 1, the conversion of an IDN to A-labels, has nothing to do on an
/// ASCII value, and a value that is not ASCII matches no `IA5String`.
fn prepared(uri: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once(':')?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return None;
    }
    // NOTE: RFC 3987 §5.3.2.1, the scheme is case insensitive (step 2).
    let scheme = scheme.to_ascii_lowercase();
    let (rest, fragment) = match rest.split_once('#') {
        Some((rest, fragment)) => (rest, Some(fragment)),
        None => (rest, None),
    };
    let (rest, query) = match rest.split_once('?') {
        Some((rest, query)) => (rest, Some(query)),
        None => (rest, None),
    };
    let (authority, path) = match rest.strip_prefix("//") {
        Some(hierarchical) => {
            let end = hierarchical.find('/').unwrap_or(hierarchical.len());
            let (authority, path) = hierarchical.split_at(end);
            (Some(authority), path)
        }
        None => (None, rest),
    };
    let default_port = default_port(&scheme);
    let mut out = scheme;
    out.push(':');
    if let Some(authority) = authority {
        out.push_str("//");
        out.push_str(&prepared_authority(authority, default_port));
    }
    let mut path = removed_dot_segments(&percent_normalized(path));
    // NOTE: RFC 3987 §5.3.3, under a recognized scheme an empty path with an
    // authority is "/" (step 5).
    if default_port.is_some() && authority.is_some() && path.is_empty() {
        path.push('/');
    }
    out.push_str(&path);
    if let Some(query) = query {
        out.push('?');
        out.push_str(&percent_normalized(query));
    }
    if let Some(fragment) = fragment {
        out.push('#');
        out.push_str(&percent_normalized(fragment));
    }
    Some(out)
}

/// Returns the default port of a scheme RFC 5280 §7.4 has every
/// implementation normalize by its scheme (step 5), `None` for any other.
fn default_port(scheme: &str) -> Option<&'static str> {
    match scheme {
        // NOTE: RFC 9110 §4.2.1 and §4.2.2, TCP port 80 and 443.
        "http" => Some("80"),
        "https" => Some("443"),
        // NOTE: RFC 4516 §3, "The default LDAP port is TCP port 389".
        "ldap" => Some("389"),
        // NOTE: RFC 959 §8, FTP "is assigned the service port 21".
        "ftp" => Some("21"),
        _ => None,
    }
}

/// Returns `authority` with its host in lower case (RFC 3987 §5.3.2.1,
/// step 2), its percent-encodings normalized (step 3), and, under a scheme
/// with `default_port`, an empty port or that port removed (RFC 3987
/// §5.3.3, step 5).
fn prepared_authority(authority: &str, default_port: Option<&str>) -> String {
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((userinfo, host_port)) => (Some(userinfo), host_port),
        None => (None, authority),
    };
    // NOTE: RFC 3986 §3.2.2, an IP literal is bracketed, so its own colons are no
    // port delimiter.
    let port_at = if host_port.starts_with('[') {
        host_port.find("]:").map(|end| end + 1)
    } else {
        host_port.rfind(':')
    };
    let (host, port) = match port_at {
        Some(at) => (
            host_port.get(..at).unwrap_or(host_port),
            host_port.get(at + 1..),
        ),
        None => (host_port, None),
    };
    let mut out = String::new();
    if let Some(userinfo) = userinfo {
        out.push_str(&percent_normalized(userinfo));
        out.push('@');
    }
    out.push_str(&percent_normalized(host).to_ascii_lowercase());
    if let Some(port) = port {
        let elided =
            default_port.is_some_and(|default_port| port.is_empty() || port == default_port);
        if !elided {
            out.push(':');
            out.push_str(port);
        }
    }
    out
}

/// Returns `part` with each percent-encoding of an unreserved character
/// decoded and every other one in upper case (RFC 3987 §5.3.2.1 and
/// §5.3.2.3; RFC 3986 §2.3, step 3).
fn percent_normalized(part: &str) -> String {
    let bytes = part.as_bytes();
    let mut out = String::with_capacity(part.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let encoded = (byte == b'%')
            .then(|| bytes.get(at + 1..at + 3))
            .flatten()
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok().map(|octet| (hex, octet)));
        match encoded {
            Some((_, octet))
                if octet.is_ascii_alphanumeric() || matches!(octet, b'-' | b'.' | b'_' | b'~') =>
            {
                out.push(char::from(octet));
                at += 3;
            }
            Some((hex, _)) => {
                out.push('%');
                out.push_str(&hex.to_ascii_uppercase());
                at += 3;
            }
            None => {
                out.push(char::from(byte));
                at += 1;
            }
        }
    }
    out
}

/// Returns `path` with its dot-segments removed by the algorithm of RFC
/// 3986 §5.2.4 (RFC 3987 §5.3.2.4, step 4).
fn removed_dot_segments(path: &str) -> String {
    let mut input = path;
    let mut out = String::with_capacity(path.len());
    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix("../") {
            input = rest;
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest;
        } else if input.starts_with("/./") {
            input = input.get(2..).unwrap_or_default();
        } else if input == "/." {
            input = "/";
        } else if input.starts_with("/../") || input == "/.." {
            input = if input == "/.." {
                "/"
            } else {
                input.get(3..).unwrap_or_default()
            };
            let cut = out.rfind('/').unwrap_or(0);
            out.truncate(cut);
        } else if input == "." || input == ".." {
            input = "";
        } else {
            let start = usize::from(input.starts_with('/'));
            let end = input
                .get(start..)
                .and_then(|tail| tail.find('/'))
                .map_or(input.len(), |offset| start + offset);
            out.push_str(input.get(..end).unwrap_or(input));
            input = input.get(end..).unwrap_or_default();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{dns_matches, email_matches, prepared, removed_dot_segments, uri_matches};

    #[test]
    fn a_dns_name_matches_without_case_and_only_whole() {
        // NOTE: RFC 5280 §7.2 (RFC 9549 §2.3), a case-insensitive exact match.
        assert!(dns_matches("MTLS.Example.ORG", "mtls.example.org"));
        assert!(dns_matches(
            "xn--bcher-kva.example",
            "XN--BCHER-KVA.example"
        ));
        assert!(!dns_matches("a.mtls.example.org", "mtls.example.org"));
        assert!(!dns_matches("mtls.example.org", "bücher.example"));
    }

    #[test]
    fn an_email_matches_its_host_without_case_and_its_local_part_exactly() {
        // NOTE: RFC 5280 §7.5.1 (RFC 9549 §2.5): local-part exact, host-part without case.
        assert!(email_matches("client@Example.ORG", "client@example.org"));
        assert!(!email_matches("Client@example.org", "client@example.org"));
        assert!(!email_matches("client@example.org", "client@example.net"));
        assert!(email_matches("\"a@b\"@example.org", "\"a@b\"@EXAMPLE.org"));
        assert!(!email_matches("client", "client@example.org"));
    }

    #[test]
    fn a_uri_matches_its_scheme_and_host_without_case_and_the_rest_exactly() {
        // NOTE: RFC 5280 §7.4 step 2, scheme and host in lower case, then an exact match.
        assert!(uri_matches(
            "HTTPS://Client.Example.ORG/app",
            "https://client.example.org/app"
        ));
        assert!(!uri_matches(
            "https://client.example.org/App",
            "https://client.example.org/app"
        ));
        assert!(!uri_matches(
            "https://user@client.example.org/",
            "https://User@client.example.org/"
        ));
        assert!(uri_matches("urn:Example:client", "URN:Example:client"));
        assert!(!uri_matches("urn:example:client", "urn:Example:client"));
    }

    #[test]
    fn percent_encodings_paths_and_default_ports_are_normalized() {
        // NOTE: RFC 5280 §7.4 steps 3 to 5, by RFC 3987 §5.3.2.3, §5.3.2.4 and §5.3.3.
        let same = [
            ("http://example.com", "http://example.com:80/"),
            ("http://example.com/", "http://example.com:/"),
            ("https://example.com:443/a", "https://EXAMPLE.com/a"),
            (
                "ldap://ldap.example.org:389/o=x",
                "ldap://ldap.example.org/o=x",
            ),
            ("ftp://ftp.example.org:21", "ftp://ftp.example.org/"),
            ("https://example.org/~user", "https://example.org/%7euser"),
            ("https://example.org/a%2fb", "https://example.org/a%2Fb"),
            (
                "https://example.org/a/./b/../b/%63",
                "https://example.org/a/b/c",
            ),
            ("https://[2001:DB8::1]:443/", "https://[2001:db8::1]/"),
        ];
        for (one, other) in same {
            assert!(uri_matches(one, other), "{one} and {other}");
        }
        let different = [
            ("https://example.com:8443/", "https://example.com/"),
            ("https://example.com/?", "https://example.com/"),
            ("https://example.com/#", "https://example.com/"),
            ("https://example.org/a%2Fb", "https://example.org/a/b"),
            ("urn:x:client:80", "urn:x:client"),
            ("spiffe://example.org", "spiffe://example.org/"),
        ];
        for (one, other) in different {
            assert!(!uri_matches(one, other), "{one} and {other}");
        }
        assert_eq!(
            Some(String::from("https://[2001:db8::1]:8443/")),
            prepared("https://[2001:DB8::1]:8443")
        );
    }

    #[test]
    fn dot_segments_are_removed_as_rfc_3986_says() {
        // NOTE: RFC 3986 §5.2.4, the worked examples of the section.
        assert_eq!("/a/g", removed_dot_segments("/a/b/c/./../../g"));
        assert_eq!("mid/6", removed_dot_segments("mid/content=5/../6"));
        assert_eq!("/", removed_dot_segments("/.."));
        assert_eq!("", removed_dot_segments(".."));
    }
}
