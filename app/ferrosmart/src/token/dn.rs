// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The comparison of a certificate's subject with the distinguished name a
//! `tls_client_auth` client registers in its RFC 4514 string form (RFC 8705
//! §2.1.2), by the `distinguishedNameMatch` rule RFC 8705 §2.1 names (RFC
//! 4517 §4.2.15) with each value compared as RFC 5280 §7.1 says: prepared by
//! the LDAP `StringPrep` profile of RFC 4518 and matched by `caseIgnoreMatch`
//! (RFC 4517 §4.2.11).
//!
//! A comparison that RFC 4518 leaves Undefined (a prohibited code point, a
//! value that is no string this module reads) matches nothing.

use unicode_normalization::UnicodeNormalization as _;
use unicode_normalization::char::is_combining_mark;
use x509_parser::asn1_rs::Any;
use x509_parser::asn1_rs::FromDer as _;
use x509_parser::x509::{AttributeTypeAndValue, X509Name};

/// One attribute value assertion: the attribute type's OID in dotted form
/// and its value.
#[derive(Debug, PartialEq, Eq)]
struct Ava {
    /// The attribute type.
    oid: String,
    /// The value.
    value: AvaValue,
}

/// The value of an attribute value assertion.
#[derive(Debug, PartialEq, Eq)]
enum AvaValue {
    /// A character string, prepared by RFC 4518 for `caseIgnoreMatch`, or
    /// `None` where the preparation is Undefined.
    Prepared(Option<String>),
    /// The BER encoding of a value the RFC 4514 `hexstring` form names (§3),
    /// as its tag and contents.
    Encoded(u32, Vec<u8>),
}

/// Returns whether the certificate subject `subject` matches the RFC 4514
/// string `registered`.
pub(super) fn matches(subject: &X509Name<'_>, registered: &str) -> bool {
    let Some(mut expected) = parse(registered) else {
        return false;
    };
    // NOTE: RFC 4514 §2.1, the string lists the RDNs from the last one of the
    // RDNSequence to the first.
    expected.reverse();
    let presented: Vec<Vec<&AttributeTypeAndValue<'_>>> =
        subject.iter().map(|rdn| rdn.iter().collect()).collect();
    presented.len() == expected.len()
        && presented
            .iter()
            .zip(&expected)
            .all(|(held, wanted)| same_rdn(held, wanted))
}

/// Returns whether the certificate RDN `held` is the RDN `wanted`: as many
/// AVAs, each of `wanted` the same as the AVA of `held` with its type, in
/// any order (RFC 4517 §4.2.15).
fn same_rdn(held: &[&AttributeTypeAndValue<'_>], wanted: &[Ava]) -> bool {
    held.len() == wanted.len()
        && wanted.iter().all(|ava| {
            held.iter()
                .find(|attribute| attribute.attr_type().to_id_string() == ava.oid)
                .is_some_and(|attribute| same_value(attribute, &ava.value))
        })
}

/// Returns whether the certificate's attribute holds `wanted`.
fn same_value(attribute: &AttributeTypeAndValue<'_>, wanted: &AvaValue) -> bool {
    match wanted {
        AvaValue::Prepared(Some(wanted)) => attribute
            .as_str()
            .ok()
            .and_then(prepared)
            .is_some_and(|held| held == *wanted),
        AvaValue::Prepared(None) => false,
        AvaValue::Encoded(tag, contents) => {
            let value = attribute.attr_value();
            value.tag().0 == *tag && value.as_bytes() == contents.as_slice()
        }
    }
}

/// Returns the RDNs of the RFC 4514 string `dn` (§3), each a list of AVAs,
/// in the order the string writes them; `None` for a string the grammar
/// refuses or an attribute type it does not name.
fn parse(dn: &str) -> Option<Vec<Vec<Ava>>> {
    let mut rdns = vec![Vec::new()];
    let mut chars = dn.chars().peekable();
    loop {
        let mut descriptor = String::new();
        loop {
            match chars.next()? {
                '=' => break,
                character => descriptor.push(character),
            }
        }
        let oid = attribute_type(descriptor.trim())?;
        let (value, separator) = if chars.peek() == Some(&'#') {
            chars.next();
            hexstring(&mut chars)?
        } else {
            string(&mut chars)?
        };
        rdns.last_mut()?.push(Ava { oid, value });
        match separator {
            Some(',') => rdns.push(Vec::new()),
            Some(_) => {}
            None => return Some(rdns),
        }
    }
}

/// Returns the OID of the attribute type `descriptor`: one of the
/// descriptors RFC 4514 §3 has every implementation recognize, compared
/// without case ("Short names are case insensitive", RFC 4512 §1.4), or a
/// `numericoid`.
fn attribute_type(descriptor: &str) -> Option<String> {
    let known = [
        ("CN", "2.5.4.3"),
        ("L", "2.5.4.7"),
        ("ST", "2.5.4.8"),
        ("O", "2.5.4.10"),
        ("OU", "2.5.4.11"),
        ("C", "2.5.4.6"),
        ("STREET", "2.5.4.9"),
        ("DC", "0.9.2342.19200300.100.1.25"),
        ("UID", "0.9.2342.19200300.100.1.1"),
    ];
    if let Some((_, oid)) = known
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(descriptor))
    {
        return Some((*oid).to_owned());
    }
    // NOTE: RFC 4512 §1.4, numericoid = number 1*( DOT number ).
    let numeric = descriptor.split('.').count() > 1
        && descriptor
            .split('.')
            .all(|arc| !arc.is_empty() && arc.bytes().all(|byte| byte.is_ascii_digit()));
    numeric.then(|| descriptor.to_owned())
}

/// Reads a `string` value (RFC 4514 §3) up to its separator, each `pair`
/// replaced by what it stands for, and returns it prepared, with the
/// separator that ended it (`None` at the end of the string).
fn string(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) -> Option<(AvaValue, Option<char>)> {
    let mut octets = Vec::new();
    let mut separator = None;
    while let Some(character) = chars.next() {
        match character {
            ',' | '+' => {
                separator = Some(character);
                break;
            }
            '\\' => {
                let next = chars.next()?;
                if next.is_ascii_hexdigit() {
                    let low = chars.next()?;
                    let pair: String = [next, low].iter().collect();
                    octets.push(u8::from_str_radix(&pair, 16).ok()?);
                } else {
                    let mut buffer = [0; 4];
                    octets.extend_from_slice(next.encode_utf8(&mut buffer).as_bytes());
                }
            }
            _ => {
                let mut buffer = [0; 4];
                octets.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
            }
        }
    }
    let value = String::from_utf8(octets).ok()?;
    Some((AvaValue::Prepared(prepared(&value)), separator))
}

/// Reads a `hexstring` value (RFC 4514 §3) up to its separator: the BER
/// encoding its hex pairs spell, as the tag and contents of one value.
fn hexstring(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) -> Option<(AvaValue, Option<char>)> {
    let mut digits = String::new();
    let mut separator = None;
    for character in chars.by_ref() {
        match character {
            ',' | '+' => {
                separator = Some(character);
                break;
            }
            _ => digits.push(character),
        }
    }
    let digits = digits.trim_end();
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return None;
    }
    let octets = (0..digits.len())
        .step_by(2)
        .map(|at| {
            digits
                .get(at..at + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect::<Option<Vec<u8>>>()?;
    let (rest, any) = Any::from_der(&octets).ok()?;
    rest.is_empty().then(|| {
        (
            AvaValue::Encoded(any.tag().0, any.as_bytes().to_vec()),
            separator,
        )
    })
}

/// Returns `value` prepared by the six steps of RFC 4518 §2 for
/// `caseIgnoreMatch`, or `None` where the preparation fails ("Failure in
/// any step causes the assertion to evaluate to Undefined").
fn prepared(value: &str) -> Option<String> {
    // NOTE: RFC 4518 §2.1, a Rust string is Unicode already; §2.2 maps, case
    // folding per RFC 3454 Table B.2 (`stringprep::tables::case_fold_for_nfkc`).
    let mapped: String = value
        .chars()
        .filter(|&character| !mapped_to_nothing(character))
        .flat_map(|character| {
            let space = mapped_to_space(character);
            stringprep::tables::case_fold_for_nfkc(if space { ' ' } else { character })
        })
        .collect();
    // NOTE: RFC 4518 §2.3, Unicode Normalization Form KC.
    let normalized: String = mapped.nfkc().collect();
    // NOTE: RFC 4518 §2.4, RFC 3454 Tables A.1, C.8, C.3, C.4 and C.5 and U+FFFD are
    // prohibited; §2.5, bidirectional characters are ignored.
    let prohibited = normalized.chars().any(|character| {
        stringprep::tables::unassigned_code_point(character)
            || stringprep::tables::change_display_properties_or_deprecated(character)
            || stringprep::tables::private_use(character)
            || stringprep::tables::non_character_code_point(character)
            || stringprep::tables::surrogate_code(character)
            || character == '\u{FFFD}'
    });
    if prohibited {
        return None;
    }
    Some(insignificant_spaces(&normalized))
}

/// Returns whether RFC 4518 §2.2 maps `character` to nothing: the soft
/// hyphens, the combining grapheme joiner, the variation selectors, the
/// object replacement character, the control and format code points it
/// lists, and the zero width space.
fn mapped_to_nothing(character: char) -> bool {
    matches!(
        character,
        '\u{00AD}'
            | '\u{1806}'
            | '\u{034F}'
            | '\u{180B}'..='\u{180D}'
            // NOTE: RFC 4518 §2.2 writes "FF00-FE0F", an empty range; the
            // variation selectors are U+FE00 to U+FE0F.
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FFFC}'
            | '\u{0000}'..='\u{0008}'
            | '\u{000E}'..='\u{001F}'
            | '\u{007F}'..='\u{0084}'
            | '\u{0086}'..='\u{009F}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{180E}'
            | '\u{200C}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2063}'
            | '\u{206A}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
            | '\u{200B}'
    )
}

/// Returns whether RFC 4518 §2.2 maps `character` to SPACE: the tabulations,
/// line ends and NEL, and every separator code point it lists.
fn mapped_to_space(character: char) -> bool {
    matches!(
        character,
        '\u{0009}'..='\u{000D}'
            | '\u{0085}'
            | '\u{0020}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'..='\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
    )
}

/// Returns `value` with the insignificant spaces of an attribute value
/// handled as RFC 4518 §2.6.1 says: two SPACEs for a value of spaces alone,
/// else one SPACE at each end and two for each inner run of spaces, a space
/// being a SPACE followed by no combining mark.
fn insignificant_spaces(value: &str) -> String {
    let characters: Vec<char> = value.chars().collect();
    let is_space = |at: usize| {
        characters.get(at) == Some(&' ')
            && !characters
                .get(at + 1)
                .is_some_and(|&next| is_combining_mark(next))
    };
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    for (at, character) in characters.iter().enumerate() {
        if is_space(at) {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
        } else {
            word.push(*character);
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    if words.is_empty() {
        return String::from("  ");
    }
    format!(" {} ", words.join("  "))
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
    use x509_parser::certificate::X509Certificate;
    use x509_parser::prelude::FromDer as _;

    use super::{insignificant_spaces, matches, prepared};

    /// Returns the DER of a certificate whose subject is `rdns`, the first
    /// RDN first.
    fn certificate(rdns: &[(DnType, &str)]) -> Vec<u8> {
        let mut params = CertificateParams::default();
        let mut name = DistinguishedName::new();
        for (kind, value) in rdns {
            name.push(kind.clone(), *value);
        }
        params.distinguished_name = name;
        let key = KeyPair::generate().expect("a key");
        params
            .self_signed(&key)
            .expect("a certificate")
            .der()
            .to_vec()
    }

    fn holds(der: &[u8], registered: &str) -> bool {
        let (_, parsed) = X509Certificate::from_der(der).expect("the certificate parses");
        matches(parsed.subject(), registered)
    }

    #[test]
    fn case_and_insignificant_spaces_do_not_tell_two_names_apart() {
        // NOTE: RFC 5280 §7.1, caseIgnoreMatch after RFC 4518 with its insignificant
        // space handling (§2.6.1).
        let der = certificate(&[
            (DnType::CountryName, "BE"),
            (DnType::OrganizationName, "Synthetic  Hospital"),
            (DnType::CommonName, "Client One"),
        ]);
        assert!(holds(&der, "CN=Client One,O=Synthetic  Hospital,C=BE"));
        assert!(holds(&der, "cn=CLIENT ONE,o=synthetic hospital,c=be"));
        assert!(holds(&der, "CN=Client   One,O=Synthetic Hospital ,C=BE"));
        assert!(holds(&der, "CN=Client\\20One,O=Synthetic Hospital,C=BE"));
        assert!(holds(&der, "2.5.4.3=client one,O=Synthetic Hospital,C=BE"));
        assert!(!holds(&der, "CN=ClientOne,O=Synthetic Hospital,C=BE"));
        assert!(!holds(&der, "CN=Client Two,O=Synthetic Hospital,C=BE"));
    }

    #[test]
    fn the_rdns_compare_by_position_and_their_count() {
        // NOTE: RFC 4517 §4.2.15, the same number of RDNs, the same by position.
        let der = certificate(&[
            (DnType::CountryName, "BE"),
            (DnType::CommonName, "Client One"),
        ]);
        assert!(holds(&der, "CN=Client One,C=BE"));
        assert!(!holds(&der, "C=BE,CN=Client One"));
        assert!(!holds(&der, "CN=Client One"));
        assert!(!holds(&der, "CN=Client One,O=Hospital,C=BE"));
        assert!(!holds(&der, "CN=Client One,XX=BE"));
        assert!(!holds(&der, "CN=Client One,C"));
    }

    #[test]
    fn the_avas_of_a_multi_valued_rdn_match_in_any_order() {
        // NOTE: RFC 4517 §4.2.15, "The order of the AVAs is not significant": one
        // RDN of CN=a and O=b, as DER.
        let der = [
            0x30, 0x16, 0x31, 0x14, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, 0x61,
            0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x01, 0x62,
        ];
        let (_, name) = x509_parser::x509::X509Name::from_der(&der).expect("the name parses");
        assert!(matches(&name, "CN=a+O=b"));
        assert!(matches(&name, "O=B+CN=A"));
        assert!(!matches(&name, "CN=a"));
        assert!(!matches(&name, "CN=a,O=b"));
        assert!(!matches(&name, "CN=a+O=c"));
    }

    #[test]
    fn a_hexstring_value_matches_the_encoding_it_spells() {
        // NOTE: RFC 4514 §3, a hexstring is the BER encoding of the value: here the
        // PrintableString (tag 19) "BE" of one RDN C=BE, as DER.
        let der = [
            0x30, 0x0D, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x42,
            0x45,
        ];
        let (_, name) = x509_parser::x509::X509Name::from_der(&der).expect("the name parses");
        assert!(matches(&name, "C=#13024245"));
        assert!(matches(&name, "C=be"));
        assert!(
            !matches(&name, "C=#0C024245"),
            "a UTF8String is another encoding"
        );
        assert!(!matches(&name, "C=#13024246"));
        assert!(!matches(&name, "C=#130242"));
    }

    #[test]
    fn the_preparation_maps_folds_and_refuses_as_rfc_4518_says() {
        // NOTE: RFC 4518 §2.2 to §2.6.1.
        assert_eq!(Some(String::from(" foo  bar ")), prepared("foo bar  "));
        assert_eq!(Some(String::from(" strasse ")), prepared("STRASSE"));
        assert_eq!(prepared("Stra\u{00DF}e"), prepared("STRASSE"));
        assert_eq!(prepared("a\u{00AD}b"), prepared("ab"));
        assert_eq!(prepared("a\u{00A0}b"), prepared("a b"));
        assert_eq!(prepared("\u{FB01}"), prepared("fi"));
        assert_eq!(None, prepared("a\u{E000}b"), "private use");
        assert_eq!(None, prepared("a\u{FFFD}"), "replacement character");
        assert_eq!("  ", insignificant_spaces("   "));
        assert_eq!(" a  b ", insignificant_spaces("a b"));
    }
}
