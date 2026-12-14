// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! Mutual-TLS client authentication (RFC 8705 §2).
//!
//! A `tls_client_auth` client authenticates by the subject its certificate
//! holds (§2.1), a `self_signed_tls_client_auth` client by the certificate
//! its JWK Set registers (§2.2).

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

use base64::Engine as _;
use serde_json::Value;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;

use crate::clients::{AuthMethod, Client, TlsSubject};
use crate::server::AppState;

use super::Refusal;
use super::dn;
use super::san;

/// Authenticates `client`, a mutual-TLS client, by `leaf`, the DER of the
/// connection's certificate, which the listener verified against its client
/// CAs (RFC 8705 §2.1, "The TLS handshake is utilized to validate the
/// client's possession of the private key").
///
/// # Errors
/// Returns `invalid_client` when the connection presented no certificate,
/// the certificate does not parse, or it is not the client's.
pub(crate) async fn authenticate(
    state: &AppState,
    client: &Client,
    leaf: Option<&[u8]>,
) -> Result<(), Refusal> {
    let leaf = leaf.ok_or(Refusal::client(
        "the connection presented no client certificate",
    ))?;
    let held = match client.auth_method {
        AuthMethod::TlsClientAuth => {
            let subject = client.tls_subject.as_ref().ok_or(Refusal::client(
                "the client registers no certificate subject",
            ))?;
            let (_, certificate) = x509_parser::parse_x509_certificate(leaf)
                .map_err(|_unparsed| Refusal::client("the client certificate does not parse"))?;
            holds(&certificate, subject)
        }
        AuthMethod::SelfSignedTlsClientAuth => registered(state, client, leaf).await?,
        _ => false,
    };
    if held {
        Ok(())
    } else {
        Err(Refusal::client(
            "the client certificate is not the client's",
        ))
    }
}

/// Returns whether `certificate` holds `subject` (RFC 8705 §2.1.2): the
/// subject DN by `distinguishedNameMatch` ([`dn`]), each subject alternative
/// name as RFC 5280 §7 says ([`san`]).
fn holds(certificate: &X509Certificate<'_>, subject: &TlsSubject) -> bool {
    if let TlsSubject::SubjectDn(expected) = subject {
        return dn::matches(certificate.subject(), expected);
    }
    let Ok(Some(names)) = certificate.subject_alternative_name() else {
        return false;
    };
    names
        .value
        .general_names
        .iter()
        .any(|name| match (subject, name) {
            (TlsSubject::SanDns(expected), GeneralName::DNSName(dns)) => {
                san::dns_matches(dns, expected)
            }
            (TlsSubject::SanUri(expected), GeneralName::URI(uri)) => {
                san::uri_matches(uri, expected)
            }
            (TlsSubject::SanEmail(expected), GeneralName::RFC822Name(email)) => {
                san::email_matches(email, expected)
            }
            // NOTE: RFC 8705 §2.1.2, the IP address is compared in binary form.
            (TlsSubject::SanIp(expected), GeneralName::IPAddress(octets)) => match *expected {
                std::net::IpAddr::V4(address) => *octets == address.octets(),
                std::net::IpAddr::V6(address) => *octets == address.octets(),
            },
            _ => false,
        })
}

/// Returns whether the client's JWK Set registers `leaf` as the first
/// certificate of a key's `x5c` (RFC 8705 §2.2; RFC 7517 §4.7).
async fn registered(state: &AppState, client: &Client, leaf: &[u8]) -> Result<bool, Refusal> {
    for refresh in [false, true] {
        let set = state
            .client_keys()
            .get(client, refresh)
            .await
            .map_err(|_unread| Refusal::client("the client's JWK Set cannot be read"))?;
        // NOTE: RFC 7517 §4.7, each x5c member is base64 (not base64url) DER.
        let found = set
            .get("keys")
            .and_then(Value::as_array)
            .is_some_and(|keys| {
                keys.iter().any(|key| {
                    key.get("x5c")
                        .and_then(Value::as_array)
                        .and_then(|chain| chain.first())
                        .and_then(Value::as_str)
                        .and_then(|der| base64::engine::general_purpose::STANDARD.decode(der).ok())
                        .is_some_and(|der| der == leaf)
                })
            });
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}
