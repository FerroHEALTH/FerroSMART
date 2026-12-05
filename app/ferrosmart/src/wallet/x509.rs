// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The X.509 certificate paths that authenticate an issuer.
//!
//! They authenticate a credential's issuer and the signer of its status
//! list: a chain from the JOSE header, leaf first, that ends at one of the
//! configured trust anchors (HAIP 1.0 §6.1.1, draft-ietf-oauth-sd-jwt-vc-13
//! §3.5).

use ferrohealth_smart::jws::algorithm::Algorithm;
use x509_parser::extensions::ParsedExtension;
use x509_parser::oid_registry::OID_EC_P256;
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};
use x509_parser::x509::AlgorithmIdentifier;

use super::VerifyingKey;

/// The object identifiers of the ML-DSA parameter sets, as the signature
/// algorithm and the key algorithm of a certificate (RFC 9881 §2).
const ML_DSA_OIDS: [(&str, Algorithm); 3] = [
    ("2.16.840.1.101.3.4.3.17", Algorithm::MlDsa44),
    ("2.16.840.1.101.3.4.3.18", Algorithm::MlDsa65),
    ("2.16.840.1.101.3.4.3.19", Algorithm::MlDsa87),
];

/// Why the configured anchors cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AnchorError {
    /// A file holds no PEM `CERTIFICATE` block, or one that is not a DER
    /// certificate.
    #[error("a trust anchor file holds no readable PEM certificate")]
    Unreadable,
    /// No anchor is configured.
    #[error("no trust anchor is configured")]
    None,
}

/// One trust anchor: a certificate whose key ends a path.
#[derive(Clone, PartialEq, Eq)]
struct Anchor {
    /// The certificate, DER.
    der: Vec<u8>,
}

/// The trust anchors of the PID providers.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Anchors {
    /// The anchors, in configuration order.
    anchors: Vec<Anchor>,
}

impl std::fmt::Debug for Anchors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Anchors")
            .field("count", &self.anchors.len())
            .finish()
    }
}

/// Returns the DER certificates of every PEM `CERTIFICATE` block of `pem`.
///
/// # Errors
/// Returns [`AnchorError::Unreadable`] when `pem` holds none, or one that is
/// not a DER certificate.
pub fn certificates(pem: &[u8]) -> Result<Vec<Vec<u8>>, AnchorError> {
    let mut found = Vec::new();
    for block in x509_parser::pem::Pem::iter_from_buffer(pem) {
        let block = block.map_err(|_unread| AnchorError::Unreadable)?;
        if block.label != "CERTIFICATE" {
            continue;
        }
        let (rest, _certificate) = X509Certificate::from_der(&block.contents)
            .map_err(|_malformed| AnchorError::Unreadable)?;
        if !rest.is_empty() {
            return Err(AnchorError::Unreadable);
        }
        found.push(block.contents);
    }
    if found.is_empty() {
        return Err(AnchorError::Unreadable);
    }
    Ok(found)
}

impl Anchors {
    /// Returns the anchors the PEM files `files` hold, each file one or more
    /// certificates.
    ///
    /// # Errors
    /// Returns [`AnchorError::Unreadable`] for a file of no readable
    /// certificate, and [`AnchorError::None`] when there is none at all.
    pub fn from_pem(files: &[Vec<u8>]) -> Result<Self, AnchorError> {
        let mut anchors = Vec::new();
        for file in files {
            anchors.extend(certificates(file)?.into_iter().map(|der| Anchor { der }));
        }
        if anchors.is_empty() {
            return Err(AnchorError::None);
        }
        Ok(Self { anchors })
    }

    /// Returns the anchors of the DER certificates `certificates`.
    #[must_use]
    pub fn from_der(certificates: Vec<Vec<u8>>) -> Self {
        Self {
            anchors: certificates.into_iter().map(|der| Anchor { der }).collect(),
        }
    }

    /// Returns these anchors and those of `other`.
    #[must_use]
    pub fn joined(&self, other: &Self) -> Self {
        let mut anchors = self.anchors.clone();
        anchors.extend(other.anchors.iter().cloned());
        Self { anchors }
    }

    /// Whether there is no anchor.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// Returns the base64url key identifier of each anchor that carries one,
    /// the values of a DCQL `aki` trusted authorities query (OpenID4VP 1.0
    /// §6.1.1.1).
    #[must_use]
    pub fn key_identifiers(&self) -> Vec<String> {
        self.anchors
            .iter()
            .filter_map(|anchor| {
                let (_, certificate) = X509Certificate::from_der(&anchor.der).ok()?;
                certificate.extensions().iter().find_map(|extension| {
                    match extension.parsed_extension() {
                        ParsedExtension::SubjectKeyIdentifier(identifier) => {
                            Some(super::encode(identifier.0))
                        }
                        _ => None,
                    }
                })
            })
            .collect()
    }

    /// Returns the P-256 or ML-DSA key of the leaf of `chain` (DER
    /// certificates, leaf first, the anchor left out) once every certificate is valid at
    /// `now` (seconds since the epoch), each is signed by the next, the
    /// last by an anchor, and every signer is a certificate authority whose
    /// key usage and path length admit the path.
    ///
    /// # Errors
    /// Returns [`PathError`] naming the first check that fails.
    pub fn verify(&self, chain: &[Vec<u8>], now: i64) -> Result<VerifyingKey, PathError> {
        let at = ASN1Time::from_timestamp(now).map_err(|_out_of_range| PathError::Time)?;
        let parsed = chain
            .iter()
            .map(|der| match X509Certificate::from_der(der) {
                Ok(([], certificate)) => Ok(certificate),
                _ => Err(PathError::Malformed),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let leaf = parsed.first().ok_or(PathError::Empty)?;
        // NOTE: HAIP 1.0 §6.1.1, the certificate that signs is never self-signed.
        if leaf.subject().as_raw() == leaf.issuer().as_raw() {
            return Err(PathError::SelfSigned);
        }
        // NOTE: ETSI TS 119 602 Table D.3, a listed certificate is trusted itself, so the path
        // ends at the first certificate an anchor equals.
        let direct = parsed.iter().position(|certificate| {
            self.anchors
                .iter()
                .any(|anchor| anchor.der == certificate.as_raw())
        });
        let path = parsed
            .get(..=direct.unwrap_or(parsed.len().saturating_sub(1)))
            .ok_or(PathError::Empty)?;
        for (index, certificate) in path.iter().enumerate() {
            if !certificate.validity().is_valid_at(at) {
                return Err(PathError::Expired);
            }
            if let Some(signer) = path.get(index + 1) {
                signed_by(certificate, signer)?;
                within_path_length(signer, path.get(1..=index).unwrap_or_default())?;
            }
        }
        if direct.is_some() {
            return leaf_key(leaf).ok_or(PathError::Key);
        }
        let last = path.last().ok_or(PathError::Empty)?;
        let anchored = self.anchors.iter().find_map(|anchor| {
            X509Certificate::from_der(&anchor.der)
                .ok()
                .filter(|(_, root)| {
                    root.validity().is_valid_at(at) && signed_by(last, root).is_ok()
                })
                .map(|(_, root)| root)
        });
        let root = anchored.ok_or(PathError::Unanchored)?;
        within_path_length(&root, path.get(1..).unwrap_or_default())?;
        leaf_key(leaf).ok_or(PathError::Key)
    }
}

/// Checks that `signer` is a certificate authority that names and signs
/// `certificate` (RFC 5280 §6.1.3).
fn signed_by(
    certificate: &X509Certificate<'_>,
    signer: &X509Certificate<'_>,
) -> Result<(), PathError> {
    if certificate.issuer().as_raw() != signer.subject().as_raw() {
        return Err(PathError::Issuer);
    }
    if !signer.is_ca() {
        return Err(PathError::NotAuthority);
    }
    // NOTE: RFC 5280 §4.2.1.3, a present keyUsage of a key that verifies certificate
    // signatures asserts keyCertSign.
    match signer.key_usage() {
        Ok(None) => {}
        Ok(Some(usage)) if usage.value.key_cert_sign() => {}
        Ok(Some(_)) => return Err(PathError::KeyUsage),
        Err(_malformed) => return Err(PathError::Malformed),
    }
    // NOTE: RFC 9881 §3, x509-parser verifies no ML-DSA signature, so aws-lc-rs checks
    // it with the signer's key, whose algorithm is the signature's parameter set.
    if let Some(algorithm) = ml_dsa(&certificate.signature_algorithm) {
        let spki = signer.public_key();
        let verified = ml_dsa(&spki.algorithm) == Some(algorithm)
            && super::ml_dsa_verifies(
                algorithm,
                &spki.subject_public_key.data,
                certificate.tbs_certificate.as_ref(),
                &certificate.signature_value.data,
            );
        return if verified {
            Ok(())
        } else {
            Err(PathError::Signature)
        };
    }
    certificate
        .verify_signature(Some(signer.public_key()))
        .map_err(|_unverified| PathError::Signature)
}

/// Checks that the `pathLenConstraint` of `signer`, if any, admits the
/// non-self-issued certificates of `below`, the intermediates between it and
/// the leaf (RFC 5280 §4.2.1.9, §6.1.4 (l) and (m)).
fn within_path_length(
    signer: &X509Certificate<'_>,
    below: &[X509Certificate<'_>],
) -> Result<(), PathError> {
    let limit = match signer.basic_constraints() {
        Ok(constraints) => {
            constraints.and_then(|constraints| constraints.value.path_len_constraint)
        }
        Err(_malformed) => return Err(PathError::Malformed),
    };
    let Some(limit) = limit else {
        return Ok(());
    };
    let intermediates = below
        .iter()
        .filter(|certificate| certificate.subject().as_raw() != certificate.issuer().as_raw())
        .count();
    if u64::try_from(intermediates).map_or(true, |count| count > u64::from(limit)) {
        return Err(PathError::PathLength);
    }
    Ok(())
}

/// Returns the ML-DSA parameter set `identifier` names, with the absent
/// parameters RFC 9881 §2 requires; none for any other algorithm.
pub(crate) fn ml_dsa(identifier: &AlgorithmIdentifier<'_>) -> Option<Algorithm> {
    if identifier.parameters.is_some() {
        return None;
    }
    let oid = identifier.algorithm.to_id_string();
    ML_DSA_OIDS
        .iter()
        .find_map(|(dotted, algorithm)| (*dotted == oid).then_some(*algorithm))
}

/// Returns the P-256 key `certificate` carries, its uncompressed point, or
/// its ML-DSA key (RFC 9881 §4); none for a key of any other kind.
fn leaf_key(certificate: &X509Certificate<'_>) -> Option<VerifyingKey> {
    let spki = certificate.public_key();
    if let Some(algorithm) = ml_dsa(&spki.algorithm) {
        return Some(VerifyingKey::MlDsa {
            algorithm,
            public: spki.subject_public_key.data.to_vec(),
        });
    }
    let curve = spki.algorithm.parameters.as_ref()?.as_oid().ok()?;
    (curve == OID_EC_P256).then(|| VerifyingKey::P256(spki.subject_public_key.data.to_vec()))
}

/// Why a certificate path is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PathError {
    /// The header carries no certificate.
    #[error("the path holds no certificate")]
    Empty,
    /// A certificate is not one DER X.509 certificate.
    #[error("a certificate of the path does not read")]
    Malformed,
    /// The leaf is self-signed.
    #[error("the leaf certificate is self-signed")]
    SelfSigned,
    /// A certificate is outside its validity.
    #[error("a certificate of the path is outside its validity")]
    Expired,
    /// A certificate's issuer is not the next certificate's subject.
    #[error("a certificate's issuer is not the next certificate")]
    Issuer,
    /// A signer is not a certificate authority.
    #[error("a signer of the path is not a certificate authority")]
    NotAuthority,
    /// A signature does not verify.
    #[error("a certificate's signature does not verify")]
    Signature,
    /// A signer's keyUsage is present without keyCertSign (RFC 5280
    /// §4.2.1.3).
    #[error("a signer of the path may not sign certificates")]
    KeyUsage,
    /// The path is longer than a signer's pathLenConstraint admits (RFC
    /// 5280 §4.2.1.9).
    #[error("the path is longer than a signer's path length constraint")]
    PathLength,
    /// No configured anchor signs the last certificate.
    #[error("no trust anchor signs the path")]
    Unanchored,
    /// The leaf's key is neither on P-256 nor an ML-DSA key.
    #[error("the leaf's key is neither on P-256 nor an ML-DSA key")]
    Key,
    /// The time is outside what a certificate can state.
    #[error("the time cannot be compared with a certificate's validity")]
    Time,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyIdMethod, KeyPair,
        PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_65,
    };

    struct Authority {
        params: CertificateParams,
        key: KeyPair,
        der: Vec<u8>,
        pem: String,
    }

    fn params(name: &str, ca: bool) -> CertificateParams {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params should build");
        params.distinguished_name.push(DnType::CommonName, name);
        params.key_identifier_method = KeyIdMethod::Sha256;
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2100, 1, 1);
        if ca {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        }
        params
    }

    fn key() -> KeyPair {
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("a key should generate")
    }

    fn signed(params: CertificateParams, key: KeyPair, signer: Option<&Authority>) -> Authority {
        let certificate = match signer {
            Some(signer) => {
                params.signed_by(&key, &Issuer::from_params(&signer.params, &signer.key))
            }
            None => params.self_signed(&key),
        }
        .expect("the certificate should sign");
        Authority {
            params,
            key,
            der: certificate.der().to_vec(),
            pem: certificate.pem(),
        }
    }

    fn authority(name: &str, signer: Option<&Authority>) -> Authority {
        signed(params(name, true), key(), signer)
    }

    fn leaf(name: &str, signer: &Authority) -> Vec<u8> {
        signed(params(name, false), key(), Some(signer)).der
    }

    fn anchors(root: &Authority) -> Anchors {
        Anchors::from_pem(&[root.pem.clone().into_bytes()]).expect("the anchor should read")
    }

    fn now() -> i64 {
        jiff::Timestamp::now().as_second()
    }

    #[test]
    fn a_path_through_an_intermediate_to_an_anchor_verifies() {
        let root = authority("root", None);
        let middle = authority("middle", Some(&root));
        let chain = vec![leaf("issuer", &middle), middle.der.clone()];
        let key = anchors(&root)
            .verify(&chain, now())
            .expect("the path should verify");
        assert!(matches!(key, VerifyingKey::P256(point) if point.len() == 65));
    }

    #[test]
    fn a_path_to_another_root_is_unanchored() {
        let root = authority("root", None);
        let other = authority("other", None);
        let chain = vec![leaf("issuer", &other)];
        assert_eq!(
            anchors(&root).verify(&chain, now()),
            Err(PathError::Unanchored)
        );
    }

    #[test]
    fn a_self_signed_leaf_is_refused() {
        let root = authority("root", None);
        let chain = vec![root.der.clone()];
        assert_eq!(
            anchors(&root).verify(&chain, now()),
            Err(PathError::SelfSigned)
        );
    }

    #[test]
    fn a_leaf_signing_another_leaf_is_not_an_authority() {
        let root = authority("root", None);
        let not_ca = signed(params("not-ca", false), key(), Some(&root));
        let chain = vec![leaf("issuer", &not_ca), not_ca.der.clone()];
        assert_eq!(
            anchors(&root).verify(&chain, now()),
            Err(PathError::NotAuthority)
        );
    }

    #[test]
    fn a_path_past_its_validity_is_expired() {
        let root = authority("root", None);
        let chain = vec![leaf("issuer", &root)];
        let past_2100 = 4_102_444_800 + 1;
        assert_eq!(
            anchors(&root).verify(&chain, past_2100),
            Err(PathError::Expired)
        );
    }

    fn ml_dsa_key() -> KeyPair {
        KeyPair::generate_for(&PKCS_ML_DSA_65).expect("a key should generate")
    }

    fn ml_dsa_authority(name: &str, signer: Option<&Authority>) -> Authority {
        signed(params(name, true), ml_dsa_key(), signer)
    }

    // NOTE: RFC 9881, every key and every signature of the path is ML-DSA-65, so a
    // verified path checked each certificate signature by ML-DSA.
    #[test]
    fn an_ml_dsa_path_through_an_intermediate_to_an_anchor_verifies() {
        let root = ml_dsa_authority("root", None);
        let middle = ml_dsa_authority("middle", Some(&root));
        let issuer = signed(params("issuer", false), ml_dsa_key(), Some(&middle));
        let chain = vec![issuer.der.clone(), middle.der.clone()];
        let key = anchors(&root)
            .verify(&chain, now())
            .expect("the path should verify");
        assert_eq!(
            key,
            VerifyingKey::MlDsa {
                algorithm: Algorithm::MlDsa65,
                public: issuer.key.public_key_raw().to_vec(),
            }
        );
    }

    #[test]
    fn an_ml_dsa_intermediate_without_the_ca_flag_is_not_an_authority() {
        let root = ml_dsa_authority("root", None);
        let not_ca = signed(params("not-ca", false), ml_dsa_key(), Some(&root));
        let issuer = signed(params("issuer", false), ml_dsa_key(), Some(&not_ca));
        let chain = vec![issuer.der.clone(), not_ca.der.clone()];
        assert_eq!(
            anchors(&root).verify(&chain, now()),
            Err(PathError::NotAuthority)
        );
    }

    #[test]
    fn an_ml_dsa_path_past_its_validity_is_expired() {
        let root = ml_dsa_authority("root", None);
        let middle = ml_dsa_authority("middle", Some(&root));
        let issuer = signed(params("issuer", false), ml_dsa_key(), Some(&middle));
        let chain = vec![issuer.der.clone(), middle.der.clone()];
        let past_2100 = 4_102_444_800 + 1;
        assert_eq!(
            anchors(&root).verify(&chain, past_2100),
            Err(PathError::Expired)
        );
    }

    #[test]
    fn an_ml_dsa_path_to_another_root_is_unanchored_and_a_forged_signature_refused() {
        let root = ml_dsa_authority("root", None);
        let other = ml_dsa_authority("root", None);
        let issuer = signed(params("issuer", false), ml_dsa_key(), Some(&other));
        assert_eq!(
            anchors(&root).verify(std::slice::from_ref(&issuer.der), now()),
            Err(PathError::Unanchored)
        );
        let middle = ml_dsa_authority("middle", Some(&root));
        let impostor = ml_dsa_authority("middle", Some(&root));
        let issuer = signed(params("issuer", false), ml_dsa_key(), Some(&impostor));
        assert_eq!(
            anchors(&root).verify(&[issuer.der.clone(), middle.der.clone()], now()),
            Err(PathError::Signature)
        );
    }

    /// Makes a certificate authority named `name` with a key of `make`,
    /// signed by `signer` or by itself, whose `adjust` sets its constraints.
    fn constrained(
        name: &str,
        make: Maker,
        signer: Option<&Authority>,
        adjust: impl FnOnce(&mut CertificateParams),
    ) -> Authority {
        let mut params = params(name, true);
        adjust(&mut params);
        signed(params, make(), signer)
    }

    /// A function that makes a key of one algorithm.
    type Maker = fn() -> KeyPair;

    /// The key makers of both algorithms the path verifies.
    const MAKERS: [(&str, Maker); 2] = [("P-256", key), ("ML-DSA-65", ml_dsa_key)];

    // NOTE: RFC 5280 §4.2.1.3, a signer whose keyUsage leaves out keyCertSign signs no
    // certificate of the path.
    #[test]
    fn a_signer_whose_key_usage_lacks_key_cert_sign_is_refused() {
        for (algorithm, make) in MAKERS {
            let root = constrained("root", make, None, |_| {});
            let signing_only = constrained("middle", make, Some(&root), |params| {
                params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
            });
            let issuer = signed(params("issuer", false), make(), Some(&signing_only));
            assert_eq!(
                anchors(&root).verify(&[issuer.der.clone(), signing_only.der.clone()], now()),
                Err(PathError::KeyUsage),
                "{algorithm}"
            );
            let certifying = constrained("middle", make, Some(&root), |params| {
                params.key_usages = vec![
                    rcgen::KeyUsagePurpose::KeyCertSign,
                    rcgen::KeyUsagePurpose::DigitalSignature,
                ];
            });
            let issuer = signed(params("issuer", false), make(), Some(&certifying));
            assert!(
                anchors(&root)
                    .verify(&[issuer.der.clone(), certifying.der.clone()], now())
                    .is_ok(),
                "{algorithm}: keyCertSign admits the path"
            );
        }
    }

    // NOTE: RFC 5280 §4.2.1.9 and §6.1.4 (l), (m), a pathLenConstraint bounds the
    // non-self-issued intermediates below the certificate, the anchor's too.
    #[test]
    fn a_path_longer_than_a_path_length_constraint_is_refused() {
        let at_most = |length: u8| {
            move |params: &mut CertificateParams| {
                params.is_ca = IsCa::Ca(BasicConstraints::Constrained(length));
            }
        };
        for (algorithm, make) in MAKERS {
            let root = constrained("root", make, None, at_most(0));
            let middle = constrained("middle", make, Some(&root), |_| {});
            let issuer = signed(params("issuer", false), make(), Some(&middle));
            assert_eq!(
                anchors(&root).verify(&[issuer.der.clone(), middle.der.clone()], now()),
                Err(PathError::PathLength),
                "{algorithm}: the anchor admits no intermediate"
            );
            let root = constrained("root", make, None, |_| {});
            let upper = constrained("upper", make, Some(&root), at_most(0));
            let lower = constrained("lower", make, Some(&upper), |_| {});
            let issuer = signed(params("issuer", false), make(), Some(&lower));
            let chain = [issuer.der.clone(), lower.der.clone(), upper.der.clone()];
            assert_eq!(
                anchors(&root).verify(&chain, now()),
                Err(PathError::PathLength),
                "{algorithm}: an intermediate admits no intermediate below it"
            );
            let root = constrained("root", make, None, at_most(1));
            let middle = constrained("middle", make, Some(&root), at_most(0));
            let issuer = signed(params("issuer", false), make(), Some(&middle));
            assert!(
                anchors(&root)
                    .verify(&[issuer.der.clone(), middle.der.clone()], now())
                    .is_ok(),
                "{algorithm}: a path inside its constraints verifies"
            );
        }
    }

    #[test]
    fn the_anchor_key_identifier_is_a_dcql_aki_value() {
        let root = authority("root", None);
        assert_eq!(anchors(&root).key_identifiers().len(), 1);
    }

    #[test]
    fn a_file_without_a_certificate_is_unreadable() {
        assert_eq!(certificates(b"nothing"), Err(AnchorError::Unreadable));
        assert_eq!(Anchors::from_pem(&[]), Err(AnchorError::None));
    }
}
