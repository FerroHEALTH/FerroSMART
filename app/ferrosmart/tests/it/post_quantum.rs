// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The TLS 1.3 key exchange of FerroSMART's listener and of every client it
//! builds: each offers X25519MLKEM768 (RFC 10024) first, then X25519, P-256
//! and P-384, and agrees on X25519MLKEM768 with a peer that offers it, and
//! on the classical group a peer without it picks (RFC 8446 §4.2.7).
//!
//! The peer and the listener's probe are the family's,
//! `ferrohealth_server::test_peer`: the peer offers only the groups a case
//! names and records the groups each connection offered and agreed; its certificate is
//! trusted by no root, so each call ends after the key exchange.

use std::sync::Arc;
use std::time::Duration;

use ferrohealth_server::test_peer::{KxPeer, kx_probe};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{NamedGroup, RootCertStore};

/// The URL of `peer`.
fn url(peer: &KxPeer) -> url::Url {
    url::Url::parse(&peer.url()).expect("a URL")
}

/// The groups every client offers, in the order of
/// `ferrohealth_server::tls::provider`.
const FAMILY_OFFER: [NamedGroup; 4] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

/// The groups `peer`'s first connection offered, and the group it agreed.
fn first(peer: &KxPeer) -> (Vec<NamedGroup>, Option<NamedGroup>) {
    (
        peer.offered(0).expect("a connection reached the peer"),
        peer.first().expect("a connection reached the peer"),
    )
}

/// The groups of a peer that offers both, and of a classical-only one.
fn peers() -> [(KxPeer, NamedGroup); 2] {
    [
        (
            KxPeer::start(vec![
                aws_lc_rs::kx_group::X25519,
                aws_lc_rs::kx_group::X25519MLKEM768,
            ])
            .expect("the peer starts"),
            NamedGroup::X25519MLKEM768,
        ),
        (
            KxPeer::start(vec![aws_lc_rs::kx_group::X25519]).expect("the peer starts"),
            NamedGroup::X25519,
        ),
    ]
}

#[tokio::test]
async fn the_default_http_client_prefers_x25519mlkem768() {
    // NOTE: the client of a client's JWK Set, of the FHIR server and of the wallet's trusted
    // list is reqwest's default, over the process default `run::Run` installs.
    drop(CryptoProvider::install_default(Arc::unwrap_or_clone(
        ferrohealth_server::tls::provider(),
    )));
    for (peer, expected) in peers() {
        let client = reqwest::Client::new();
        assert!(
            client.get(url(&peer)).send().await.is_err(),
            "an untrusted peer"
        );
        assert_eq!((FAMILY_OFFER.to_vec(), Some(expected)), first(&peer));
    }
}

/// A binary with no argument of its own, for the run path case.
#[derive(Debug, clap::Parser)]
struct Cli {}

// NOTE: rustls 0.23.49 `server/hs.rs`; a rustls server picks the group of the lowest
// `NamedGroup::rank` both sides support, so P-384 here, whatever order the client offers.
#[test]
fn the_default_http_client_over_the_run_path_falls_back_to_a_classical_group() {
    let peer = KxPeer::start(vec![
        aws_lc_rs::kx_group::SECP384R1,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
    ])
    .expect("the peer starts");
    let code =
        ferrohealth_server::run::Run::new("ferrosmart").run(["ferrosmart"], |_: Cli| async {
            let client = reqwest::Client::new();
            assert!(
                client.get(url(&peer)).send().await.is_err(),
                "an untrusted peer"
            );
            Ok(std::process::ExitCode::SUCCESS)
        });
    assert_eq!(std::process::ExitCode::SUCCESS, code);
    assert_eq!(
        (FAMILY_OFFER.to_vec(), Some(NamedGroup::secp384r1)),
        first(&peer)
    );
}

#[tokio::test]
async fn the_upstream_openid_client_prefers_x25519mlkem768() {
    // NOTE: ferrohealth-server `run::Run`; the upstream engine's reqwest client takes the
    // process default, which the run path installs before the engine is built.
    drop(CryptoProvider::install_default(Arc::unwrap_or_clone(
        ferrohealth_server::tls::provider(),
    )));
    for (peer, expected) in peers() {
        let http =
            ferrohealth_smart::metadata::Http::new(Duration::from_secs(10)).expect("the engine");
        assert!(http.get(url(&peer)).await.is_err(), "an untrusted peer");
        assert_eq!((FAMILY_OFFER.to_vec(), Some(expected)), first(&peer));
    }
}

#[tokio::test]
async fn the_saml_and_audit_feed_tls_prefers_x25519mlkem768() {
    use ferrohealth_smart::config::TlsBuilder as _;
    for (peer, expected) in peers() {
        let presented = ferrohealth_smart::config::ServerTls
            .build(
                "ferrosmart.saml.tls",
                &ferrohealth_config::tls::TlsClientSection::default(),
                &[],
            )
            .expect("the TLS of the SAML client");
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(presented.config()));
        let stream = tokio::net::TcpStream::connect(peer.address())
            .await
            .expect("the peer answers");
        let name = ServerName::try_from("localhost").expect("a name");
        assert!(
            connector.connect(name, stream).await.is_err(),
            "an untrusted peer"
        );
        assert_eq!((FAMILY_OFFER.to_vec(), Some(expected)), first(&peer));
    }
    for (peer, expected) in peers() {
        let section: ferrohealth_smart::config::endpoint::EndpointSection = toml::from_str(
            &format!("url = {:?}\n[retry]\nmax_attempts = 1", url(&peer).as_str()),
        )
        .expect("an endpoint");
        let client = ferrohealth_smart::client::outbound::OutboundClient::build(
            &section,
            "ferrosmart.audit.feed",
            &ferrohealth_smart::config::ServerTls,
        )
        .expect("the audit feed's client");
        let sent = client
            .send(&http::Method::GET, &url(&peer), |request| request)
            .await;
        assert!(sent.is_err(), "an untrusted peer");
        assert_eq!((FAMILY_OFFER.to_vec(), Some(expected)), first(&peer));
    }
}

#[test]
fn the_default_provider_of_the_database_client_offers_x25519mlkem768_first() {
    // NOTE: sqlx builds its rustls client from the default provider, whose first group
    // rustls's prefer-post-quantum feature makes X25519MLKEM768.
    let provider: CryptoProvider = aws_lc_rs::default_provider();
    let first = provider.kx_groups.first().map(|group| group.name());
    assert_eq!(Some(NamedGroup::X25519MLKEM768), first);
    assert!(
        provider
            .kx_groups
            .iter()
            .any(|group| group.name() == NamedGroup::X25519),
        "a classical-only server is still reached"
    );
}

#[tokio::test]
async fn the_listener_agrees_on_x25519mlkem768_and_still_on_x25519() {
    let dir = tempfile::tempdir().expect("a directory");
    let key = rcgen::KeyPair::generate().expect("a key");
    let certificate = rcgen::CertificateParams::new(vec![String::from("localhost")])
        .expect("parameters")
        .self_signed(&key)
        .expect("a certificate");
    let certificate_file = dir.path().join("server.pem");
    let key_file = dir.path().join("server.key");
    std::fs::write(&certificate_file, certificate.pem()).expect("written");
    std::fs::write(&key_file, key.serialize_pem()).expect("written");
    let section: ferrohealth_server::section::TlsSection = toml::from_str(&format!(
        "certificate_file = {:?}\nkey_file = {:?}",
        certificate_file.display().to_string(),
        key_file.display().to_string()
    ))
    .expect("a TLS section");
    let served = ferrohealth_server::tls::ReloadableTls::new(&section)
        .expect("the listener's TLS")
        .current();
    let acceptor = tokio_rustls::TlsAcceptor::from(served);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback port");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let accepted = acceptor.accept(stream).await;
            drop(accepted);
        }
    });
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(certificate.der().to_vec()))
        .expect("the root");
    let roots = Arc::new(roots);
    for (group, expected) in [
        (
            aws_lc_rs::kx_group::X25519MLKEM768,
            NamedGroup::X25519MLKEM768,
        ),
        (aws_lc_rs::kx_group::X25519, NamedGroup::X25519),
    ] {
        let name = ServerName::try_from("localhost").expect("a name");
        let agreed = kx_probe(address, name, Arc::clone(&roots), vec![group])
            .await
            .expect("the handshake completes");
        assert_eq!(expected, agreed);
    }
}

// NOTE: rustls-platform-verifier 0.7.1 src/verification/others.rs verifies by webpki over
// the provider on the Linux release targets, with roots from SSL_CERT_FILE (rustls-native-certs 0.8.4).
#[cfg(target_os = "linux")]
mod platform_root {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use rustls::crypto::aws_lc_rs;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ServerConfig, ServerConnection};

    /// How long the stand-in waits on one read or write.
    const RECORD_WAIT: Duration = Duration::from_secs(10);

    /// The variable that makes [`a_child_reaches_the_stand_in`] a child: the
    /// stand-in's port.
    const PORT: &str = "FERROSMART_PLATFORM_ROOT_PORT";

    /// The child's test, as libtest names it.
    const CHILD: &str = "post_quantum::platform_root::a_child_reaches_the_stand_in";

    /// A root and a server certificate under it, every key ML-DSA-65.
    struct Pki {
        /// The root, PEM.
        root: String,
        /// The server's certificate, DER.
        leaf: Vec<u8>,
        /// The server's key, PKCS #8.
        key: Vec<u8>,
    }

    /// Makes the certificates of [`Pki`] (RFC 9881).
    fn pki() -> Pki {
        let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("a key");
        let mut root = rcgen::CertificateParams::new(Vec::<String>::new()).expect("parameters");
        root.distinguished_name
            .push(rcgen::DnType::CommonName, "platform root");
        root.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root_certificate = root.self_signed(&root_key).expect("the root signs");
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("a key");
        let leaf = rcgen::CertificateParams::new(vec![String::from("localhost")])
            .expect("parameters")
            .signed_by(&leaf_key, &rcgen::Issuer::from_params(&root, &root_key))
            .expect("the leaf signs");
        Pki {
            root: root_certificate.pem(),
            leaf: leaf.der().to_vec(),
            key: leaf_key.serialize_der(),
        }
    }

    /// A TLS 1.3 server on a loopback port presenting the [`Pki`] leaf, which
    /// records whether each handshake completed.
    struct StandIn {
        /// Its port.
        port: u16,
        /// Whether each connection's handshake completed, in order.
        handshakes: Arc<Mutex<Vec<bool>>>,
    }

    impl StandIn {
        /// Starts the stand-in for `pki`.
        fn start(pki: &Pki) -> Self {
            let config = Arc::new(
                ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .expect("TLS 1.3")
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![CertificateDer::from(pki.leaf.clone())],
                        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.key.clone())),
                    )
                    .expect("the ML-DSA-65 certificate serves"),
            );
            let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
            let port = listener.local_addr().expect("an address").port();
            let handshakes = Arc::new(Mutex::new(Vec::new()));
            let record = Arc::clone(&handshakes);
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { continue };
                    let completed = served(&config, stream);
                    record
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(completed);
                }
            });
            Self { port, handshakes }
        }

        /// Returns whether each handshake so far completed.
        fn handshakes(&self) -> Vec<bool> {
            self.handshakes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    /// Drives one connection, answering a request with `204`, and returns
    /// whether its handshake completed.
    fn served(config: &Arc<ServerConfig>, mut stream: TcpStream) -> bool {
        let Ok(mut connection) = ServerConnection::new(Arc::clone(config)) else {
            return false;
        };
        let timeouts = stream
            .set_read_timeout(Some(RECORD_WAIT))
            .and_then(|()| stream.set_write_timeout(Some(RECORD_WAIT)));
        if timeouts.is_err() {
            return false;
        }
        while connection.is_handshaking() {
            if connection.complete_io(&mut stream).is_err() {
                return false;
            }
        }
        let mut tls = rustls::Stream::new(&mut connection, &mut stream);
        let mut request = [0_u8; 4096];
        if tls.read(&mut request).is_ok() {
            let answered = tls.write_all(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n");
            drop(answered);
        }
        true
    }

    /// Runs [`CHILD`] with `SSL_CERT_FILE` naming `roots` and the stand-in's
    /// `port`, and returns whether it passed and its output.
    async fn child(roots: std::path::PathBuf, port: u16) -> (bool, String) {
        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new(std::env::current_exe().expect("the test binary"))
                .args([CHILD, "--exact", "--nocapture", "--test-threads=1"])
                .env("SSL_CERT_FILE", roots)
                .env_remove("SSL_CERT_DIR")
                .env(PORT, port.to_string())
                .output()
                .expect("the child runs")
        })
        .await
        .expect("the child is awaited");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        (
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            text,
        )
    }

    // NOTE: RFC 9881 and draft-ietf-tls-mldsa (IANA TLS SignatureScheme 0x0905): every key
    // is ML-DSA-65, so a completed handshake verified the chain and the server by ML-DSA.
    #[tokio::test]
    async fn the_server_verifies_an_ml_dsa_chain_to_an_ssl_cert_file_root() {
        let dir = tempfile::tempdir().expect("a directory");
        let (pki, other_pki) = (pki(), pki());
        let roots = dir.path().join("roots.pem");
        std::fs::write(&roots, &pki.root).expect("written");
        let stand_in = StandIn::start(&pki);
        let (passed, output) = child(roots, stand_in.port).await;
        assert!(passed, "{output}");
        let handshakes = stand_in.handshakes();
        assert!(
            handshakes.len() >= 2 && handshakes.iter().all(|completed| *completed),
            "both clients completed their handshakes: {handshakes:?}"
        );
        let other = dir.path().join("other.pem");
        std::fs::write(&other, &other_pki.root).expect("written");
        let refused = StandIn::start(&pki);
        let (passed, output) = child(other, refused.port).await;
        assert!(!passed, "another root must not verify the chain: {output}");
        assert!(
            refused.handshakes().first() == Some(&false),
            "the stand-in saw a refused handshake: {:?}",
            refused.handshakes()
        );
    }

    #[tokio::test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the parent test names the stand-in's port through the child process's environment"
    )]
    async fn a_child_reaches_the_stand_in() {
        use ferrohealth_smart::config::TlsBuilder as _;
        let Some(port) = std::env::var(PORT).ok() else {
            return;
        };
        let presented = ferrohealth_smart::config::ServerTls
            .build(
                "ferrosmart.saml.tls",
                &ferrohealth_config::tls::TlsClientSection::default(),
                &[],
            )
            .expect("the TLS of the SAML client");
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(presented.config()));
        let stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .expect("the stand-in answers");
        let name = ServerName::try_from("localhost").expect("a name");
        connector
            .connect(name, stream)
            .await
            .expect("the platform verifier verifies the ML-DSA-65 chain");
        let url = format!("https://localhost:{port}/");
        let answer = reqwest::Client::new()
            .get(&url)
            .send()
            .await
            .expect("the default client verifies the ML-DSA-65 chain");
        assert_eq!(http::StatusCode::NO_CONTENT, answer.status());
    }
}
