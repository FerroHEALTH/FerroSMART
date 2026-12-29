<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Post-quantum inventory

This page lists every cryptographic use in FerroSMART, its crates and its
release workflows, the algorithm each uses, and whether it resists a
cryptographically relevant quantum computer. The machine-readable copy is
`conformance/post-quantum.tsv`: after its `#` comment lines, a header and
one row per use with five tab-separated columns: `use`, `algorithm`,
`safe` (`yes` or `no`), `pq_standard` (the standard that defines the
post-quantum form, `no standard yet`, or, for a use whose algorithm another
party fixes, whose choice it is and the text that fixes it) and `location`. Every change that
adds, removes or changes a cryptographic use updates the file in the same
pull request, and `scripts/checks/conformance.sh` rewrites the table below
and the README badge from it through the family's shared badge helper. CI
fails when the table, the badge or a file a location names disagrees with
the tree.

## The sources

- **NIST IR 8547 (final):** ECDSA, EdDSA and RSA signatures (§4.1.1) and
  ECDH, DH and RSA key establishment (§4.1.2) are deprecated after 2030 and
  disallowed after 2035. Symmetric primitives with at least 128 bits of
  classical security, AES-128 and up, SHA-256 and HMAC-SHA-256 among them,
  stay (§4.1.3). FIPS 203, 204 and 205 define ML-KEM, ML-DSA and SLH-DSA.
- **The EU coordinated implementation roadmap (NIS Cooperation Group,
  v1.1):** a use case is high-risk when its confidentiality must hold for
  10 years or more, which health data needs, and high-risk use cases
  complete the transition by 31.12.2030 (§4.2). After 2030 they use no
  quantum-vulnerable public-key mechanism stand-alone, and standardised
  hybrid solutions are recommended (§4.1).
- **RFC 10024:** the TLS 1.3 hybrid group X25519MLKEM768 (codepoint
  0x11EC), within the hybrid design of RFC 9954.
- **RFC 9964:** ML-DSA for JOSE and COSE. **RFC 9881:** ML-DSA in X.509.

A row is `safe` when every key it depends on is established or verified by
a post-quantum or hybrid mechanism, or when it is a symmetric primitive at
128 bits or more. It is safe only when it is so as installed: a use that may
also run classically, because a peer or a setting decides it, has a second row
that is not safe and says when it applies. The FerroHEALTH products count this
way (FerroHEALTH/FerroHEALTH#229); no specification governs the count. A row whose post-quantum form has no standard yet counts
as not safe and stays out of the badge, which counts the safe rows of the
rows whose post-quantum form a standard defines; no change here can move a
row that has none, and the table below names each one. Each such row is
reported upstream: the two SAML rows as #937 (XML Signature and XML
Encryption define no post-quantum algorithm identifier), and OpenID4VP
response encryption as #936 (OpenID4VC HAIP 1.0 names no post-quantum key
agreement).

## What FerroSMART does

The listener comes from `ferrohealth-server` 0.12.4, which offers
X25519MLKEM768 first in the TLS 1.3 key exchange, then X25519, P-256 and
P-384 for a peer that lacks the hybrid group. The binary starts through its
`run::Run`, which installs that provider as the rustls process default
before the job runs (`ferrohealth-server` 0.16.5), so every other rustls
user in FerroSMART takes the same order from the process default: the clients FerroSMART
builds itself, the clients built through `ferrohealth-smart`, and the
PostgreSQL connection of `sqlx`. Tests (`app/ferrosmart/tests/it/post_quantum.rs`)
show the listener and each of those clients agreeing on X25519MLKEM768 with
a peer that offers it, and on X25519 with a peer that offers only that, and
each client offering X25519MLKEM768, X25519, P-256 and P-384 in that order,
recorded from its `ClientHello` (`ferrohealth-server` 0.17.1). reqwest's
default client, built inside `run::Run`, agrees on P-384 with a rustls peer
that offers P-384 beside X25519. rustls's own default order puts P-384
before X25519, and no manifest enables the `prefer-post-quantum` feature,
which rustls 0.23.48 retired.

The server side of a handshake picks the group. A rustls server from
0.23.49 on picks by `NamedGroup::rank`, whatever order the client lists: a
post-quantum group first, then P-384, P-521 and X448, then X25519 and
P-256, in TLS 1.2 as in TLS 1.3. So the listener agrees on X25519MLKEM768
with every client that offers it, and FerroSMART's clients agree on
X25519MLKEM768 with every peer that supports it. With a peer that lacks
the hybrid, the classical group is the peer's choice: P-384 from a rustls
peer that supports it, which is no weaker than X25519.

FerroSMART signs an access token with ML-DSA-65 when its resource server's
`access_token_signing_alg` names it, and an ID Token when the client's
registration does. It accepts client assertions, signed launches, DPoP
proofs and a trusted assertion issuer's `user-assertion+jwt` signed with
ML-DSA by an `AKP` key, holding the last to the algorithms of a client
assertion (RFC 8725 §3.1), signs its own Backend Services
assertions with ML-DSA-65 by default (`ferrosmart key generate` writes the
key), and
signs an upstream client assertion with ML-DSA when the provider lists it
and verifies an upstream ID Token the provider signs with ML-DSA
(RFC 9964). RS256 stays beside
it, since RFC 9068 §2.1 has an authorization server support it, and RS384
and ES384 stay for client assertions, which SMART App Launch 2.2.0
requires. The certificate signatures that authenticate a TLS peer, the
SAML and OpenID4VP mechanisms and the release signatures stay classical
until their post-quantum forms are standardised or the parties FerroSMART
works with move.

On the EUDI Wallet path FerroSMART verifies an SD-JWT VC, its Key Binding
JWT and its Token Status List signed with ML-DSA (RFC 9964), over a
certificate path of ML-DSA certificates to the anchor (RFC 9881), and a
list of PID providers whose JAdES signature an ML-DSA certificate makes
(ETSI TS 119 312 V2.1.1 Table A.3). OpenID4VC HAIP 1.0 §7 has every party
support ES256 at a minimum, so ES256 stays beside ML-DSA, and an mdoc stays
ES256 or ESP256.

The `ferrosmart` server ships for Linux alone (`release-ferrosmart-build.yml`,
`release-ferrosmart-image.yml`). There rustls-platform-verifier 0.7.1
verifies a chain to no configured root by webpki over the aws-lc-rs
provider (`src/verification/others.rs`), so an ML-DSA chain to a root of the
operating system's store verifies, which a Linux test holds through
`SSL_CERT_FILE`. The published `ferrohealth-smart` library builds the same
verifier on whatever operating system its consumer runs: macOS hands the
chain to SecTrust, which refuses ML-DSA (FerroHEALTH/FerroSYS#470), and
Windows to CryptoAPI, which no test has shown taking it, so its row stays
unsafe.

## The uses FerroSMART does not choose

Five unsafe rows keep their algorithm because a specification or another
party fixes it, and the row's `pq_standard` names whose choice it is:

- **TLS 1.2 key exchange.** The eHDSI trust model requires "at least TLS
  1.2" (eHDSI Cryptographic Algorithms 9.0.0 §3), so `min_version` can
  lower the minimum for a MyHealth@EU peer, and RFC 10024 defines its
  hybrid key agreement for TLS 1.3 alone. TLS 1.3 stays the default.
- **Client assertions by an RSA or EC key.** SMART App Launch 2.2.0,
  Client Authentication: Asymmetric, has every client support RS384 and
  ES384 and the server validate at least one of them. FerroSMART keeps
  both and serves a client with an `AKP` key by ML-DSA (RFC 9964).
- **Upstream ID tokens by an RSA, EC or OKP key.** The provider signs
  with the algorithm the registration names, RS256 by default (OpenID
  Connect Core 1.0 §3.1.3.7 items 6 and 7). FerroSMART verifies an ID
  Token a provider signs with ML-DSA by its `AKP` key (RFC 9964).
- **crates.io publishing.** GitHub issues the Trusted Publishing token,
  signed RS256 (GitHub Actions documentation, OpenID Connect,
  Understanding the OIDC token).
- **Release attestations.** Sigstore's signer makes an ephemeral ECDSA
  P-256 key for each attestation (`sigstore-js`,
  `packages/sign/src/signer/fulcio/ephemeral.ts`).

TLS certificate authentication belongs to `ferrohealth-server`: from 0.13.0
the listener and every client present and verify ML-DSA certificates in
TLS 1.3, and its revocation check verifies CRLs and OCSP answers an ML-DSA
key signs (RFC 9881, FerroHEALTH/FerroSYS#449). A certificate of another
algorithm stays the operator's choice.

## The inventory

<!-- post-quantum table -->
| Use | Algorithm | Safe | Post-quantum standard | Location |
|---|---|---|---|---|
| TLS 1.3 key exchange of the listener | X25519MLKEM768 with a client that offers it; with one that does not, the classical group rustls 0.23.49 ranks highest of those both sides support: P-384, then X25519 or P-256 | yes | RFC 10024 | `ferrohealth-server tls, app/ferrosmart/src/command.rs, app/ferrosmart/tests/it/post_quantum.rs` |
| TLS 1.3 key exchange of the clients FerroSMART builds: client JWK Sets, the FHIR server, the wallet's trusted list, the upstream OpenID Providers, the SAML artifact resolution, the audit feed and the CRL and OCSP sources of the revocation check (TLS 1.3 alone since ferrohealth-server 0.16.2, required at 0.16.5) | X25519MLKEM768 offered first (the process default run::Run installs), then X25519, P-256 and P-384; a peer without the hybrid chooses among those, a rustls 0.23.49 server by its rank, P-384 first | yes | RFC 10024 | `app/ferrosmart/src/server.rs, app/ferrosmart/src/upstream/wallet.rs, app/ferrosmart/src/upstream/mod.rs, app/ferrosmart/src/upstream/saml.rs, app/ferrosmart/src/config/settings.rs, app/ferrosmart/tests/it/post_quantum.rs, ferrohealth-server revocation` |
| TLS 1.3 key exchange of the console's clients of FerroSMART: the interaction API, the admin API, the token endpoint, the metadata and the key set | X25519MLKEM768 offered first (the process default the console installs), then X25519, P-256 and P-384 | yes | RFC 10024 | `app/ferrosmart-console/src/console.rs, app/ferrosmart-console/src/interaction.rs, ferrohealth-server tls` |
| TLS 1.3 key exchange of the PostgreSQL connection | X25519MLKEM768 first (the process default run::Run installs) | yes | RFC 10024 | `Cargo.toml (sqlx tls-rustls-aws-lc-rs), app/ferrosmart/tests/it/post_quantum.rs` |
| TLS 1.3 key exchange of every listener and client above with a peer that supports no X25519MLKEM768 | X25519, P-256 or P-384: the listener chooses by the rustls 0.23.49 rank, P-384 first, and a client takes what the server chooses; a PostgreSQL server offers the hybrid only where its ssl_groups lists it | no | RFC 10024 | `ferrohealth-server tls, app/ferrosmart/tests/it/post_quantum.rs` |
| TLS 1.2 key exchange where min_version lowers the minimum | ECDHE over X25519, P-256 or P-384, a listener choosing by the rustls 0.23.49 rank, P-384 first | no | the eHDSI trust model's: Cryptographic Algorithms 9.0.0 §3 requires at least TLS 1.2, and RFC 10024 defines the hybrid groups for TLS 1.3 alone | `ferrohealth-server tls (protocol_versions)` |
| TLS 1.3 server and client certificate authentication by an ML-DSA certificate | ML-DSA-44, ML-DSA-65 or ML-DSA-87, verified by webpki on every operating system for an outbound chain to a root of trust_roots_file or trust_roots_without_revocation_file, with CRLs and OCSP answers an ML-DSA key signs | yes | RFC 9881 | `ferrohealth-server tls, ferrohealth-server tls_client` |
| TLS server and client certificate authentication by any other certificate | ECDSA, RSA or Ed25519, as the operator's certificates and the peers' hold, whatever root the chain leads to: no setting refuses them | no | the operator's: the certificates it configures under [server.tls] and the peers' it reaches | `ferrohealth-server tls, ferrohealth-server tls_client` |
| Outbound certificate verification of the ferrosmart server of an ML-DSA chain to no configured root, on its Linux release targets | ML-DSA-44, ML-DSA-65 or ML-DSA-87: rustls-platform-verifier 0.7.1 verifies by webpki over the aws-lc-rs provider on Linux (src/verification/others.rs); macOS (refuses ML-DSA, FerroHEALTH/FerroSYS#470) and Windows (untested) are no release targets | yes | RFC 9881; draft-ietf-tls-mldsa-06 (IANA TLS SignatureScheme 0x0904 to 0x0906) | `ferrohealth-smart config (ServerTls), app/ferrosmart/tests/it/post_quantum.rs, .github/workflows/release-ferrosmart-build.yml, .github/workflows/release-ferrosmart-image.yml` |
| Outbound certificate verification of the ferrohealth-smart library of a chain to no configured root | the operating system verifier's: webpki with ML-DSA on Linux and other non-Apple Unix (rustls-platform-verifier 0.7.1 src/verification/others.rs), SecTrust on macOS, which refuses ML-DSA (FerroHEALTH/FerroSYS#470), CryptoAPI on Windows, untested | no | RFC 9881; draft-ietf-tls-mldsa-06 (IANA TLS SignatureScheme 0x0904 to 0x0906) | `crates/ferrohealth-smart/src/config/mod.rs, ferrohealth-server tls_client` |
| TLS record protection | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | yes | NIST IR 8547 4.1.3 | `ferrohealth-server tls` |
| Access tokens for a resource server set to ML-DSA-65, and their key in the JWK Set | ML-DSA-65 | yes | RFC 9964 | `app/ferrosmart/src/config/settings.rs, app/ferrosmart/src/token/mint.rs` |
| ID tokens of a client registered for ML-DSA-65 | ML-DSA-65 | yes | RFC 9964 | `app/ferrosmart/src/signing.rs, app/ferrosmart/src/token/mint.rs` |
| Access tokens for every other resource server, and their keys in the JWK Set | RS256, PS256, ES256 or EdDSA | no | the deployment's: the resource server's access_token_signing_alg, RS256 by default, which RFC 9068 §2.1 has every resource server verify | `app/ferrosmart/src/config/settings.rs, app/ferrosmart/src/token/mint.rs` |
| ID tokens of every other client | RS256, PS256, ES256 or EdDSA | no | the client's: its id_token_signed_response_alg, RS256 by default (OpenID Connect Dynamic Client Registration 1.0 §2) | `app/ferrosmart/src/signing.rs, app/ferrosmart/src/token/mint.rs` |
| Access token verification by the ferrohealth-smart resource server with [auth] post_quantum_only = true, or for an issuer whose algorithms list ML-DSA alone | ML-DSA-44, ML-DSA-65 or ML-DSA-87 from an AKP key of the issuer's key set | yes | RFC 9964 | `crates/ferrohealth-smart/src/config/issuer.rs, crates/ferrohealth-smart/src/config/auth.rs` |
| Access token verification by the ferrohealth-smart resource server as installed, with post_quantum_only off and an issuer's algorithms left at their default | RS256, RS384, PS256, PS384, ES256 and ES384 | no | the deployment's: [auth] post_quantum_only, off by default, since RFC 9068 §2.1 has every resource server verify RS256 | `crates/ferrohealth-smart/src/config/issuer.rs, crates/ferrohealth-smart/src/config/auth.rs` |
| Client assertions and signed launches FerroSMART accepts by an AKP key | ML-DSA-44, ML-DSA-65, ML-DSA-87 | yes | RFC 9964 | `app/ferrosmart/src/token/assertion.rs, app/ferrosmart/src/launch/signed.rs` |
| Client assertions and signed launches FerroSMART accepts by an RSA, EC or OKP key | RS384, ES384, PS256, ES256, EdDSA | no | the client's: SMART App Launch 2.2.0, Client Authentication: Asymmetric, has the server validate RS384 or ES384 and FAPI 2.0 Security Profile §5.4.1 admits PS256, ES256 and EdDSA; RFC 9964 serves a client with an AKP key | `app/ferrosmart/src/token/assertion.rs, app/ferrosmart/src/launch/signed.rs` |
| Trusted assertion issuer user-assertion+jwt verification by an AKP key | ML-DSA-44, ML-DSA-65, ML-DSA-87 | yes | RFC 9964 | `app/ferrosmart/src/token/asserted.rs, app/ferrosmart/tests/it/authorize/assertion_issuer.rs` |
| Trusted assertion issuer user-assertion+jwt verification by an RSA, EC or OKP key | RS384, ES384, PS256, ES256, EdDSA | no | the issuer's: it signs with the key ring of its client assertions, held to their algorithms (RFC 8725 §3.1); RFC 9964 serves an issuer with an AKP key | `app/ferrosmart/src/token/asserted.rs` |
| CDS Hooks client JWT verification with ML-DSA in algorithms | ML-DSA-44, ML-DSA-65 or ML-DSA-87, as the CDS Service's algorithms list names | yes | RFC 9964 | `crates/ferrohealth-smart/src/resource/cds_hooks/mod.rs, crates/ferrohealth-smart/tests/it/cds_hooks.rs` |
| CDS Hooks client JWT verification by an RSA or EC key | ES384 and RS384 by default, as the CDS Service's algorithms list names | no | the CDS Client's: it signs with its own key, and CDS Hooks 2.0.1, JWT Signing Algorithm, recommends ES384 and RS384; RFC 9964 serves a client with an AKP key | `crates/ferrohealth-smart/src/resource/cds_hooks/mod.rs` |
| DPoP proof verification by an AKP key | ML-DSA-44, ML-DSA-65, ML-DSA-87 | yes | RFC 9964 | `app/ferrosmart/src/token/sender.rs, app/ferrosmart/src/userinfo.rs, crates/ferrohealth-smart/src/sender/proof.rs` |
| DPoP proof verification by an RSA or EC key | RS256, RS384, PS256, PS384, ES256, ES384 | no | the client's: it signs with its own key (RFC 9449 §4.2) | `app/ferrosmart/src/token/sender.rs, app/ferrosmart/src/userinfo.rs, crates/ferrohealth-smart/src/sender/proof.rs` |
| Backend Services assertions FerroSMART signs with an ML-DSA key | ML-DSA-44, ML-DSA-65 or ML-DSA-87 | yes | RFC 9964 | `app/ferrosmart/src/config/settings.rs` |
| Backend Services assertions FerroSMART signs with an RSA or EC key | ES384 or RS384 | no | the deployment's: [ferrosmart.backend] algorithm set to ES384 or RS384 in place of the default ML-DSA-65 | `app/ferrosmart/src/config/settings.rs` |
| Upstream OpenID Provider client assertions by an ML-DSA key the provider lists | ML-DSA-44, ML-DSA-65 or ML-DSA-87 | yes | RFC 9964 | `app/ferrosmart/src/upstream/mod.rs, app/ferrosmart/src/config/settings.rs` |
| Upstream OpenID Provider client assertions by an RSA or EC key | RS256 by default, as the provider's registration names | no | the provider's: the algorithm its registration names, held to its token_endpoint_auth_signing_alg_values_supported (RFC 8414 §2) | `app/ferrosmart/src/upstream/mod.rs` |
| ID token verification of the console's operator sign-in with [oidc] algorithms naming ML-DSA alone | ML-DSA-44, ML-DSA-65 or ML-DSA-87 from an AKP key of the issuer's key set | yes | RFC 9964 | `crates/ferrohealth-session/src/config/oidc.rs, crates/ferrohealth-smart/src/oidc.rs` |
| ID token verification of the console's operator sign-in as installed, with [oidc] algorithms unset | RS256 to PS512, ES256, ES384 or EdDSA | no | the deployment's: the console's [oidc] algorithms and the id_token_signed_response_alg of its client, RS256 by default (OpenID Connect Dynamic Client Registration 1.0 §2) | `crates/ferrohealth-session/src/config/oidc.rs, crates/ferrohealth-smart/src/oidc.rs` |
| Client assertions the console and the ferrohealth-smart client sign, and DPoP proofs that client signs, with an ML-DSA key | ML-DSA-44, ML-DSA-65 or ML-DSA-87, the parameter set of the key | yes | RFC 9964 | `crates/ferrohealth-smart/src/jws/key.rs, crates/ferrohealth-smart/src/client/dpop.rs, app/ferrosmart-console/src/config/mod.rs` |
| Client assertions the console and the ferrohealth-smart client sign, and DPoP proofs that client signs, with any other key | RS256 to PS512, ES256, ES384 or EdDSA for an assertion and ES256 or ES384 for a proof, as the key file holds; the quickstart makes the console an EC P-256 key | no | the deployment's: the key it configures; RFC 9964 serves an ML-DSA key | `crates/ferrohealth-smart/src/jws/key.rs, crates/ferrohealth-smart/src/client/dpop.rs, app/ferrosmart-console/src/config/mod.rs` |
| Upstream ID token verification by an AKP key | ML-DSA-44, ML-DSA-65, ML-DSA-87 | yes | RFC 9964 | `app/ferrosmart/src/upstream/mod.rs, crates/ferrohealth-smart/src/oidc.rs, app/ferrosmart/tests/it/upstream_vendors.rs` |
| Upstream ID token verification by an RSA, EC or OKP key | RS256 to PS512, ES256, ES384, EdDSA | no | the upstream provider's: OpenID Connect Core 1.0 §3.1.3.7 items 6 and 7, the alg its registration names, RS256 by default | `crates/ferrohealth-smart/src/oidc.rs` |
| SAML assertion and metadata signatures (XML Signature) | RSA, ECDSA P-256, ECDSA P-384 | no | no standard yet | `app/ferrosmart/src/saml/keys.rs, app/ferrosmart/src/saml/dsig.rs, crates/ferrohealth-smart/src/federation/assertion/dsig.rs` |
| SAML encrypted assertion key transport (XML Encryption) | RSA-OAEP | no | no standard yet | `app/ferrosmart/src/saml/xenc.rs` |
| SAML encrypted assertion content | AES-128-GCM, AES-256-GCM, AES-CBC under a verified signature | yes | NIST IR 8547 4.1.3 | `app/ferrosmart/src/saml/xenc.rs` |
| OpenID4VP response encryption key agreement | ECDH-ES over P-256 | no | no standard yet | `app/ferrosmart/src/wallet/jwe.rs` |
| OpenID4VP response content encryption | A128GCM, A256GCM | yes | NIST IR 8547 4.1.3 | `app/ferrosmart/src/wallet/jwe.rs` |
| OpenID4VP request objects FerroSMART signs | ES256 | no | the wallet ecosystem's: OpenID4VC HAIP 1.0 §7 guarantees only ES256 of a wallet, and §5.1 has the verifier use x509_hash, whose client_id is the hash of the signing certificate (OpenID4VP 1.0 §5.9.3) and identical in the invocation and the request object (§5.10.1), so the certificate is fixed before the wallet's wallet_metadata names its algorithms (#936) | `app/ferrosmart/src/wallet/request.rs` |
| SD-JWT VC, key binding and status list token verification by ML-DSA keys | ML-DSA-44, ML-DSA-65, ML-DSA-87, over an ML-DSA certificate path to the anchor | yes | RFC 9964; RFC 9881 | `app/ferrosmart/src/wallet/mod.rs, app/ferrosmart/src/wallet/sdjwt.rs, app/ferrosmart/src/wallet/x509.rs, app/ferrosmart/src/wallet/status.rs` |
| SD-JWT VC and key binding verification by P-256 keys | ES256 | no | the issuer's and the wallet's: each signs with its own key, and OpenID4VC HAIP 1.0 §7 requires only ES256 of every party, so neither must sign ML-DSA (#936) | `app/ferrosmart/src/wallet/mod.rs, app/ferrosmart/src/wallet/sdjwt.rs` |
| mdoc and status list COSE signature verification | ES256 | no | the issuer's: it signs the mdoc and the status list with its own key; FerroSMART verifies ES256 and ESP256 (OpenID4VP 1.0 Appendix B.2.2, OpenID4VC HAIP 1.0 §7), and the mdoc's algorithms are ISO/IEC 18013-5's, which this inventory has not read (#936) | `app/ferrosmart/src/wallet/cose.rs, app/ferrosmart/src/wallet/status.rs` |
| Trusted list (LoTE) signature verification by an ML-DSA certificate | ML-DSA-44, ML-DSA-65, ML-DSA-87 | yes | RFC 9964; RFC 9881; ETSI TS 119 312 V2.1.1 Table A.3 | `app/ferrosmart/src/wallet/lote.rs` |
| Trusted list (LoTE) signature verification by any other certificate | ES256, ES384, RS256 to PS512 | no | the trusted list operator's: it signs the list with its own certificate, and ETSI TS 119 312 V2.1.1 Table A.3 asks the issuer of a signer certificate only to support ML-DSA as a should (#936) | `app/ferrosmart/src/wallet/lote.rs` |
| Client secret and Basic password hashing | Argon2id | yes | NIST IR 8547 4.1.3 | `app/ferrosmart/src/clients.rs, crates/ferrohealth-smart/src/basic.rs` |
| Basic credential cache key | HMAC-SHA-256 | yes | NIST IR 8547 4.1.3 | `crates/ferrohealth-smart/src/basic/cache.rs` |
| Upstream login sealed for a refresh | HKDF-SHA-256, AES-256-GCM | yes | NIST IR 8547 4.1.3 | `app/ferrosmart/src/upstream/again.rs` |
| Codes, tokens, request ids, challenges and launches at rest, and PKCE | SHA-256 | yes | NIST IR 8547 4.1.3 | `app/ferrosmart/src/authorize/mod.rs, crates/ferrohealth-smart/src/oidc.rs` |
| Sealing of the console's cookies | AES-256-GCM | yes | NIST IR 8547 4.1.3 | `app/ferrosmart-console/src/console.rs` |
| crates.io publishing | Trusted Publishing (OIDC token from GitHub, RS256) | no | GitHub's: its OIDC token is RS256 (GitHub Actions, OpenID Connect, Understanding the OIDC token) | `.github/workflows/release.yml, .github/workflows/publish-crates.yml` |
| Release provenance and SBOM attestations | Sigstore attestation (ECDSA P-256) | no | Sigstore's: its signer makes an ephemeral ECDSA P-256 key (sigstore-js, packages/sign/src/signer/fulcio/ephemeral.ts) | `.github/workflows/release-crate.yml, .github/workflows/release-ferrosmart-build.yml, .github/workflows/release-ferrosmart-image.yml` |
<!-- end of the post-quantum table -->
