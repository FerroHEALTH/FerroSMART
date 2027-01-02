// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The checked settings the server runs on, resolved from [`Config`].

#![expect(
    clippy::disallowed_types,
    reason = "an OAuth 2.0, OpenID Connect or SMART document is a JSON object whose members take any JSON type"
)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ferrohealth_config::libpq::{Profile, Transport, judge_transport};
use ferrohealth_secret::file::require_secret;
use ferrohealth_secret::secret_url::SecretUrl;
use ferrohealth_server::section::ServerSection;
use ferrohealth_smart::client::assertion::AssertionKey;
use ferrohealth_smart::client::keys::KeyRing;
use ferrohealth_smart::client::outbound::OutboundClient;
use ferrohealth_smart::config::ServerTls;
use ferrohealth_smart::jws::algorithm::Algorithm;
use ihe_atna::atna::feed::FeedRepository;
use ihe_atna::balp::{NetworkAddress, Observer, SOURCE_SECURITY_SERVER};
use secrecy::{ExposeSecret as _, SecretString};
use url::Url;

use crate::upstream::{
    AssertionKeys, Authentication, Effective, OidcSection, OidcUpstream, PrivateKeyJwtSection,
    Protocol, Upstream, UpstreamSection,
};

use crate::config::error::Error;
use crate::config::lookup::fhir_user_lookups;
use crate::config::role::{self, RoleTable};
use crate::config::{AuditSection, BrandingSection, Config, KeysSection, SigningKeysSection};
use crate::signing::SigningKeys;
use crate::store::signing::Schedule;

/// The settings the server runs on.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The `[server]` section.
    pub server: ServerSection,
    /// The issuer identifier exactly as configured, which every document
    /// repeats, since a client holds the `issuer` it reads "identical" to
    /// the one it was configured with (RFC 8414 §3.3).
    pub issuer: String,
    /// The issuer identifier as a URL, for its path.
    pub issuer_url: Url,
    /// How long an access token lives.
    pub access_token_lifetime: Duration,
    /// How long an `offline_access` refresh token lasts unused.
    pub refresh_idle: Duration,
    /// How long an `online_access` refresh token lasts unused.
    pub online_idle: Duration,
    /// How long lasting access that rests on a role lasts when the provider
    /// cannot be asked about it again.
    pub role_access_lifetime: Duration,
    /// The keys that sign every token, in rotation.
    pub keys: Arc<SigningKeys>,
    /// The connection URL of the database.
    pub database_url: SecretString,
    /// What the transport rule found the database URL to be, which the
    /// start warns about when `ferrosmart.database.unverified_transport`
    /// accepted it.
    pub database_transport: Transport,
    /// The most connections one replica holds.
    pub max_connections: u32,
    /// The base URLs of the resource servers, each as configured.
    pub resources: Vec<String>,
    /// The base URLs among them that serve openEHR.
    pub openehr_resources: Vec<String>,
    /// The algorithm of each base whose access tokens are not signed
    /// `RS256`.
    pub token_algorithms: BTreeMap<String, Algorithm>,
    /// The subject namespace of each openEHR base that names one.
    pub subject_namespaces: BTreeMap<String, String>,
    /// The FHIR base each openEHR base that names one is paired with.
    pub pairings: BTreeMap<String, Pairing>,
    /// What a representative may be granted at each openEHR base that decides
    /// who may act for whom.
    pub representative_scopes: BTreeMap<String, Vec<String>>,
    /// The openEHR bases a professional's token for each openEHR base that
    /// names any is exchanged for.
    pub onward_resources: BTreeMap<String, Vec<String>>,
    /// The purposes of use each openEHR base that names any accepts.
    pub purposes: BTreeMap<String, Purposes>,
    /// The `fhirUser` lookups of each FHIR base that names any
    /// (`docs/architecture.md` §13.6 item 9).
    pub fhir_user_lookups: BTreeMap<String, Vec<crate::config::FhirUserLookupSection>>,
    /// The patient index of each FHIR base that names one
    /// (`docs/architecture.md` §13.32).
    pub patient_indexes: BTreeMap<String, crate::config::PatientIndexSection>,
    /// The search each FHIR base that names one lists a professional's
    /// assigned patients by.
    pub assigned: BTreeMap<String, crate::config::Assigned>,
    /// How long a chosen patient stays on the person's recent list; zero
    /// keeps none.
    pub recent_retention: Duration,
    /// The upstream providers people log in at, in configuration order.
    pub upstreams: Vec<Upstream>,
    /// FerroSMART as a SAML 2.0 service provider, when `[ferrosmart.saml]`
    /// is set.
    pub saml: Option<Arc<crate::upstream::saml::ServiceProviderSettings>>,
    /// The scopes each role may be granted.
    pub roles: RoleTable,
    /// The roles that count from each provider, by the provider's name.
    pub provider_roles: BTreeMap<String, RoleTable>,
    /// The least level of assurance every person's login reaches.
    pub assurance_minimum: crate::assurance::Floor,
    /// Whether every authorization request arrives pushed (RFC 9126 §4).
    pub require_pushed_authorization_requests: bool,
    /// The deployment's name.
    pub name: String,
    /// The deployment's words on the pages.
    pub branding: BrandingSection,
    /// The scopes an app that registered itself may be granted at most,
    /// when the deployment lets apps register themselves.
    pub registration: Option<Vec<String>>,
    /// The User Access Brands Bundle, when the deployment publishes one.
    pub brand: Option<crate::brands::Brands>,
    /// Where every login and token is recorded.
    pub audit: AuditSettings,
    /// FerroSMART's own SMART Backend Services client, when
    /// `[ferrosmart.backend]` is set.
    pub backend: Option<Backend>,
    /// The UI of `[ferrosmart.interaction]`, which answers every screen of
    /// an authorization.
    pub interaction: Interaction,
    /// The trusted assertion issuers of `[[ferrosmart.assertion_issuer]]`,
    /// by client; empty when the token exchange takes no assertion.
    pub assertion_issuers: BTreeMap<String, crate::config::assertion_issuer::AssertionIssuer>,
    /// The clients that may ask the token exchange for the write a person's
    /// consent needs, from `[ferrosmart.token_exchange]`.
    pub consent_writers: std::collections::BTreeSet<String>,
    /// The onward exchanges a client may ask for beyond the reads, by its
    /// `client_id` and the onward resource.
    pub onward_exchanges: crate::config::token_exchange::OnwardExchanges,
}

/// The UI that answers the screens of an authorization, resolved
/// from `[ferrosmart.interaction]` (`docs/architecture.md` §13.34).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interaction {
    /// Where the browser is sent with `?challenge=`.
    pub url: Url,
    /// The UI's error page, `error` resolved against [`Self::url`]: a
    /// fault with no live request is sent there with its code alone.
    pub error_url: Url,
    /// The UI's signed-out page, `signed-out` resolved against [`Self::url`]:
    /// a logout with no app to return to ends there.
    pub signed_out_url: Url,
    /// The UI's stayed page, `stayed` resolved against [`Self::url`]: a
    /// logout the person declined ends there.
    pub stayed_url: Url,
    /// The client the UI's back end calls the interaction API as.
    pub client_id: String,
}

/// FerroSMART's own SMART Backend Services client, resolved from
/// `[ferrosmart.backend]`.
#[derive(Debug, Clone)]
pub struct Backend {
    /// The `client_id` it is registered under: FerroSMART's issuer
    /// identifier, which a resource server's `ferrosmart` preset reads as the
    /// authorization server itself (`issuer_client_is_person`).
    pub client_id: String,
    /// The ring that signs its client assertions.
    pub keys: Arc<KeyRing>,
}

/// The audit lane, resolved from `[ferrosmart.audit]`.
#[derive(Debug, Clone)]
pub struct AuditSettings {
    /// The Audit Record Repository's FHIR Feed, when the records are
    /// forwarded.
    pub feed: Option<FeedRepository>,
    /// FerroSMART as the recording system.
    pub observer: Observer,
}

impl Settings {
    /// Returns the absolute URL of the endpoint at `route` under the issuer,
    /// as the metadata names it (SMART App Launch 2.2.0, Conformance: "All
    /// endpoint URLs in the response document SHALL be absolute URLs").
    #[must_use]
    pub fn endpoint(&self, route: &str) -> String {
        format!("{}{route}", self.issuer.trim_end_matches('/'))
    }

    /// Returns the bases a grant for `audience` reaches: its own, and the FHIR
    /// base paired with it (`docs/architecture.md` §13.6 item 11).
    pub fn reached<'a>(&'a self, audience: &'a str) -> impl Iterator<Item = &'a str> {
        let paired = self.pairings.get(audience);
        std::iter::once(audience).chain(paired.map(|pairing| pairing.fhir_base.as_str()))
    }

    /// Returns [`Settings::endpoint`] as a URL.
    #[must_use]
    pub fn endpoint_url(&self, route: &str) -> Url {
        let mut url = self.issuer_url.clone();
        let path = format!("{}{route}", self.issuer_url.path().trim_end_matches('/'));
        url.set_path(&path);
        url
    }

    /// Returns the configured base FerroSMART issues tokens for that is the
    /// URL `named`: a resource server or the patient index of one
    /// (`docs/architecture.md` §13.32), in its configured spelling.
    #[must_use]
    pub fn served(&self, named: &str) -> Option<&str> {
        base_named(&self.resources, named).or_else(|| {
            self.patient_indexes
                .values()
                .map(|index| index.base.as_str())
                .find(|base| same_url(base, named))
        })
    }

    /// Returns the algorithm the access tokens for `audience` are signed
    /// with: the one its `[[ferrosmart.resource]]` names, else `RS256`,
    /// which every resource server verifies (RFC 9068 §2.1).
    #[must_use]
    pub fn token_algorithm(&self, audience: &str) -> Algorithm {
        self.token_algorithms
            .get(audience)
            .copied()
            .unwrap_or(Algorithm::Rs256)
    }

    /// Returns the path of the RFC 8414 §3 metadata: the well-known suffix
    /// inserted between the host and the issuer's path.
    #[must_use]
    pub fn metadata_path(&self) -> String {
        format!(
            "/.well-known/oauth-authorization-server{}",
            self.issuer_url.path().trim_end_matches('/')
        )
    }
}

impl Config {
    /// Resolves the tree into the [`Settings`] the server runs on, reading
    /// the key files.
    ///
    /// # Errors
    /// Returns [`Error`] naming the first key the server cannot run with.
    pub fn resolve(&self) -> Result<Settings, Error> {
        let section = &self.ferrosmart;
        if section.issuer.is_empty() {
            return Err(Error::Missing {
                key: "ferrosmart.issuer",
            });
        }
        let issuer = ferrohealth_smart::metadata::issuer_url(&section.issuer)
            .map_err(|source| Error::Issuer { source })?;
        // NOTE: RFC 8414 §3, the metadata of an issuer with a path sits beside that
        // path, so the issuer's path is the one the routes are served under.
        if issuer.path().trim_end_matches('/') != self.server.base_path.as_str() {
            return Err(Error::IssuerPath);
        }
        some_lifetimes(section)?;
        // NOTE: SMART App Launch 2.2.0, App Launch, Response, access tokens SHOULD
        // have a valid lifetime no greater than one hour.
        if section.access_token_lifetime.get() > Duration::from_secs(3600) {
            return Err(Error::LongLifetime);
        }
        if section.database.max_connections == 0 {
            return Err(Error::Zero {
                key: "ferrosmart.database.max_connections",
            });
        }
        let database_url: SecretString = require_secret(
            "ferrosmart.database.url",
            section
                .database
                .url
                .as_ref()
                .map(ferrohealth_secret::secret::Secret::to_secret_string),
            section.database.url_file.as_deref(),
        )?;
        // NOTE: no specification governs this: our own design; FerroSMART has no development
        // profile, so the family's transport rule always holds.
        let database_transport = judge_transport(
            "ferrosmart.database.url",
            &SecretUrl::new(database_url.expose_secret()),
            Profile::Production,
            section.database.unverified_transport,
        )?;
        let keys = Arc::new(signing_keys(
            &section.keys,
            section.access_token_lifetime.get(),
        )?);
        let openehr_resources: Vec<String> = section
            .resource
            .iter()
            .filter(|resource| resource.kind == crate::config::ResourceKind::Openehr)
            .map(|resource| resource.base.clone())
            .collect();
        let assertion_issuers = crate::config::assertion_issuer::assertion_issuers(
            &section.assertion_issuer,
            &openehr_resources,
        )?;
        let onward_resources = crate::config::onward::onward_resources(&section.resource)?;
        let roles = role::roles(&section.role)?;
        let onward_exchanges = crate::config::token_exchange::onward_exchanges(
            &section.token_exchange,
            &onward_resources,
            &roles,
        )?;
        Ok(Settings {
            server: self.server.clone(),
            issuer: section.issuer.clone(),
            issuer_url: issuer.clone(),
            access_token_lifetime: section.access_token_lifetime.get(),
            refresh_idle: section.refresh_idle.get(),
            online_idle: section.online_idle.get(),
            role_access_lifetime: section.role_access_lifetime.get(),
            keys: Arc::clone(&keys),
            database_url,
            database_transport,
            max_connections: section.database.max_connections,
            resources: resources(&section.resource)?,
            openehr_resources,
            token_algorithms: token_algorithms(&section.resource, &keys)?,
            subject_namespaces: subject_namespaces(&section.resource)?,
            pairings: pairings(&section.resource)?,
            representative_scopes: representative_scopes(&section.resource)?,
            onward_resources,
            purposes: purposes(&section.resource)?,
            fhir_user_lookups: fhir_user_lookups(&section.resource, &section.upstream)?,
            patient_indexes: patient_indexes(&section.resource)?,
            assigned: assigned(&section.resource)?,
            recent_retention: section.picker.recent_retention.get(),
            upstreams: upstreams(&section.upstream, &keys, section.assurance_minimum, &issuer)?,
            saml: service_provider(section)?,
            roles,
            provider_roles: role::by_provider(&section.role, &section.upstream)?,
            assurance_minimum: section.assurance_minimum,
            require_pushed_authorization_requests: section.require_pushed_authorization_requests,
            name: section.name.clone(),
            branding: branding(&section.branding)?,
            registration: registration(&section.registration)?,
            brand: brand(section)?,
            audit: audit(&section.audit, &issuer)?,
            backend: backend(section, &keys)?,
            interaction: interaction(section.interaction.as_ref())?,
            assertion_issuers,
            consent_writers: crate::config::token_exchange::consent_writers(
                &section.token_exchange,
            )?,
            onward_exchanges,
        })
    }
}

/// Refuses a lifetime of `section` that is zero.
fn some_lifetimes(section: &crate::config::FerroSmartSection) -> Result<(), Error> {
    for (key, lifetime) in [
        (
            "ferrosmart.access_token_lifetime",
            section.access_token_lifetime,
        ),
        ("ferrosmart.refresh_idle", section.refresh_idle),
        ("ferrosmart.online_idle", section.online_idle),
        (
            "ferrosmart.role_access_lifetime",
            section.role_access_lifetime,
        ),
    ] {
        if lifetime.is_zero() {
            return Err(Error::Zero { key });
        }
    }
    Ok(())
}

/// Returns the User Access Brand `section` publishes over its FHIR bases,
/// named by the deployment's name when it names none of its own.
fn brand(
    section: &crate::config::FerroSmartSection,
) -> Result<Option<crate::brands::Brands>, Error> {
    section
        .brand
        .as_ref()
        .map(|brand| {
            let fhir: Vec<String> = section
                .resource
                .iter()
                .filter(|resource| resource.kind == crate::config::ResourceKind::Fhir)
                .map(|resource| resource.base.clone())
                .collect();
            let bundle = format!(
                "{}{}",
                section.issuer.trim_end_matches('/'),
                crate::brands::BRANDS_ROUTE
            );
            let mut brand = brand.clone();
            if brand.name.trim().is_empty() {
                brand.name.clone_from(&section.name);
            }
            crate::brands::Brands::resolve(&brand, &fhir, &bundle)
        })
        .transpose()
        .map_err(Error::from)
}

/// The names of `[ferrosmart.backend.keys]`, the ring that signs
/// FerroSMART's own client assertions to its token endpoint.
const BACKEND_KEYS: RingNames = RingNames {
    current: "ferrosmart.backend.keys.private_key_file",
    previous: "ferrosmart.backend.keys.previous_private_key_file",
    next: "ferrosmart.backend.keys.next_private_key_file",
};

/// Returns FerroSMART's own Backend Services client `section` names.
///
/// A deployment that logs people in at a FHIR base reads their launch
/// patient as that client, so it needs one (`docs/architecture.md` §13.33).
fn backend(
    section: &crate::config::FerroSmartSection,
    tokens: &SigningKeys,
) -> Result<Option<Backend>, Error> {
    let rule = |rule| Error::Backend { rule };
    let logs_in = !section.upstream.is_empty() || section.saml.is_some();
    let fhir = section
        .resource
        .iter()
        .any(|resource| resource.kind == crate::config::ResourceKind::Fhir);
    let Some(backend) = &section.backend else {
        return if logs_in && fhir {
            Err(rule(
                "people log in at a FHIR base, so `[ferrosmart.backend]` is set",
            ))
        } else {
            Ok(None)
        };
    };
    // NOTE: RFC 8414 §2, the token endpoint it authenticates to, FerroSMART's own,
    // lists RS384, ES384 and the ML-DSA algorithms (RFC 9964).
    let algorithm = match backend.algorithm.as_str() {
        "ES384" => Algorithm::Es384,
        "RS384" => Algorithm::Rs384,
        "ML-DSA-44" => Algorithm::MlDsa44,
        "ML-DSA-65" => Algorithm::MlDsa65,
        "ML-DSA-87" => Algorithm::MlDsa87,
        _ => {
            return Err(rule(
                "`algorithm` is `ES384`, `RS384`, `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`",
            ));
        }
    };
    let ring = key_ring(&backend.keys, &BACKEND_KEYS, algorithm)?;
    if signs_tokens(&ring, tokens) {
        return Err(rule(
            "the assertion keys share no key with `[ferrosmart.keys]`",
        ));
    }
    Ok(Some(Backend {
        client_id: section.issuer.clone(),
        keys: Arc::new(ring),
    }))
}
/// Returns the UI `section` names, which every deployment sets: an `https`
/// URL (`http` on a loopback host) with no query and no fragment, and the
/// client it calls the interaction API as.
fn interaction(section: Option<&crate::config::InteractionSection>) -> Result<Interaction, Error> {
    let section = section.ok_or(Error::Missing {
        key: "ferrosmart.interaction",
    })?;
    let rule = |rule| Error::Interaction { rule };
    // NOTE: RFC 6749 §3.1, the UI is part of the authorization endpoint's
    // exchange with the person, so it takes the issuer's rule, loopback included.
    let url = ferrohealth_smart::metadata::issuer_url(&section.url)
        .map_err(|source| Error::InteractionUrl { source })?;
    if section.client_id.trim().is_empty() {
        return Err(rule("`client_id` names the UI's registered client"));
    }
    // NOTE: RFC 3986 §5.2, each page with no challenge is a relative reference
    // resolved against the UI's URL, so it sits beside the challenge page.
    let beside = |page| {
        url.join(page).ok().ok_or(rule(
            "`url` takes the relative references of the UI's pages",
        ))
    };
    Ok(Interaction {
        error_url: beside("error")?,
        signed_out_url: beside("signed-out")?,
        stayed_url: beside("stayed")?,
        url,
        client_id: section.client_id.clone(),
    })
}

/// Returns the audit lane `section` describes for the server at `issuer`.
fn audit(section: &AuditSection, issuer: &Url) -> Result<AuditSettings, Error> {
    let feed = section
        .feed
        .as_ref()
        .map(|endpoint| {
            let client = OutboundClient::build(endpoint, "ferrosmart.audit.feed", &ServerTls)
                .map_err(|source| Error::AuditFeed { source })?;
            let base = client.url().clone();
            let between_rounds = Duration::from(client.retry().max_backoff);
            FeedRepository::new(
                &base,
                Arc::new(crate::audit_feed::OutboundFeed(client)),
                between_rounds,
            )
            .map_err(|source| Error::AuditBase { source })
        })
        .transpose()?;
    let host = issuer.host_str().unwrap_or_default().to_owned();
    let source_id = if section.source_id.is_empty() {
        host.clone()
    } else {
        section.source_id.clone()
    };
    Ok(AuditSettings {
        feed,
        // NOTE: FHIR R4 security-source-type, 6 "Security Server": the system
        // that authenticates people and issues tokens.
        observer: Observer {
            source_id,
            site: section.site.clone(),
            host: NetworkAddress::host(&host),
            source_types: vec![SOURCE_SECURITY_SERVER],
        },
    })
}

/// Returns `section` once its style URL holds: empty, or an https URL.
fn branding(section: &BrandingSection) -> Result<BrandingSection, Error> {
    let style = &section.smart_style_url;
    // NOTE: SMART App Launch 2.2.0, App Launch, Styling: the app downloads the
    // document `smart_style_url` names, so it is an absolute https URL.
    if !style.is_empty() && Url::parse(style).map_or(true, |url| url.scheme() != "https") {
        return Err(Error::StyleUrl);
    }
    Ok(section.clone())
}

/// Returns the ceiling of an app that registers itself, when `section`
/// opens the registration endpoint: scope tokens that are neither `user/` nor
/// `system/`, since professional and backend apps are an administrator's to
/// register (RFC 7591 §5 keeps an app's own metadata self-asserted).
fn registration(
    section: &crate::config::RegistrationSection,
) -> Result<Option<Vec<String>>, Error> {
    if !section.open {
        return Ok(None);
    }
    let rule = |rule| Error::Registration { rule };
    let scopes: Vec<String> = section
        .scope
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    if scopes.is_empty() {
        return Err(rule("an open registration names its `scope`"));
    }
    if scopes
        .iter()
        .any(|scope| !ferrohealth_smart::scope::is_scope_token(scope))
    {
        return Err(rule(
            "`scope` holds a value outside the RFC 6749 §3.3 character set",
        ));
    }
    if scopes
        .iter()
        .any(|scope| scope.starts_with("user/") || scope.starts_with("system/"))
    {
        return Err(rule("`scope` holds a `user/` or `system/` scope"));
    }
    Ok(Some(scopes))
}

/// The configuration keys of one ring's three files, for its errors.
struct RingNames {
    /// The current key's file.
    current: &'static str,
    /// The previous key's file.
    previous: &'static str,
    /// The next key's file.
    next: &'static str,
}

/// The names of `[ferrosmart.upstream.oidc.private_key_jwt.keys]`, the ring that
/// signs client assertions to the upstream provider.
const ASSERTION_KEYS: RingNames = RingNames {
    current: "ferrosmart.upstream.oidc.private_key_jwt.keys.private_key_file",
    previous: "ferrosmart.upstream.oidc.private_key_jwt.keys.previous_private_key_file",
    next: "ferrosmart.upstream.oidc.private_key_jwt.keys.next_private_key_file",
};

/// Returns the signing keys `section` names, rotating so a key is published
/// a JWK Set cache lifetime before it signs and stays published for the
/// longest token it signed after that (`docs/architecture.md` §13.11).
fn signing_keys(
    section: &SigningKeysSection,
    access_token_lifetime: Duration,
) -> Result<SigningKeys, Error> {
    const KEY: &str = "ferrosmart.keys.private_key_files";
    const PS256_KEY: &str = "ferrosmart.keys.ps256_private_key_files";
    let mut pool: Vec<AssertionKey> = Vec::with_capacity(
        section
            .private_key_files
            .len()
            .saturating_add(section.ps256_private_key_files.len()),
    );
    let named = section
        .private_key_files
        .iter()
        .map(|path| token_key(KEY, path))
        .chain(
            section
                .ps256_private_key_files
                .iter()
                .map(|path| ps256_key(PS256_KEY, path)),
        );
    for key in named {
        let key = key?;
        if pool.iter().any(|other| other.kid() == key.kid()) {
            return Err(Error::RepeatedKey {
                kid: key.kid().to_owned(),
            });
        }
        pool.push(key);
    }
    let lead = crate::server::JWKS_MAX_AGE.saturating_add(crate::signing::REFRESH_INTERVAL);
    let schedule = Schedule {
        period: section.rotation_period.get(),
        lead,
        retirement: lead.saturating_add(access_token_lifetime),
    };
    if schedule.period < schedule.retirement {
        return Err(Error::RotationPeriod {
            shortest: schedule.retirement,
        });
    }
    if pool.is_empty() {
        return Err(Error::Missing { key: KEY });
    }
    SigningKeys::new(pool, schedule).map_err(|_no_rs256| Error::NoRs256Key)
}

/// Reads the RSA key at `path`, which `key` names, to sign PS256 (RFC 7518
/// §3.5), a key of its own so each key signs one algorithm (RFC 8725 §3.1).
fn ps256_key(key: &'static str, path: &Path) -> Result<AssertionKey, Error> {
    let pem = std::fs::read(path).map_err(|source| Error::KeyFile {
        key,
        path: path.to_owned(),
        source,
    })?;
    let read =
        AssertionKey::from_pem(&pem, None, None).map_err(|source| Error::Key { key, source })?;
    if !read.algorithm().is_rsa() {
        return Err(Error::TokenKeyType {
            path: path.to_owned(),
        });
    }
    read.with_algorithm(Algorithm::Ps256)
        .map_err(|source| Error::Key { key, source })
}

/// Reads the token signing key at `path`, which `key` names: an RSA key
/// signs RS256 (RFC 9068 §2.1), a P-256 key ES256 (RFC 7518 §3.4), an
/// Ed25519 key `EdDSA` (RFC 8037 §3.1) and an ML-DSA-65 key ML-DSA-65 (RFC
/// 9964 §5, RFC 9881 §6).
fn token_key(key: &'static str, path: &Path) -> Result<AssertionKey, Error> {
    let pem = std::fs::read(path).map_err(|source| Error::KeyFile {
        key,
        path: path.to_owned(),
        source,
    })?;
    let read =
        AssertionKey::from_pem(&pem, None, None).map_err(|source| Error::Key { key, source })?;
    match read.algorithm() {
        Algorithm::MlDsa65 | Algorithm::Es256 | Algorithm::EdDsa => Ok(read),
        algorithm if algorithm.is_rsa() => read
            .with_algorithm(Algorithm::Rs256)
            .map_err(|source| Error::Key { key, source }),
        _ => Err(Error::TokenKeyType {
            path: path.to_owned(),
        }),
    }
}

/// Returns the ring `keys` names: the current key, the previous one for its
/// overlap and the next one, each read to sign with `algorithm`.
fn key_ring(keys: &KeysSection, names: &RingNames, algorithm: Algorithm) -> Result<KeyRing, Error> {
    let path = keys
        .private_key_file
        .as_deref()
        .ok_or(Error::Missing { key: names.current })?;
    let kid = (!keys.kid.is_empty()).then(|| keys.kid.clone());
    let mut ring = KeyRing::new(read_key(names.current, path, kid, algorithm)?);
    if let Some(path) = keys.previous_private_key_file.as_deref() {
        let previous = read_key(names.previous, path, None, algorithm)?;
        ring = if keys.previous_key_overlap.is_zero() {
            ring.with_previous_until_removed(previous)
        } else {
            ring.with_previous_for(previous, keys.previous_key_overlap.get())
        }
        .map_err(|source| Error::KeyRing { source })?;
    }
    if let Some(path) = keys.next_private_key_file.as_deref() {
        let next = read_key(names.next, path, None, algorithm)?;
        ring = ring
            .with_next(next)
            .map_err(|source| Error::KeyRing { source })?;
    }
    Ok(ring)
}

/// Reads the key at `path`, which `key` names, to sign with `algorithm`.
fn read_key(
    key: &'static str,
    path: &Path,
    kid: Option<String>,
    algorithm: Algorithm,
) -> Result<AssertionKey, Error> {
    let pem = std::fs::read(path).map_err(|source| Error::KeyFile {
        key,
        path: path.to_owned(),
        source,
    })?;
    AssertionKey::from_pem(&pem, Some(algorithm), kid).map_err(|source| Error::Key { key, source })
}

/// Returns whether `a` and `b` are the same URL: equal as written, or equal
/// once each is parsed and normalized, so `https://ehr.example.org`
/// is `https://ehr.example.org/`.
#[must_use]
pub fn same_url(a: &str, b: &str) -> bool {
    // NOTE: RFC 3986 §6.2.2 and §6.2.3, case, percent-encoding and an empty
    // http or https path ("/") are normalized before URIs are compared.
    a == b || matches!((Url::parse(a), Url::parse(b)), (Ok(a), Ok(b)) if a == b)
}

/// Returns the base of `bases` that is the URL `named` (see [`same_url`]),
/// in the spelling `bases` holds it in.
#[must_use]
pub fn base_named<'a>(bases: &'a [String], named: &str) -> Option<&'a str> {
    bases
        .iter()
        .map(String::as_str)
        .find(|base| same_url(base, named))
}

/// Returns the base URLs `sections` configure: at least one, each an
/// absolute `https` URL (a loopback host may be `http`) with no query and
/// no fragment, none twice.
fn resources(sections: &[crate::config::ResourceSection]) -> Result<Vec<String>, Error> {
    if sections.is_empty() {
        return Err(Error::Resource {
            rule: "at least one resource server is configured",
        });
    }
    let mut bases: Vec<String> = Vec::with_capacity(sections.len());
    for section in sections {
        // NOTE: SMART App Launch 2.2.0, the `aud` is the "URL of the EHR resource
        // server"; the loopback exception is the one `issuer_url` makes.
        ferrohealth_smart::metadata::issuer_url(&section.base)
            .map_err(|source| Error::ResourceBase { source })?;
        if base_named(&bases, &section.base).is_some() {
            return Err(Error::Resource {
                rule: "a base is configured twice",
            });
        }
        bases.push(section.base.clone());
    }
    Ok(bases)
}

/// Returns the algorithm of each base in `sections` that names one other
/// than `RS256`, once a key of `keys` signs it.
fn token_algorithms(
    sections: &[crate::config::ResourceSection],
    keys: &SigningKeys,
) -> Result<BTreeMap<String, Algorithm>, Error> {
    let mut algorithms = BTreeMap::new();
    for section in sections {
        let Some(algorithm) = section.access_token_signing_alg else {
            continue;
        };
        if keys.ring(algorithm).is_none() {
            return Err(Error::Resource {
                rule: "`access_token_signing_alg` names an algorithm a key of `[ferrosmart.keys]` signs",
            });
        }
        if algorithm != Algorithm::Rs256 {
            algorithms.insert(section.base.clone(), algorithm);
        }
    }
    Ok(algorithms)
}

/// Returns the subject namespace of each openEHR base in `sections` that
/// names one.
fn subject_namespaces(
    sections: &[crate::config::ResourceSection],
) -> Result<BTreeMap<String, String>, Error> {
    let mut namespaces = BTreeMap::new();
    for section in sections {
        let Some(namespace) = &section.subject_namespace else {
            continue;
        };
        // NOTE: openEHR ITS-REST 1.1.0, ehr_get_by_subject, the namespace is matched
        // against `EHR_STATUS.subject`, which only an openEHR server holds.
        if section.kind != crate::config::ResourceKind::Openehr {
            return Err(Error::Resource {
                rule: "a `subject_namespace` is for an openEHR base",
            });
        }
        if namespace.trim().is_empty() {
            return Err(Error::Resource {
                rule: "a `subject_namespace` is not empty",
            });
        }
        namespaces.insert(section.base.clone(), namespace.clone());
    }
    Ok(namespaces)
}

/// Returns the patient index of each FHIR base in `sections` that names
/// one, its base an absolute URL and its system an absolute URI.
fn patient_indexes(
    sections: &[crate::config::ResourceSection],
) -> Result<BTreeMap<String, crate::config::PatientIndexSection>, Error> {
    let mut indexes = BTreeMap::new();
    for section in sections {
        let Some(index) = &section.patient_index else {
            continue;
        };
        if section.kind != crate::config::ResourceKind::Fhir {
            return Err(Error::Resource {
                rule: "a `patient_index` is for a FHIR base",
            });
        }
        if Url::parse(&index.base).is_err() {
            return Err(Error::Resource {
                rule: "a `patient_index` `base` is an absolute URL",
            });
        }
        // NOTE: FHIR R4 Identifier.system is a uri, "an absolute URI".
        if Url::parse(&index.system).is_err() {
            return Err(Error::Resource {
                rule: "a `patient_index` `system` is an absolute URI",
            });
        }
        indexes.insert(section.base.clone(), index.clone());
    }
    Ok(indexes)
}

/// The FHIR server an openEHR base is paired with, and how one of its
/// patients names their EHR's subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pairing {
    /// The FHIR base, one of the configured FHIR resource servers.
    pub fhir_base: String,
    /// The `system` of the `Patient.identifier` that carries the subject id.
    pub subject_system: String,
}

/// Returns the assigned-patient search of each FHIR base in `sections` that
/// names one.
fn assigned(
    sections: &[crate::config::ResourceSection],
) -> Result<BTreeMap<String, crate::config::Assigned>, Error> {
    let mut assigned = BTreeMap::new();
    for section in sections {
        let Some(search) = section.assigned else {
            continue;
        };
        if section.kind != crate::config::ResourceKind::Fhir {
            return Err(Error::Resource {
                rule: "`assigned` is for a FHIR base",
            });
        }
        assigned.insert(section.base.clone(), search);
    }
    Ok(assigned)
}

/// Returns the pairing of each openEHR base in `sections` that names a
/// `fhir_base`.
fn pairings(
    sections: &[crate::config::ResourceSection],
) -> Result<BTreeMap<String, Pairing>, Error> {
    let refuse = |rule| Err(Error::Resource { rule });
    let mut pairings = BTreeMap::new();
    for section in sections {
        let (fhir_base, subject_system) = match (&section.fhir_base, &section.subject_system) {
            (None, None) => continue,
            (Some(fhir_base), Some(subject_system)) => (fhir_base, subject_system),
            _ => return refuse("`fhir_base` and `subject_system` are set together"),
        };
        // NOTE: SMART on openEHR draft, Service Discovery, `org.fhir.rest` is the FHIR
        // API of a platform whose required service is `org.openehr.rest`.
        if section.kind != crate::config::ResourceKind::Openehr {
            return refuse("a `fhir_base` is for an openEHR base");
        }
        // NOTE: openEHR ITS-REST 1.1.0, ehr_get_by_subject, the EHR is looked up by
        // a subject id and its namespace, so a paired base names the namespace.
        if section.subject_namespace.is_none() {
            return refuse("a base with a `fhir_base` names its `subject_namespace`");
        }
        let fhir = sections.iter().any(|other| {
            other.kind == crate::config::ResourceKind::Fhir && &other.base == fhir_base
        });
        if !fhir {
            return refuse("a `fhir_base` is a configured FHIR `ferrosmart.resource` base");
        }
        if subject_system.trim().is_empty() {
            return refuse("a `subject_system` is not empty");
        }
        pairings.insert(
            section.base.clone(),
            Pairing {
                fhir_base: fhir_base.clone(),
                subject_system: subject_system.clone(),
            },
        );
    }
    Ok(pairings)
}

/// Returns what a representative may be granted at each openEHR base in
/// `sections` that decides who may act for whom.
fn representative_scopes(
    sections: &[crate::config::ResourceSection],
) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let refuse = |rule| Err(Error::Resource { rule });
    let mut granted = BTreeMap::new();
    for section in sections {
        let Some(representatives) = &section.representatives else {
            continue;
        };
        if section.kind != crate::config::ResourceKind::Openehr {
            return refuse("`representatives` is for an openEHR base");
        }
        if section.subject_namespace.is_none() {
            return refuse("a base with `representatives` names its `subject_namespace`");
        }
        // NOTE: our own design (docs/architecture.md §13.6 item 16), the picker of a paired
        // base searches its FHIR server, which decides nothing about representation.
        if section.fhir_base.is_some() {
            return refuse("a base with `representatives` names no `fhir_base`");
        }
        let scopes = &representatives.scopes;
        if scopes.is_empty() || !scopes.iter().all(|scope| scope.starts_with("patient/")) {
            return refuse("the `scopes` of `representatives` are `patient/` scopes, at least one");
        }
        granted.insert(section.base.clone(), scopes.clone());
    }
    Ok(granted)
}

/// The purposes of use an openEHR base accepts, and their header.
///
/// A professional's picker lookup declares one in the header. No
/// specification governs a picker's purpose: our own design, as FerroEHR
/// reads it (`docs/architecture.md` §13.6 item 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Purposes {
    /// The header.
    pub header: http::HeaderName,
    /// The header a look-up states its reason in, when the server asks why.
    pub reason_header: http::HeaderName,
    /// The purposes, in configuration order, each code once.
    pub codes: Vec<PurposeOfUse>,
}

impl Purposes {
    /// Returns the purpose whose code is `code`.
    #[must_use]
    pub fn get(&self, code: &str) -> Option<&PurposeOfUse> {
        self.codes.iter().find(|purpose| purpose.code == code)
    }
}

/// One purpose of use an openEHR base accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurposeOfUse {
    /// The code, the header's value.
    pub code: String,
    /// The code system.
    pub system: String,
    /// The words the picker page shows.
    pub display: String,
}

/// The header a purpose is declared in when the table names none, the one
/// FerroEHR reads by default (its `[audit] purpose_header`).
const PURPOSE_HEADER: &str = "x-purpose-of-use";

/// The header a reason is stated in when the table names none, the one
/// FerroEHR reads by default (its `[audit] reason_header`).
const REASON_HEADER: &str = "x-access-reason";

/// Returns the purposes of each openEHR base in `sections` that names any.
fn purposes(
    sections: &[crate::config::ResourceSection],
) -> Result<BTreeMap<String, Purposes>, Error> {
    let refuse = |rule| Err(Error::Resource { rule });
    let mut purposes = BTreeMap::new();
    for section in sections {
        if section.purpose.is_empty() {
            if section.purpose_header.is_some() {
                return refuse("a `purpose_header` comes with `purpose` tables");
            }
            if section.reason_header.is_some() {
                return refuse("a `reason_header` comes with `purpose` tables");
            }
            continue;
        }
        if section.kind != crate::config::ResourceKind::Openehr {
            return refuse("a `purpose` is for an openEHR base");
        }
        let header = section.purpose_header.as_deref().unwrap_or(PURPOSE_HEADER);
        // NOTE: RFC 9110 §5.1, a field name is a token.
        let Ok(header) = http::HeaderName::try_from(header) else {
            return refuse("a `purpose_header` is a header name");
        };
        let reason_header = section.reason_header.as_deref().unwrap_or(REASON_HEADER);
        let Ok(reason_header) = http::HeaderName::try_from(reason_header) else {
            return refuse("a `reason_header` is a header name");
        };
        if reason_header == header {
            return refuse("a `reason_header` is another header than the `purpose_header`");
        }
        let mut codes: Vec<PurposeOfUse> = Vec::with_capacity(section.purpose.len());
        for purpose in &section.purpose {
            // NOTE: RFC 9110 §5.5, a field value of visible characters; a comma would
            // split it into a list (§5.6.1), so a code carries none.
            let visible = purpose
                .code
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b',');
            if purpose.code.is_empty() || !visible {
                return refuse("a `purpose` `code` is visible ASCII with no comma");
            }
            if codes.iter().any(|known| known.code == purpose.code) {
                return refuse("a `purpose` `code` is configured once per base");
            }
            // NOTE: FHIR R4 Coding.system is a uri, "an absolute URI".
            if Url::parse(&purpose.system).is_err() {
                return refuse("a `purpose` `system` is an absolute URI");
            }
            if purpose.display.trim().is_empty() {
                return refuse("a `purpose` names its `display`");
            }
            codes.push(PurposeOfUse {
                code: purpose.code.clone(),
                system: purpose.system.clone(),
                display: purpose.display.clone(),
            });
        }
        purposes.insert(
            section.base.clone(),
            Purposes {
                header,
                reason_header,
                codes,
            },
        );
    }
    Ok(purposes)
}

/// Returns the providers `sections` name, each by a name of its own and an
/// issuer of its own (OpenID Connect Discovery 1.0 §4.3 holds each issuer
/// to its metadata), checking each assertion ring against `keys` and each
/// provider's assurance against the deployment's `floor`.
fn upstreams(
    sections: &[UpstreamSection],
    keys: &SigningKeys,
    floor: crate::assurance::Floor,
    issuer: &Url,
) -> Result<Vec<Upstream>, Error> {
    let mut resolved: Vec<Upstream> = Vec::with_capacity(sections.len());
    for section in sections {
        let upstream = upstream(section, keys, floor, issuer)?;
        if resolved.iter().any(|other| other.name == upstream.name) {
            return Err(Error::Upstream {
                rule: "each entry has a name of its own",
            });
        }
        if resolved
            .iter()
            .any(|other| other.issuer() == upstream.issuer())
        {
            return Err(Error::Upstream {
                rule: "each entry has an issuer of its own",
            });
        }
        resolved.push(upstream);
    }
    Ok(resolved)
}

/// Returns the provider `section` names, a wallet answering under `issuer`.
fn upstream(
    section: &UpstreamSection,
    keys: &SigningKeys,
    floor: crate::assurance::Floor,
    issuer: &Url,
) -> Result<Upstream, Error> {
    let named = !section.name.is_empty()
        && section
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-');
    if !named {
        return Err(Error::Upstream {
            rule: "`name` is set, of letters, digits and `-`",
        });
    }
    let levels = wallet_assurance(section)?;
    // NOTE: no specification governs the entry: our own design, the table present
    // names the protocol and a preset fills only an OpenID Connect table (#733).
    let (protocol, fhir_user_claim, role_claims) = match (
        &section.oidc,
        &section.saml,
        &section.openid4vp,
    ) {
        (Some(oidc), None, None) => {
            let effective = oidc.effective(&section.defaults()?);
            let resolved = oidc_upstream(oidc, &effective, keys)?;
            (
                Protocol::Oidc(resolved),
                effective.fhir_user_claim,
                effective.role_claims,
            )
        }
        (None, _, _) if section.preset.is_some() => {
            return Err(Error::Upstream {
                rule: "a `preset` fills an `[ferrosmart.upstream.oidc]` table, never a SAML or wallet one",
            });
        }
        (None, Some(saml), None) => {
            let (resolved, fhir_user_claim, role_claims) = crate::upstream::saml::upstream(saml)?;
            (Protocol::Saml(resolved), fhir_user_claim, role_claims)
        }
        (None, None, Some(wallet)) => {
            let resolved = crate::upstream::wallet::upstream(wallet, issuer)?;
            (
                Protocol::Wallet(Box::new(resolved)),
                String::new(),
                Vec::new(),
            )
        }
        _ => {
            return Err(Error::Upstream {
                rule: "one of `[ferrosmart.upstream.oidc]`, `[ferrosmart.upstream.saml]` and `[ferrosmart.upstream.openid4vp]` is set",
            });
        }
    };
    let assurance = crate::assurance::Assurance::resolve(&levels, floor).map_err(|source| {
        Error::Assurance {
            name: section.name.clone(),
            source,
        }
    })?;
    let named = |claim: &String| !claim.is_empty();
    Ok(Upstream {
        name: section.name.clone(),
        label: if section.label.is_empty() {
            section.name.clone()
        } else {
            section.label.clone()
        },
        fhir_user_claim: Some(fhir_user_claim).filter(named),
        role_claims: role_claims.into_iter().filter(named).collect(),
        assurance,
        protocol,
    })
}

/// Returns the assurance of the entry `section`: its own table, or for a
/// wallet the one level of a PID (Regulation (EU) 2024/1183 Art 5a(11)),
/// whose table may set only a minimum.
fn wallet_assurance(
    section: &UpstreamSection,
) -> Result<crate::assurance::AssuranceSection, Error> {
    if section.openid4vp.is_none() {
        return Ok(section.assurance.clone());
    }
    if !section.assurance.levels.is_empty() {
        return Err(Error::Upstream {
            rule: "a wallet entry sets no `assurance.levels`: a PID login is at level high",
        });
    }
    Ok(crate::assurance::AssuranceSection {
        levels: BTreeMap::from([(
            String::from(crate::upstream::wallet::ACR),
            ferrohealth_smart::assurance::AssuranceLevel::High,
        )]),
        minimum: section.assurance.minimum,
    })
}

/// Returns FerroSMART's SAML 2.0 service provider `[ferrosmart.saml]`
/// describes, which every SAML 2.0 provider needs; a provider
/// answering by artifact needs its TLS client identity too
/// (saml-profiles-2.0-os §4.1.4.4).
fn service_provider(
    section: &crate::config::FerroSmartSection,
) -> Result<Option<Arc<crate::upstream::saml::ServiceProviderSettings>>, Error> {
    let entries: Vec<&crate::upstream::saml::SamlSection> = section
        .upstream
        .iter()
        .filter_map(|upstream| upstream.saml.as_ref())
        .collect();
    let Some(sp) = &section.saml else {
        if entries.is_empty() {
            return Ok(None);
        }
        return Err(Error::Missing {
            key: "ferrosmart.saml",
        });
    };
    let resolved = crate::upstream::saml::service_provider(sp, &section.issuer, &entries)?;
    let artifact = entries
        .iter()
        .any(|entry| entry.response_binding == crate::upstream::saml::ResponseBinding::Artifact);
    if artifact && !resolved.mutual_tls {
        return Err(Error::Upstream {
            rule: "a provider answering by artifact needs `[ferrosmart.saml.tls]` with a client identity",
        });
    }
    Ok(Some(Arc::new(resolved)))
}

/// Returns the OpenID Connect provider `section` names with the values
/// `effective` fills, authenticating with `keys`' current key under
/// `private_key_jwt`.
fn oidc_upstream(
    section: &OidcSection,
    effective: &Effective,
    keys: &SigningKeys,
) -> Result<OidcUpstream, Error> {
    if section.issuer.is_empty() || section.client_id.is_empty() {
        return Err(Error::Upstream {
            rule: "`issuer` and `client_id` are set",
        });
    }
    // NOTE: OpenID Connect Core 1.0 §9, private_key_jwt by default, or a secret as
    // HTTP Basic per provider (owner, 2026-11-19, #679, reversing #619); one of the two.
    let authentication = match (&section.private_key_jwt, &section.client_secret_basic) {
        (jwt, None) => Authentication::PrivateKeyJwt(assertion_keys(
            jwt.as_ref().unwrap_or(&PrivateKeyJwtSection::default()),
            &effective.algorithm,
            keys,
        )?),
        (None, Some(basic)) => Authentication::ClientSecretBasic(require_secret(
            "ferrosmart.upstream.oidc.client_secret_basic.secret",
            basic
                .secret
                .as_ref()
                .map(ferrohealth_secret::secret::Secret::to_secret_string),
            basic.secret_file.as_deref(),
        )?),
        (Some(_), Some(_)) => {
            return Err(Error::Upstream {
                rule: "one of `private_key_jwt` and `client_secret_basic` is set, never both",
            });
        }
    };
    Ok(OidcUpstream {
        issuer: section.issuer.clone(),
        client_id: section.client_id.clone(),
        authentication,
        scopes: effective.scopes.clone(),
        trusted_audiences: effective.trusted_audiences.clone(),
    })
}

/// Returns the assertion ring `section` names, signing at `algorithm`, the
/// provider's registration's, and naming the certificate it knows the
/// current key by, once it holds none of `tokens`' keys.
fn assertion_keys(
    section: &PrivateKeyJwtSection,
    algorithm: &str,
    tokens: &SigningKeys,
) -> Result<AssertionKeys, Error> {
    const KEY: &str = "ferrosmart.upstream.oidc.private_key_jwt";
    let algorithm = algorithm
        .parse::<Algorithm>()
        .map_err(|_unknown| Error::Upstream {
            rule: "`private_key_jwt.algorithm` names a JWS algorithm (RFC 7518 §3.1)",
        })?;
    let ring = key_ring(&section.keys, &ASSERTION_KEYS, algorithm)?;
    if signs_tokens(&ring, tokens) {
        return Err(Error::Upstream {
            rule: "the assertion keys share no key with `[ferrosmart.keys]`",
        });
    }
    let mut key = ring.current().clone();
    if let Some(path) = section.certificate_file.as_deref() {
        let pem = std::fs::read(path).map_err(|source| Error::KeyFile {
            key: "ferrosmart.upstream.oidc.private_key_jwt.certificate_file",
            path: path.to_owned(),
            source,
        })?;
        key = key
            .with_certificate(&pem)
            .map_err(|source| Error::Key { key: KEY, source })?;
    }
    if let Some(audience) = &section.audience
        && (audience.is_empty() || audience.contains(char::is_whitespace))
    {
        return Err(Error::Upstream {
            rule: "`private_key_jwt.audience` is one audience without whitespace, or is left out",
        });
    }
    Ok(AssertionKeys {
        signer: Box::new(key),
        ring: Arc::new(ring),
        audience: section.audience.clone(),
    })
}

/// Whether the assertion `ring` holds a key of the token keys `tokens`.
///
/// RFC 8725 §3.12: a key that signs client assertions never signs a token,
/// so an assertion ring shares no key with the token keys.
fn signs_tokens(ring: &KeyRing, tokens: &SigningKeys) -> bool {
    let pool: Vec<&AssertionKey> = tokens.pool().collect();
    shares_key(
        &ring.published(),
        &ferrohealth_smart::client::assertion::jwk_set(&pool),
    )
}

/// Whether the JWK Sets `one` and `other` publish a key in common, compared
/// by its RFC 7638 members.
fn shares_key(one: &serde_json::Value, other: &serde_json::Value) -> bool {
    let members = |set: &serde_json::Value| -> Vec<String> {
        set.get("keys")
            .and_then(serde_json::Value::as_array)
            .map_or_default(|keys| {
                keys.iter()
                    .map(|key| {
                        ["kty", "crv", "n", "e", "x", "y"]
                            .iter()
                            .map(|name| key.get(*name).map_or_default(ToString::to_string))
                            .collect::<Vec<_>>()
                            .join("|")
                    })
                    .collect()
            })
    };
    let theirs = members(other);
    members(one).iter().any(|key| theirs.contains(key))
}
