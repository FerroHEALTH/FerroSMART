// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The authorization code flow through the whole stack against a real
//! PostgreSQL and a stub upstream OpenID Provider: SMART App Launch 2.2.0,
//! standalone launch, with the consent page between the login and the code.

use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use axum::Router;
use axum::body::Body;
use ferrohealth_smart::client::assertion::AssertionKey;
use ferrosmart::authorize::COOKIE;
use ferrosmart::authorize::consent::{FhirUser, offer};
use ferrosmart::clients::{AuthMethod, ClientMetadata, GrantType, Material, resolve};
use ferrosmart::picker::Reach;
use ferrosmart::server::{AppState, router};
use ferrosmart::store::Store;
use http::{Request, StatusCode, header};
use http_body_util::BodyExt as _;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use url::Url;
use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

use self::interaction::route;
use crate::support::{
    ASSURANCE, Database, Keys, RESOURCE, SUBSTANTIAL_ACR, audit, bases, commit, config, events,
    from_client, iua_71, records,
};

/// FerroSMART's issuer in every case.
const ISSUER: &str = "https://smart.example.org";
/// The app's redirect URI.
const REDIRECT: &str = "https://app.example.org/callback";
const POST_LOGOUT: &str = "https://app.example.org/logged-out";
/// The `fhirUser` of the person a case logs in as unless it names another.
pub(crate) const PERSON: &str = "RelatedPerson/synthetic-1";
/// FerroSMART's client id at the provider.
pub(crate) const UPSTREAM_CLIENT: &str = "ferrosmart";
/// The deployment's SMART style document.
const STYLE: &str = "https://smart.example.org/smart-style.json";
/// The app's PKCE verifier and its S256 challenge (RFC 7636 Appendix B).
pub(crate) const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
/// The challenge of [`VERIFIER`].
pub(crate) const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// The scope a request asks for unless a case names another.
const SCOPE: &str = "openid fhirUser user/Observation.rs";
/// Where the external UI answers.
const UI: &str = "https://ui.example.org/consent";
/// FerroSMART's token endpoint, the audience of a client assertion.
const TOKEN_URL: &str = "https://smart.example.org/token";
/// The `[ferrosmart.interaction]` table of a server with the UI.
const INTERACTION: &str = "[ferrosmart.interaction]\nurl = \"https://ui.example.org/consent\"\n\
                           client_id = \"ui\"\n";

/// The stub upstream provider and its signing key.
pub(crate) struct Provider {
    /// The server.
    pub(crate) server: MockServer,
    /// The key its ID Tokens are signed with.
    encoding: EncodingKey,
}

impl Provider {
    /// Starts a provider serving its metadata and its key set.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    pub(crate) async fn start() -> Self {
        Self::start_naming(&json!({})).await
    }

    /// Starts a provider whose metadata also carries `members`.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    pub(crate) async fn start_naming(members: &Value) -> Self {
        let server = MockServer::start().await;
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .expect("a key pair");
        let encoding = EncodingKey::from_ec_der(pkcs8.as_ref());
        let mut jwk = serde_json::to_value(
            Jwk::from_encoding_key(&encoding, Algorithm::ES256).expect("a JWK"),
        )
        .expect("serializes");
        if let Some(members) = jwk.as_object_mut() {
            members.insert(String::from("kid"), json!("op-1"));
            members.insert(String::from("use"), json!("sig"));
        }
        let uri = server.uri();
        let mut metadata = json!({
            "issuer": uri,
            "authorization_endpoint": format!("{uri}/authorize"),
            "token_endpoint": format!("{uri}/token"),
            "jwks_uri": format!("{uri}/jwks"),
            "end_session_endpoint": format!("{uri}/logout"),
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["private_key_jwt", "client_secret_basic"]
        });
        if let (Some(base), Some(over)) = (metadata.as_object_mut(), members.as_object()) {
            base.extend(over.iter().map(|(name, value)| {
                let value = value
                    .as_str()
                    .map_or_else(|| value.clone(), |path| json!(format!("{uri}{path}")));
                (name.clone(), value)
            }));
        }
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/.well-known/oauth-authorization-server"))
            .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
            .mount(&server)
            .await;
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk] })))
            .mount(&server)
            .await;
        Self { server, encoding }
    }

    /// Mounts the code exchange answering an ID Token with `nonce` for a
    /// person holding `roles`, a `RelatedPerson` and so one the consent page
    /// asks (`docs/architecture.md` §13.6 item 6).
    async fn answer(&self, nonce: &str, roles: &[&str]) {
        self.answer_as(nonce, roles, "synthetic-person", PERSON)
            .await;
    }

    /// Answers the next code exchange with an ID Token for the person
    /// `subject` whose `fhir_user` is `fhir_user`.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    pub(crate) async fn answer_as(
        &self,
        nonce: &str,
        roles: &[&str],
        subject: &str,
        fhir_user: &str,
    ) {
        let claims = json!({
            "sub": subject, "nonce": nonce, "name": "Synthetic Clinician",
            "roles": roles, "fhir_user": fhir_user
        });
        self.answer_claims(&claims).await;
    }

    /// Answers the next code exchange with an ID Token carrying `claims`
    /// beside its `iss`, `aud`, `iat` and `exp`.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    pub(crate) async fn answer_claims(&self, claims: &Value) {
        let now = jiff::Timestamp::now().as_second();
        let mut body = json!({
            "iss": self.server.uri(), "aud": UPSTREAM_CLIENT, "iat": now, "exp": now + 300,
            "acr": SUBSTANTIAL_ACR
        });
        if let (Some(base), Some(over)) = (body.as_object_mut(), claims.as_object()) {
            base.extend(over.clone());
        }
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(String::from("op-1"));
        let id_token = jsonwebtoken::encode(&header, &body, &self.encoding).expect("signs");
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "synthetic-upstream-token", "token_type": "Bearer",
                "expires_in": 300, "id_token": id_token
            })))
            .up_to_n_times(1)
            .mount(&self.server)
            .await;
    }
}

impl Provider {
    /// Returns a Logout Token for FerroSMART's client naming the person
    /// `subject`, with `claims` over the valid set (OpenID Connect
    /// Back-Channel Logout 1.0 §2.4).
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    fn logout_token(&self, claims: &Value) -> String {
        let now = jiff::Timestamp::now().as_second();
        let mut body = json!({
            "iss": self.server.uri(), "aud": UPSTREAM_CLIENT, "sub": "synthetic-person",
            "iat": now, "exp": now + 120, "jti": "synthetic-logout",
            "events": { "http://schemas.openid.net/event/backchannel-logout": {} }
        });
        if let (Some(base), Some(over)) = (body.as_object_mut(), claims.as_object()) {
            base.extend(over.clone());
        }
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(String::from("op-1"));
        header.typ = Some(String::from("logout+jwt"));
        jsonwebtoken::encode(&header, &body, &self.encoding).expect("signs")
    }
}

/// FerroSMART with a login upstream, over a fresh database.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
struct Smart {
    /// The application.
    app: Router,
    /// The provider.
    provider: Provider,
    /// The store.
    store: Store,
    /// The database.
    database: Database,
    /// The keys, kept for the case's length.
    _keys: Keys,
    /// The settings it runs on.
    settings: ferrosmart::config::settings::Settings,
    /// The client documents it was given.
    clients: Vec<Value>,
    /// The UI's key and what a request asks for.
    ui: Box<Interface>,
}

/// What a server is started over: the app's grant types, ceiling and
/// redirect URIs, the clinician role's scopes, the `[[ferrosmart.resource]]`
/// tables, more `[ferrosmart]` lines, and the scope and the resource server a
/// request asks for unless a case names others. The arrays are TOML arrays.
pub(super) struct Over<'a> {
    /// The app's grant types.
    pub(super) grants: &'a str,
    /// The app's ceiling.
    pub(super) ceiling: &'a str,
    /// The clinician role's scopes.
    pub(super) role: &'a str,
    /// The resource tables.
    pub(super) resource: &'a str,
    /// The app's redirect URIs.
    pub(super) redirects: &'a [&'a str],
    /// More `[ferrosmart]` tables and keys, such as another upstream provider.
    pub(super) settings: &'a str,
    /// The scope a request asks for.
    pub(super) scope: &'a str,
    /// The resource server a request is for.
    pub(super) aud: &'a str,
}

impl Default for Over<'_> {
    fn default() -> Self {
        Self {
            grants: "[\"authorization_code\"]",
            ceiling: "[\"openid\", \"fhirUser\", \"user/Observation.rs\", \"user/Patient.rs\"]",
            role: "[\"user/Observation.rs\"]",
            resource: "",
            redirects: &[REDIRECT],
            settings: "",
            scope: SCOPE,
            aud: RESOURCE,
        }
    }
}

impl Smart {
    /// Starts FerroSMART over `over` with the external UI of
    /// `docs/architecture.md` §13.34, its client `ui` and a second client
    /// `other` whose ceiling also lists `system/interaction`.
    async fn serving(over: Over<'_>) -> Self {
        Self::serving_at(Provider::start().await, over).await
    }

    /// Starts the server of [`Smart::serving`] with `provider` upstream.
    async fn serving_at(provider: Provider, over: Over<'_>) -> Self {
        Self::build(provider, &over, true).await
    }

    /// Starts FerroSMART with the public app `app` and the clinician role.
    async fn start() -> Self {
        Self::start_with(
            "[\"authorization_code\"]",
            "[\"openid\", \"fhirUser\", \"user/Observation.rs\", \"user/Patient.rs\"]",
            "[\"user/Observation.rs\"]",
        )
        .await
    }

    /// Starts FerroSMART with the public app `app` registering the grant
    /// types `grants` and the ceiling `ceiling`, and the clinician role
    /// granting `role`, each a TOML array.
    async fn start_with(grants: &str, ceiling: &str, role: &str) -> Self {
        Self::start_on(grants, ceiling, role, None).await
    }

    /// Starts the server of [`Smart::start_with`] whose one resource server
    /// is the FHIR base `fhir`, when it names one.
    async fn start_on(grants: &str, ceiling: &str, role: &str, fhir: Option<&str>) -> Self {
        let resource = fhir.map_or_else(String::new, |base| {
            format!("[[ferrosmart.resource]]\nbase = {base:?}\n")
        });
        Self::start_over(grants, ceiling, role, &resource).await
    }

    /// Starts the server of [`Smart::start_with`] over the
    /// `[[ferrosmart.resource]]` tables `resource`.
    async fn start_over(grants: &str, ceiling: &str, role: &str, resource: &str) -> Self {
        Self::start_full(grants, ceiling, role, resource, &[REDIRECT]).await
    }

    /// Starts the server of [`Smart::start_with`] whose app registers the
    /// redirect URIs `redirects`.
    async fn start_redirecting(
        grants: &str,
        ceiling: &str,
        role: &str,
        redirects: &[&str],
    ) -> Self {
        Self::start_full(grants, ceiling, role, "", redirects).await
    }

    /// Starts the server of [`Smart::start_over`] whose app registers the
    /// redirect URIs `redirects`.
    async fn start_full(
        grants: &str,
        ceiling: &str,
        role: &str,
        resource: &str,
        redirects: &[&str],
    ) -> Self {
        Self::start_setting(grants, ceiling, role, resource, redirects, "").await
    }

    /// Starts the server of [`Smart::start_full`] with the `[ferrosmart]`
    /// keys `settings`, each a line.
    async fn start_setting(
        grants: &str,
        ceiling: &str,
        role: &str,
        resource: &str,
        redirects: &[&str],
        settings: &str,
    ) -> Self {
        let provider = Provider::start().await;
        Self::start_at(
            provider, grants, ceiling, role, resource, redirects, settings,
        )
        .await
    }

    /// Starts the server of [`Smart::start_setting`] with `provider` upstream.
    async fn start_at(
        provider: Provider,
        grants: &str,
        ceiling: &str,
        role: &str,
        resource: &str,
        redirects: &[&str],
        settings: &str,
    ) -> Self {
        let over = Over {
            grants,
            ceiling,
            role,
            resource,
            redirects,
            settings,
            ..Over::default()
        };
        Self::build(provider, &over, false).await
    }

    // TODO(#1317): every server takes the UI once no suite reaches a
    // server-drawn page, and `interacting` goes.
    /// Starts FerroSMART over `over` with `provider` upstream, with the UI
    /// and its clients when `interacting`.
    async fn build(provider: Provider, over: &Over<'_>, interacting: bool) -> Self {
        let keys = Keys::new();
        let database = Database::create().await;
        let assertion = crate::support::upstream_assertion(keys.dir.path());
        let ui = interface(&keys, over.scope, over.aud);
        let Over {
            grants,
            ceiling,
            role,
            resource,
            redirects,
            settings,
            ..
        } = over;
        let (interaction, interface) = if interacting {
            (INTERACTION, ui_clients(&ui.key, resource))
        } else {
            ("", String::new())
        };
        let text = format!(
            "[ferrosmart]\nissuer = {ISSUER:?}\n{settings}{interaction}[ferrosmart.database]\nurl = {:?}\n\
             [[ferrosmart.upstream]]\nname = \"idp\"\n[ferrosmart.upstream.oidc]\nissuer = {:?}\nclient_id = {UPSTREAM_CLIENT:?}\nfhir_user_claim = \"fhir_user\"\n{assertion}{ASSURANCE}\
             [ferrosmart.branding]\nsmart_style_url = {STYLE:?}\n{resource}\
             [[ferrosmart.role]]\nname = \"clinician\"\nscopes = {role}\n\
             [[client]]\nclient_id = \"app\"\nclient_name = \"Synthetic App\"\ntoken_endpoint_auth_method = \"none\"\n\
             client_uri = \"https://app.example.org/\"\nlogo_uri = \"https://cdn.example.org/app.png\"\n\
             policy_uri = \"https://app.example.org/privacy\"\ntos_uri = \"https://app.example.org/terms\"\n\
             redirect_uris = {redirects:?}\npost_logout_redirect_uris = [{POST_LOGOUT:?}]\n\
             {listing}grant_types = {grants}\nscope = {ceiling}\n{interface}",
            secrecy::ExposeSecret::expose_secret(&database.url),
            provider.server.uri(),
            listing = crate::support::resources_of(resource),
        );
        let settings = config(&text, &keys).resolve().expect("resolves");
        let store = Store::connect(&settings.database_url, 2)
            .await
            .expect("connects");
        store.migrate().await.expect("migrates");
        let providers = crate::support::providers(&settings).await;
        let audit = audit(&settings);
        let state = AppState::new(settings.clone(), store.clone(), audit).with_login(providers);
        let clients = crate::support::clients(&text);
        crate::support::apply(&state, &clients).await;
        Self {
            app: router(Arc::new(state)),
            provider,
            store,
            database,
            _keys: keys,
            settings,
            clients,
            ui,
        }
    }

    /// Returns an access token for FerroSMART itself that `client` holds
    /// with `scope`, from the client credentials grant.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    async fn token(&self, client: &str, scope: &str) -> String {
        let now = jiff::Timestamp::now().as_second();
        let mut jti = [0_u8; 16];
        aws_lc_rs::rand::fill(&mut jti).expect("random");
        let claims = json!({
            "iss": client, "sub": client, "aud": TOKEN_URL, "exp": now + 120,
            "jti": ferrosmart::authorize::sha256(&format!("{jti:?}")),
        });
        let assertion = self.ui.key.sign("JWT", &claims).expect("signs");
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", scope),
            ("resource", ISSUER),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", assertion.as_str()),
        ];
        let (status, _, body) = self.post("/token", &form, None).await;
        assert_eq!(StatusCode::OK, status, "{body}");
        let body: Value = serde_json::from_str(&body).expect("JSON");
        body.get("access_token")
            .and_then(Value::as_str)
            .expect("a token")
            .to_owned()
    }

    /// Calls the interaction API at `path` with `token`, posting `body` when
    /// it is one, and returns the status, the headers and the JSON answer.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    async fn api(
        &self,
        path: &str,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> (StatusCode, http::HeaderMap, Value) {
        let mut request = if body.is_some() || path.ends_with("/reject") {
            Request::post(path)
        } else {
            Request::get(path)
        };
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .expect("a request");
        let (status, headers, text) = self.send(request).await;
        let value = serde_json::from_str(&text).unwrap_or(Value::Null);
        (status, headers, value)
    }

    /// Runs a request with `overrides` past the login and returns the
    /// cookie and where the callback sends the browser.
    async fn login(&self, overrides: &[(&str, &str)]) -> (String, Url) {
        self.login_as(overrides, PERSON).await
    }

    /// Runs a request with `overrides` past the login of the clinician
    /// whose `fhirUser` is `fhir_user`, and returns the cookie and where the
    /// callback sends the browser.
    async fn login_as(&self, overrides: &[(&str, &str)], fhir_user: &str) -> (String, Url) {
        self.login_holding(overrides, &["clinician"], ("synthetic-person", fhir_user))
            .await
    }

    /// Runs a request with `overrides` past the login of the person whose
    /// upstream `sub` and `fhirUser` are `person`, holding `roles`, and
    /// returns the cookie and where the callback sends the browser.
    async fn login_holding(
        &self,
        overrides: &[(&str, &str)],
        roles: &[&str],
        (subject, fhir_user): (&str, &str),
    ) -> (String, Url) {
        let mut asked = vec![
            ("scope", self.ui.scope.as_str()),
            ("aud", self.ui.aud.as_str()),
        ];
        asked.extend_from_slice(overrides);
        let (status, headers, body) = self.get(&authorize_path(&asked), None).await;
        assert_eq!(StatusCode::SEE_OTHER, status, "{body}");
        let upstream = location(&headers);
        let cookie = set_cookie(&headers);
        self.provider
            .answer_as(
                &param(&upstream, "nonce").expect("a nonce"),
                roles,
                subject,
                fhir_user,
            )
            .await;
        let callback = format!(
            "/callback?code=c&state={}",
            param(&upstream, "state").expect("a state")
        );
        let (status, headers, _) = self.get(&callback, Some(&cookie)).await;
        assert_eq!(StatusCode::SEE_OTHER, status, "the login returns");
        (cookie, location(&headers))
    }

    /// Runs a request with `overrides` to the UI and returns the cookie and
    /// the challenge the browser carries there.
    async fn to_challenge(&self, overrides: &[(&str, &str)]) -> (String, String) {
        self.to_challenge_as(overrides, PERSON).await
    }

    /// Runs a request with `overrides` to the UI as the person whose
    /// `fhirUser` is `fhir_user`, through the consent step or the picker,
    /// and returns the cookie and the challenge the browser carries there.
    async fn to_challenge_as(
        &self,
        overrides: &[(&str, &str)],
        fhir_user: &str,
    ) -> (String, String) {
        let (cookie, back) = self.login_as(overrides, fhir_user).await;
        let challenge = self.challenged(&cookie, &back).await;
        (cookie, challenge)
    }

    /// Follows the browser with `cookie` from the callback's `back` to the
    /// consent step or the picker, which hands it to the UI, and returns the
    /// challenge it carries there.
    async fn challenged(&self, cookie: &str, back: &Url) -> String {
        assert!(
            ["/consent", "/picker"].contains(&back.path()),
            "on to the consent step or the picker: {back}"
        );
        let (status, headers, page) = self.get(back.path(), Some(cookie)).await;
        assert_eq!(StatusCode::SEE_OTHER, status, "never the page: {page}");
        let ui = location(&headers);
        assert!(ui.as_str().starts_with(UI), "to the UI: {ui}");
        assert_eq!(
            Some("no-referrer"),
            headers
                .get(header::REFERRER_POLICY)
                .and_then(|value| value.to_str().ok()),
            "the challenge leaves in no Referer"
        );
        param(&ui, "challenge").expect("a challenge")
    }

    /// Returns what the UI reads of `challenge`.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    async fn shown(&self, challenge: &str) -> Value {
        let ui = self.token("ui", "system/interaction").await;
        let (status, _, shown) = self.api(&route(challenge, ""), Some(&ui), None).await;
        assert_eq!(StatusCode::OK, status, "{shown}");
        shown
    }

    /// Accepts `challenge` with `body` as the UI and follows the browser
    /// back with `cookie`, returning where it lands.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    async fn accept(&self, (cookie, challenge): (&str, &str), body: &Value) -> Url {
        let ui = self.token("ui", "system/interaction").await;
        let (status, _, decided) = self
            .api(&route(challenge, "/accept"), Some(&ui), Some(body))
            .await;
        assert_eq!(StatusCode::OK, status, "{decided}");
        let redirect_to = decided.get("redirect_to").expect("a redirect_to");
        let (status, headers) = self.back(redirect_to, Some(cookie)).await;
        assert_eq!(StatusCode::SEE_OTHER, status, "back to the app");
        location(&headers)
    }

    /// Rejects `challenge` as the UI and follows the browser back with
    /// `cookie`, returning where it lands.
    async fn reject(&self, (cookie, challenge): (&str, &str)) -> Url {
        let ui = self.token("ui", "system/interaction").await;
        let (status, _, decided) = self
            .api(&route(challenge, "/reject"), Some(&ui), None)
            .await;
        assert_eq!(StatusCode::OK, status, "{decided}");
        let redirect_to = decided.get("redirect_to").expect("a redirect_to");
        let (status, headers) = self.back(redirect_to, Some(cookie)).await;
        assert_eq!(StatusCode::SEE_OTHER, status, "back to the app");
        location(&headers)
    }

    /// Redeems the code the app's redirect `back` carries and returns the
    /// token response.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    async fn redeem(&self, back: &Url) -> Value {
        let code = param(back, "code").expect("a code");
        let exchange = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
            ("client_id", "app"),
        ];
        let (status, _, body) = self.post("/token", &exchange, None).await;
        assert_eq!(StatusCode::OK, status, "{body}");
        serde_json::from_str(&body).expect("JSON")
    }

    /// Follows `redirect_to` with the request cookie `cookie`, if any.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    async fn back(
        &self,
        redirect_to: &Value,
        cookie: Option<&str>,
    ) -> (StatusCode, http::HeaderMap) {
        let url = Url::parse(redirect_to.as_str().expect("a redirect_to")).expect("a URL");
        assert_eq!("/interaction/return", url.path(), "the return route");
        let path = format!("{}?{}", url.path(), url.query().unwrap_or_default());
        let (status, headers, _) = self.get(&path, cookie).await;
        (status, headers)
    }

    /// Sends `request` and returns the status, the headers and the body.
    async fn send(&self, request: Request<Body>) -> (StatusCode, http::HeaderMap, String) {
        let response = self
            .app
            .clone()
            .oneshot(from_client(request))
            .await
            .expect("an answer");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("the body")
            .to_bytes();
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    /// Gets `path` with the request cookie `cookie`, if any.
    async fn get(&self, path: &str, cookie: Option<&str>) -> (StatusCode, http::HeaderMap, String) {
        let mut request = Request::get(path);
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, format!("{COOKIE}={cookie}"));
        }
        self.send(request.body(Body::empty()).expect("a request"))
            .await
    }

    /// Posts the form `pairs` to `path` as a browser on `origin` would.
    async fn post_from(
        &self,
        path: &str,
        pairs: &[(&str, &str)],
        origin: &str,
    ) -> (StatusCode, http::HeaderMap, String) {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        let request = Request::post(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ORIGIN, origin)
            .body(Body::from(body))
            .expect("a request");
        self.send(request).await
    }

    /// Posts the form `pairs` to `path` with the cookie, if any.
    async fn post(
        &self,
        path: &str,
        pairs: &[(&str, &str)],
        cookie: Option<&str>,
    ) -> (StatusCode, http::HeaderMap, String) {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        let mut request =
            Request::post(path).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, format!("{COOKIE}={cookie}"));
        }
        self.send(request.body(Body::from(body)).expect("a request"))
            .await
    }

    /// Drops the database.
    async fn stop(self) {
        self.database.drop_schema(self.store).await;
    }
}

/// Returns the authorization request with `overrides` over the defaults.
fn authorize_path(overrides: &[(&str, &str)]) -> String {
    let mut pairs: Vec<(&str, &str)> = vec![
        ("response_type", "code"),
        ("client_id", "app"),
        ("redirect_uri", REDIRECT),
        (
            "scope",
            "openid fhirUser user/Observation.rs user/Patient.rs launch/patient",
        ),
        ("state", "synthetic-state"),
        ("aud", RESOURCE),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
        ("nonce", "synthetic-nonce"),
    ];
    for (name, value) in overrides {
        pairs.retain(|(kept, _)| kept != name);
        if !value.is_empty() {
            pairs.push((name, value));
        }
    }
    format!(
        "/authorize?{}",
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish()
    )
}

/// What a server's UI calls with and a request asks for unless a case
/// names otherwise.
struct Interface {
    /// The key the UI's clients `ui` and `other` sign their assertions with.
    key: AssertionKey,
    /// The scope a request asks for.
    scope: String,
    /// The resource server a request is for.
    aud: String,
}

/// Returns a fresh key for the UI's clients, its PEM written beside `keys`,
/// with the `scope` and the `aud` a request asks for.
fn interface(keys: &Keys, scope: &str, aud: &str) -> Box<Interface> {
    let pem = std::fs::read(crate::support::ec_key(keys.dir.path(), "ui.pem")).expect("the key");
    let key = AssertionKey::from_pem(
        &pem,
        Some(ferrohealth_smart::jws::algorithm::Algorithm::Es384),
        Some(String::from("ui-1")),
    )
    .expect("a client key");
    Box::new(Interface {
        key,
        scope: scope.to_owned(),
        aud: aud.to_owned(),
    })
}

/// Returns the `[[client]]` tables of the UI's client `ui` and a second
/// client `other` whose ceiling also lists `system/interaction`, both
/// signing with `key` and reaching every base `resource` configures.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn ui_clients(key: &AssertionKey, resource: &str) -> String {
    let set = crate::support::inline(&json!({ "keys": [key.public_jwk()] }));
    let listing = crate::support::resources_of(resource);
    format!(
        "[[client]]\nclient_id = \"ui\"\ntoken_endpoint_auth_method = \"private_key_jwt\"\n\
         jwks = {set}\n{listing}scope = [\"system/interaction\"]\n\
         grant_types = [\"client_credentials\"]\n\
         [[client]]\nclient_id = \"other\"\ntoken_endpoint_auth_method = \"private_key_jwt\"\n\
         jwks = {set}\n{listing}scope = [\"system/interaction\", \"system/introspect\"]\n\
         grant_types = [\"client_credentials\"]\n"
    )
}

/// Returns the scopes the consent challenge `shown` offers.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn offered(shown: &Value) -> Vec<&str> {
    shown["scopes"]
        .as_array()
        .expect("the offered scopes")
        .iter()
        .filter_map(|offered| offered["scope"].as_str())
        .collect()
}

/// Returns the location of a `303`, parsed.
pub(crate) fn location(headers: &http::HeaderMap) -> Url {
    let location = headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("a location");
    Url::parse(location).unwrap_or_else(|_relative| {
        Url::parse(ISSUER)
            .expect("a URL")
            .join(location)
            .expect("a URL")
    })
}

/// Returns the query parameter `name` of `url`.
pub(crate) fn param(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// Returns the cookie value a response set.
pub(crate) fn set_cookie(headers: &http::HeaderMap) -> String {
    let cookie = headers
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .expect("a cookie");
    cookie
        .split(';')
        .next()
        .and_then(|pair| pair.split_once('='))
        .map(|(_, value)| value.to_owned())
        .expect("a value")
}

/// Checks that the store of `smart` holds the login and the token of the
/// person `claims` names, under their pairwise subject.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn login_and_token_recorded(smart: &Smart, claims: &Value, access: &Value) {
    // NOTE: DICOM PS3.15 A.5.3.12 and IHE IUA ITI TF-2 3.71.5.1, the login and
    // the token, each recorded for the person under their pairwise subject.
    let stored = records(&smart.store).await;
    let of = |code: &str| {
        stored
            .iter()
            .find(|record| record.pointer("/subtype/0/code") == Some(&json!(code)))
            .map(Value::to_string)
    };
    let subject = claims.get("sub").and_then(Value::as_str).expect("a sub");
    let login = of("110122").expect("the login is recorded");
    assert!(
        login.contains("\"outcome\":\"0\""),
        "a login that held: {login}"
    );
    assert!(login.contains(subject), "the pairwise subject: {login}");
    assert!(
        !login.contains("synthetic-person"),
        "no upstream sub: {login}"
    );
    // The UI's own client credentials tokens are recorded too, so the
    // person's is the one that names the token's jti.
    let jti = access.get("jti").and_then(Value::as_str).expect("a jti");
    let token_record = stored
        .iter()
        .filter(|record| record.pointer("/subtype/0/code") == Some(&json!("ITI-71")))
        .find(|record| record.to_string().contains(jti))
        .expect("the token is recorded");
    // NOTE: BALP 1.1.4 IHE.IUA.71, with the person as agent:user.
    let verdict = iua_71(token_record);
    assert!(
        verdict.is_ok(),
        "the token record breaks IHE.IUA.71: {verdict:?}"
    );
    let issued = token_record.to_string();
    assert!(issued.contains(subject), "the person: {issued}");
}

/// Runs the flow to the consent page and returns the cookie and the form
/// token it drew.
async fn to_consent(smart: &Smart, roles: &[&str]) -> (String, String) {
    to_consent_with(smart, roles, &[]).await
}

/// Runs the flow with the authorization request `overrides` to the consent
/// page and returns the cookie and the form token it drew.
async fn to_consent_with(
    smart: &Smart,
    roles: &[&str],
    overrides: &[(&str, &str)],
) -> (String, String) {
    to_consent_at(smart, roles, &authorize_path(overrides)).await
}

/// Runs the flow from the authorization request `path` to the consent page
/// and returns the cookie and the form token it drew.
async fn to_consent_at(smart: &Smart, roles: &[&str], path: &str) -> (String, String) {
    let (status, headers, _) = smart.get(path, None).await;
    assert_eq!(
        StatusCode::SEE_OTHER,
        status,
        "the authorization endpoint sends the browser on"
    );
    let upstream = location(&headers);
    assert!(
        upstream.as_str().starts_with(&smart.provider.server.uri()),
        "the browser goes to the provider"
    );
    let cookie = set_cookie(&headers);
    smart
        .provider
        .answer(&param(&upstream, "nonce").expect("a nonce"), roles)
        .await;
    let callback = format!(
        "/callback?code=synthetic-upstream-code&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (status, headers, _) = smart.get(&callback, Some(&cookie)).await;
    assert_eq!(
        StatusCode::SEE_OTHER,
        status,
        "the callback sends the browser on"
    );
    assert_eq!("/consent", location(&headers).path(), "to the consent page");
    let (status, headers, page) = smart.get("/consent", Some(&cookie)).await;
    assert_eq!(StatusCode::OK, status, "{page}");
    let policy = headers
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .expect("a policy");
    assert!(
        policy.contains("script-src 'self'")
            && policy.contains("form-action 'self' https://app.example.org"),
        "{policy}"
    );
    let token = page
        .split("name=\"form_token\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("a form token")
        .to_owned();
    (cookie, token)
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_standalone_launch_logs_in_upstream_asks_consent_and_issues_tokens() {
    let smart = Smart::serving(Over::default()).await;
    let asked = "openid fhirUser user/Observation.rs user/Patient.rs launch/patient";
    let (cookie, challenge) = smart.to_challenge(&[("scope", asked)]).await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(json!("Synthetic App"), shown["client"]["client_name"]);
    assert_eq!(json!("Synthetic Clinician"), shown["person"]["name"]);
    let offered = offered(&shown);
    assert!(
        offered.contains(&"user/Observation.rs"),
        "the role grants it"
    );
    assert!(!offered.contains(&"user/Patient.rs"), "no role grants it");
    assert!(
        !offered.contains(&"launch/patient"),
        "the ceiling leaves it out: {shown}"
    );

    let back = smart
        .accept(
            (&cookie, &challenge),
            &json!({ "scope": "user/Observation.rs" }),
        )
        .await;
    assert!(back.as_str().starts_with(REDIRECT));
    // NOTE: RFC 6749 §4.1.2, the state; RFC 9207 §2, the iss.
    assert_eq!(Some(String::from("synthetic-state")), param(&back, "state"));
    assert_eq!(Some(String::from(ISSUER)), param(&back, "iss"));
    let code = param(&back, "code").expect("a code");

    let exchange = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
        ("client_id", "app"),
    ];
    let (status, headers, body) = smart.post("/token", &exchange, None).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    assert_eq!(
        Some("no-store"),
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
    );
    // NOTE: SMART App Launch 2.2.0, Obtain access token, Response, Pragma no-cache.
    assert_eq!(
        Some("no-cache"),
        headers.get(header::PRAGMA).and_then(|v| v.to_str().ok())
    );
    let body: Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(json!("Bearer"), body["token_type"]);
    assert_eq!(json!("openid fhirUser user/Observation.rs"), body["scope"]);
    // NOTE: SMART App Launch 2.2.0, App Launch, the launch context parameters.
    assert_eq!(json!(STYLE), body["smart_style_url"]);
    let id_token = body["id_token"].as_str().expect("an ID Token");
    let claims: Value = jsonwebtoken::dangerous::insecure_decode_claims(id_token).expect("claims");
    // NOTE: OpenID Connect Core 1.0 §2; SMART App Launch 2.2.0, fhirUser.
    assert_eq!(json!(ISSUER), claims["iss"]);
    assert_eq!(json!("app"), claims["aud"]);
    assert_eq!(json!("synthetic-nonce"), claims["nonce"]);
    assert_eq!(json!(PERSON), claims["fhirUser"]);
    assert_ne!(
        json!("synthetic-person"),
        claims["sub"],
        "the upstream sub never leaves"
    );
    let access: Value = jsonwebtoken::dangerous::insecure_decode_claims(
        body["access_token"].as_str().expect("a token"),
    )
    .expect("claims");
    assert_eq!(json!(RESOURCE), access["aud"]);
    assert_eq!(claims["sub"], access["sub"]);
    assert_eq!(
        Value::Null,
        body["refresh_token"],
        "no offline_access or online_access, no refresh token"
    );

    login_and_token_recorded(&smart, &claims, &access).await;

    // NOTE: OAuth 2.1 draft §4.1.3, a second use is refused and revokes.
    let (status, _, body) = smart.post("/token", &exchange, None).await;
    assert_eq!(StatusCode::BAD_REQUEST, status);
    assert!(
        events(&records(&smart.store).await).contains(&String::from("code-reused")),
        "the reuse is recorded"
    );
    assert!(body.contains("invalid_grant"));
    let jti = access["jti"].as_str().expect("a jti");
    assert!(
        smart.store.revoked(jti).await.expect("read"),
        "the first token is revoked"
    );
    smart.stop().await;
}

/// Runs the flow asking `scope` for a person holding `roles` through the
/// callback, and returns the callback's answer.
async fn through_callback(
    smart: &Smart,
    roles: &[&str],
    scope: &str,
) -> (StatusCode, http::HeaderMap, String) {
    let (_, headers, _) = smart.get(&authorize_path(&[("scope", scope)]), None).await;
    let upstream = location(&headers);
    let cookie = set_cookie(&headers);
    smart
        .provider
        .answer(&param(&upstream, "nonce").expect("a nonce"), roles)
        .await;
    let callback = format!(
        "/callback?code=synthetic-upstream-code&state={}",
        param(&upstream, "state").expect("a state")
    );
    smart.get(&callback, Some(&cookie)).await
}

/// Returns the `error` challenge the callback's answer `status` and
/// `headers` hands the UI, as the UI reads it.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn error_challenge(smart: &Smart, status: StatusCode, headers: &http::HeaderMap) -> Value {
    assert_eq!(StatusCode::SEE_OTHER, status, "the fault goes to the UI");
    let ui = location(headers);
    assert!(ui.as_str().starts_with(UI), "{ui}");
    let shown = smart
        .shown(&param(&ui, "challenge").expect("a challenge"))
        .await;
    assert_eq!(Some(&json!("error")), shown.get("kind"), "{shown}");
    shown
}

// NOTE: RFC 6749 §4.1.2.1, access_denied; naming the missing role first is our
// own design (owner, 2026-11-19, #672).
#[tokio::test]
async fn a_person_without_a_granting_role_sees_which_role_is_missing() {
    let smart = Smart::serving(Over::default()).await;
    let (status, headers, _) = through_callback(&smart, &[], "user/Observation.rs").await;
    let shown = error_challenge(&smart, status, &headers).await;
    assert_eq!(json!("no_scope"), shown["error"]);
    assert_eq!(json!("Synthetic App"), shown["client"]["client_name"]);
    assert_eq!(json!(["clinician"]), shown["roles"], "a role that would");
    let text = shown.to_string();
    assert!(
        !text.contains("synthetic-person") && !text.contains(PERSON),
        "no claim value: {text}"
    );
    let back = Url::parse(shown["redirect_to"].as_str().expect("the way back")).expect("a URL");
    assert!(back.as_str().starts_with(REDIRECT), "{back}");
    // NOTE: RFC 6749 §4.1.2.1 the error and state; RFC 9207 §2 the iss.
    assert_eq!(Some(String::from("access_denied")), param(&back, "error"));
    assert_eq!(Some(String::from("synthetic-state")), param(&back, "state"));
    assert_eq!(Some(String::from(ISSUER)), param(&back, "iss"));
    assert!(param(&back, "code").is_none());
    smart.stop().await;
}

#[tokio::test]
async fn a_request_the_client_may_never_be_granted_names_no_role() {
    let smart = Smart::serving(Over::default()).await;
    let (status, headers, _) = through_callback(&smart, &["clinician"], "user/Encounter.rs").await;
    let shown = error_challenge(&smart, status, &headers).await;
    assert_eq!(json!("no_scope"), shown["error"]);
    assert_eq!(json!([]), shown["roles"], "no role would: {shown}");
    smart.stop().await;
}

// NOTE: docs/architecture.md §13.6 item 3 (owner, 2026-11-19, #668): identity,
// launch and refresh scopes are fixed lines; resource scopes keep their boxes.
#[tokio::test]
async fn the_consent_step_offers_identity_scopes_as_fixed_lines_and_the_app_s_links() {
    let smart = Smart::serving(Over::default()).await;
    let (_, challenge) = smart.to_challenge(&[]).await;
    let shown = smart.shown(&challenge).await;
    let fixed = |scope: &str| {
        shown["scopes"]
            .as_array()
            .and_then(|scopes| {
                scopes
                    .iter()
                    .find(|offered| offered["scope"] == json!(scope))
            })
            .map(|offered| offered["fixed"].clone())
    };
    for scope in ["openid", "fhirUser"] {
        assert_eq!(Some(json!(true)), fixed(scope), "a fixed line: {shown}");
    }
    assert_eq!(
        Some(json!(false)),
        fixed("user/Observation.rs"),
        "a box: {shown}"
    );
    // NOTE: RFC 7591 §2, client_uri, logo_uri, policy_uri and tos_uri.
    for (member, link) in [
        ("client_uri", "https://app.example.org/"),
        ("policy_uri", "https://app.example.org/privacy"),
        ("tos_uri", "https://app.example.org/terms"),
        ("logo_uri", "https://cdn.example.org/app.png"),
    ] {
        assert_eq!(json!(link), shown["client"][member], "{member}: {shown}");
    }
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_consent_without_its_fixed_scopes_still_grants_them() {
    let smart = Smart::serving(Over::default()).await;
    let (cookie, challenge) = smart.to_challenge(&[]).await;
    let back = smart.accept((&cookie, &challenge), &json!({})).await;
    assert!(
        param(&back, "code").is_some(),
        "a code: the fixed scopes are granted"
    );
    let body = smart.redeem(&back).await;
    assert_eq!(
        json!("openid fhirUser"),
        body["scope"],
        "every resource scope unticked, the identity scopes kept"
    );
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_consent_cannot_add_a_scope_that_was_not_offered() {
    let smart = Smart::serving(Over::default()).await;
    let (cookie, challenge) = smart.to_challenge(&[]).await;
    let ui = smart.token("ui", "system/interaction").await;
    let (status, _, refused) = smart
        .api(
            &route(&challenge, "/accept"),
            Some(&ui),
            Some(&json!({ "scope": "user/Patient.rs offline_access" })),
        )
        .await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(json!("invalid_scope"), refused["error"]);
    let back = smart.accept((&cookie, &challenge), &json!({})).await;
    let body = smart.redeem(&back).await;
    assert_eq!(json!("openid fhirUser"), body["scope"], "{body}");
    smart.stop().await;
}

/// Runs a login asking `scope` whose upstream ID Token carries `extra`, then
/// approves, and returns the token response.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn with_claims(smart: &Smart, scope: &str, extra: &Value) -> Value {
    let (_, headers, _) = smart.get(&authorize_path(&[("scope", scope)]), None).await;
    let upstream = location(&headers);
    let cookie = set_cookie(&headers);
    let mut claims = json!({
        "sub": "synthetic-person", "roles": ["clinician"],
        "fhir_user": PERSON,
        "nonce": param(&upstream, "nonce").expect("a nonce")
    });
    if let (Some(base), Some(over)) = (claims.as_object_mut(), extra.as_object()) {
        base.extend(over.clone());
    }
    smart.provider.answer_claims(&claims).await;
    let callback = format!(
        "/callback?code=synthetic-upstream-code&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (_, headers, _) = smart.get(&callback, Some(&cookie)).await;
    let challenge = smart.challenged(&cookie, &location(&headers)).await;
    let back = smart.accept((&cookie, &challenge), &json!({})).await;
    smart.redeem(&back).await
}

/// Returns the claims of the JWT `name` of the token response `body`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn jwt_claims(body: &Value, name: &str) -> Value {
    let token = body.get(name).and_then(Value::as_str).expect("a token");
    jsonwebtoken::dangerous::insecure_decode_claims(token).expect("claims")
}

// NOTE: OpenID Connect Core 1.0 §5.4, profile asks for name and
// preferred_username, email for email and email_verified (#676).
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn profile_and_email_pass_the_upstream_claims_into_the_id_token() {
    let smart = Smart::serving(Over {
        ceiling: "[\"openid\", \"fhirUser\", \"profile\", \"email\", \"user/Observation.rs\"]",
        ..Over::default()
    })
    .await;
    let upstream = json!({
        "name": "Synthetic Clinician", "preferred_username": "sclinician",
        "email": "clinician@example.org", "email_verified": true
    });
    let body = with_claims(&smart, "openid fhirUser profile email", &upstream).await;
    assert_eq!(json!("openid fhirUser profile email"), body["scope"]);
    let id = jwt_claims(&body, "id_token");
    assert_eq!(json!("Synthetic Clinician"), id["name"]);
    assert_eq!(json!("sclinician"), id["preferred_username"]);
    assert_eq!(json!("clinician@example.org"), id["email"]);
    assert_eq!(json!(true), id["email_verified"]);
    let access = jwt_claims(&body, "access_token");
    for claim in ["name", "preferred_username", "email", "email_verified"] {
        assert!(
            access.get(claim).is_none(),
            "never in the access token: {claim}"
        );
    }

    let body = with_claims(&smart, "openid profile", &upstream).await;
    let id = jwt_claims(&body, "id_token");
    assert_eq!(json!("sclinician"), id["preferred_username"]);
    assert!(
        id.get("email").is_none() && id.get("email_verified").is_none(),
        "{id}"
    );

    let body = with_claims(&smart, "openid", &upstream).await;
    let id = jwt_claims(&body, "id_token");
    assert!(
        id.get("name").is_none() && id.get("email").is_none(),
        "{id}"
    );

    let body = with_claims(&smart, "openid profile email", &json!({})).await;
    let id = jwt_claims(&body, "id_token");
    for claim in ["name", "preferred_username", "email", "email_verified"] {
        assert!(
            id.get(claim).is_none(),
            "absent upstream, absent here: {claim}"
        );
    }
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn profile_and_email_are_offered_within_the_ceiling_and_listed_in_discovery() {
    let smart = Smart::serving(Over::default()).await;
    let (_, _, document) = smart.get("/.well-known/openid-configuration", None).await;
    let document: Value = serde_json::from_str(&document).expect("JSON");
    for scope in ["profile", "email"] {
        assert!(
            document["scopes_supported"]
                .as_array()
                .is_some_and(|listed| listed.contains(&json!(scope))),
            "{scope}: {document}"
        );
    }
    for claim in ["name", "preferred_username", "email", "email_verified"] {
        assert!(
            document["claims_supported"]
                .as_array()
                .is_some_and(|listed| listed.contains(&json!(claim))),
            "{claim}: {document}"
        );
    }
    // NOTE: the default client's ceiling names neither, so neither is granted.
    let body = with_claims(&smart, "openid profile email", &json!({"name": "X"})).await;
    assert_eq!(json!("openid"), body["scope"]);
    smart.stop().await;
}

#[tokio::test]
async fn a_declined_consent_sends_access_denied_back() {
    let smart = Smart::serving(Over::default()).await;
    let (cookie, challenge) = smart.to_challenge(&[]).await;
    let back = smart.reject((&cookie, &challenge)).await;
    assert_eq!(Some(String::from("access_denied")), param(&back, "error"));
    assert_eq!(Some(String::from("synthetic-state")), param(&back, "state"));
    let (status, headers, _) = smart.get("/consent", Some(&cookie)).await;
    assert_eq!(
        "lapsed",
        interaction::error_code(status, &headers),
        "decided once"
    );
    smart.stop().await;
}

#[tokio::test]
async fn a_consent_step_without_its_request_cookie_is_refused() {
    let smart = Smart::serving(Over::default()).await;
    let (_cookie, _challenge) = smart.to_challenge(&[]).await;
    let (status, headers, _) = smart.get("/consent", Some("another-browser")).await;
    assert_eq!("lapsed", interaction::error_code(status, &headers));
    smart.stop().await;
}

#[tokio::test]
async fn a_request_the_endpoint_cannot_trust_is_shown_never_redirected() {
    let smart = Smart::serving(Over::default()).await;
    for (overrides, code) in [
        (&[("client_id", "unknown")][..], "unknown_client"),
        (
            &[("redirect_uri", "https://evil.example.org/cb")][..],
            "unknown_redirect",
        ),
        (&[("redirect_uri", "")][..], "unknown_redirect"),
    ] {
        let (status, headers, _) = smart.get(&authorize_path(overrides), None).await;
        // NOTE: RFC 6749 §4.1.2.1, never back to the client: the UI's error page.
        assert_eq!(
            code,
            interaction::error_code(status, &headers),
            "{overrides:?}"
        );
    }
    smart.stop().await;
}

// NOTE: SMART App Launch 2.2.0 requires aud of the app; with one base configured
// FerroSMART defaults a missing one to it, as the token endpoint does (#670).
#[tokio::test]
async fn a_request_without_aud_defaults_to_the_one_configured_base() {
    let smart = Smart::start().await;
    let (status, headers, _) = smart.get(&authorize_path(&[("aud", "")]), None).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    let upstream = location(&headers);
    assert!(
        param(&upstream, "error").is_none() && param(&upstream, "nonce").is_some(),
        "on to the login: {upstream}"
    );
    let (_, headers, _) = smart
        .get(
            &authorize_path(&[("aud", "https://other.example.org/fhir")]),
            None,
        )
        .await;
    assert_eq!(
        Some(String::from("invalid_request")),
        param(&location(&headers), "error"),
        "a wrong aud is refused with one base too"
    );
    smart.stop().await;
}

#[tokio::test]
async fn a_request_without_aud_is_refused_with_two_bases() {
    let smart = Smart::start_over(
        "[\"authorization_code\"]",
        "[\"openid\", \"user/Observation.rs\"]",
        "[\"user/Observation.rs\"]",
        &format!(
            "[[ferrosmart.resource]]\nbase = {RESOURCE:?}\n\
             [[ferrosmart.resource]]\nbase = \"https://second.example.org/fhir\"\n"
        ),
    )
    .await;
    let (_, headers, _) = smart.get(&authorize_path(&[("aud", "")]), None).await;
    let back = location(&headers);
    assert!(back.as_str().starts_with(REDIRECT), "{back}");
    assert_eq!(Some(String::from("invalid_request")), param(&back, "error"));
    let (_, headers, _) = smart
        .get(
            &authorize_path(&[("aud", "https://second.example.org/fhir")]),
            None,
        )
        .await;
    assert!(
        param(&location(&headers), "error").is_none(),
        "a named base"
    );
    smart.stop().await;
}

#[tokio::test]
async fn a_request_that_breaks_the_profile_is_sent_back_with_its_error() {
    let smart = Smart::start().await;
    for (overrides, error) in [
        (&[("code_challenge_method", "plain")][..], "invalid_request"),
        (&[("code_challenge", "")][..], "invalid_request"),
        (
            &[("aud", "https://other.example.org/fhir")][..],
            "invalid_request",
        ),
        (&[("state", "")][..], "invalid_request"),
        (
            &[("response_type", "token")][..],
            "unsupported_response_type",
        ),
        (
            &[("launch", "synthetic-launch"), ("scope", "openid launch")][..],
            "invalid_request",
        ),
        (&[("launch", "synthetic-launch")][..], "invalid_scope"),
        (&[("scope", "")][..], "invalid_scope"),
    ] {
        let (status, headers, _) = smart.get(&authorize_path(overrides), None).await;
        assert_eq!(StatusCode::SEE_OTHER, status, "{overrides:?}");
        let back = location(&headers);
        assert!(back.as_str().starts_with(REDIRECT), "{overrides:?}");
        assert_eq!(
            Some(String::from(error)),
            param(&back, "error"),
            "{overrides:?}"
        );
        assert_eq!(Some(String::from(ISSUER)), param(&back, "iss"));
    }
    smart.stop().await;
}

#[tokio::test]
async fn a_login_declined_at_the_provider_is_recorded_and_sent_back() {
    let smart = Smart::start().await;
    let (_, headers, _) = smart.get(&authorize_path(&[]), None).await;
    let cookie = set_cookie(&headers);
    let upstream = location(&headers);
    let callback = format!(
        "/callback?error=access_denied&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (status, headers, _) = smart.get(&callback, Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    assert_eq!(
        Some(String::from("access_denied")),
        param(&location(&headers), "error")
    );
    let stored = records(&smart.store).await;
    assert_eq!(1, stored.len(), "{stored:?}");
    let login = stored.first().expect("the login");
    // NOTE: DICOM PS3.15 A.5.3.12, a failed User Authentication is recorded too.
    assert_eq!(json!("110114"), login["type"]["code"]);
    assert_eq!(json!("110122"), login["subtype"][0]["code"]);
    assert_eq!(json!("4"), login["outcome"]);
    smart.stop().await;
}

#[tokio::test]
async fn a_callback_from_another_browser_is_refused() {
    let smart = Smart::serving(Over::default()).await;
    let (_, headers, _) = smart.get(&authorize_path(&[]), None).await;
    let upstream = location(&headers);
    let callback = format!(
        "/callback?code=x&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (status, headers, _) = smart.get(&callback, Some("another-browser")).await;
    assert_eq!(
        "other_browser",
        interaction::error_code(status, &headers),
        "RFC 9700 §4.7"
    );
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_code_exchange_that_does_not_hold_is_refused_and_burns_nothing() {
    let smart = Smart::serving(Over::default()).await;
    let (cookie, challenge) = smart.to_challenge(&[]).await;
    let back = smart
        .accept(
            (&cookie, &challenge),
            &json!({ "scope": "user/Observation.rs" }),
        )
        .await;
    let code = param(&back, "code").expect("a code");
    for (name, value, error) in [
        (
            "code_verifier",
            "wrong-verifier-wrong-verifier-wrong-verifier-xx",
            "invalid_grant",
        ),
        (
            "redirect_uri",
            "https://app.example.org/other",
            "invalid_grant",
        ),
        ("client_id", "unknown", "invalid_client"),
    ] {
        let mut exchange = vec![
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
            ("client_id", "app"),
        ];
        exchange.retain(|(kept, _)| *kept != name);
        exchange.push((name, value));
        let (status, _, body) = smart.post("/token", &exchange, None).await;
        assert_eq!(StatusCode::BAD_REQUEST, status);
        assert!(body.contains(error), "{name}: {body}");
    }
    // NOTE: OAuth 2.1 draft §7.5.3, a request with invalid parameters burns nothing.
    let exchange = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
        ("client_id", "app"),
    ];
    let (status, _, body) = smart.post("/token", &exchange, None).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let body: Value = serde_json::from_str(&body).expect("JSON");
    // NOTE: docs/architecture.md §13.6 item 3, openid is a fixed line, granted
    // with the app though the accept left it out.
    assert!(
        body.get("id_token").is_some(),
        "openid is granted, so an ID Token"
    );
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_documents_describe_the_login_once_it_is_configured() {
    let smart = Smart::start().await;
    let (_, _, body) = smart.get("/.well-known/smart-configuration", None).await;
    let smart_doc: Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(
        json!(format!("{ISSUER}/authorize")),
        smart_doc["authorization_endpoint"]
    );
    let capabilities = smart_doc["capabilities"].as_array().expect("capabilities");
    for capability in [
        "launch-standalone",
        "client-public",
        "client-confidential-asymmetric",
        "sso-openid-connect",
        "permission-user",
        "permission-v2",
    ] {
        assert!(capabilities.contains(&json!(capability)), "{capability}");
    }
    assert_eq!(
        json!(ISSUER),
        smart_doc["issuer"],
        "with sso-openid-connect"
    );
    let (status, _, body) = smart.get("/.well-known/openid-configuration", None).await;
    assert_eq!(StatusCode::OK, status);
    let openid: Value = serde_json::from_str(&body).expect("JSON");
    // NOTE: OpenID Connect Discovery 1.0 §3, the members it requires.
    assert_eq!(json!(["code"]), openid["response_types_supported"]);
    assert_eq!(json!(["pairwise"]), openid["subject_types_supported"]);
    assert_eq!(
        json!(["RS256"]),
        openid["id_token_signing_alg_values_supported"]
    );
    smart.stop().await;
}

// NOTE: SMART App Launch 2.2.0, Scopes and Launch Context, Extensibility; the
// owner's decision on #647: the request, the ceiling and a held role together.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_person_is_granted_an_extension_scope_that_the_ceiling_and_a_role_list() {
    let smart = Smart::serving(Over {
        ceiling: "[\"openid\", \"fhirUser\", \"user/Observation.rs\", \"__ferroehr.platform\", \"admin\"]",
        role: "[\"user/Observation.rs\", \"__ferroehr.platform\"]",
        ..Over::default()
    })
    .await;
    let (_, _, document) = smart.get("/.well-known/smart-configuration", None).await;
    let document: Value = serde_json::from_str(&document).expect("JSON");
    assert!(
        document["scopes_supported"]
            .as_array()
            .is_some_and(|listed| listed.contains(&json!("__ferroehr.platform"))),
        "the server advertises its extension scope"
    );
    let scope = "openid fhirUser user/Observation.rs __ferroehr.platform admin";
    let (cookie, challenge) = smart.to_challenge(&[("scope", scope)]).await;
    let shown = smart.shown(&challenge).await;
    let extension = shown["scopes"]
        .as_array()
        .and_then(|scopes| {
            scopes
                .iter()
                .find(|offered| offered["scope"] == json!("__ferroehr.platform"))
        })
        .unwrap_or_else(|| panic!("offered at the consent step: {shown}"));
    assert_eq!(
        json!("Access this server defines for its own use: __ferroehr.platform"),
        extension["words"]
    );
    assert!(
        !offered(&shown).contains(&"admin"),
        "a scope outside the SMART set and not __-prefixed is never offered"
    );
    let back = smart
        .accept(
            (&cookie, &challenge),
            &json!({ "scope": "user/Observation.rs __ferroehr.platform" }),
        )
        .await;
    let body = smart.redeem(&back).await;
    assert_eq!(
        json!("openid fhirUser user/Observation.rs __ferroehr.platform"),
        body["scope"]
    );
    let claims: Value = jsonwebtoken::dangerous::insecure_decode_claims(
        body["access_token"].as_str().expect("a token"),
    )
    .expect("claims");
    assert_eq!(
        json!("openid fhirUser user/Observation.rs __ferroehr.platform"),
        claims["scope"]
    );
    smart.stop().await;
}

#[test]
fn an_extension_scope_needs_the_ceiling_and_a_role() {
    let client = resolve(
        &ClientMetadata {
            client_id: String::from("app"),
            auth_method: AuthMethod::None,
            redirect_uris: vec![String::from(REDIRECT)],
            grant_types: vec![GrantType::AuthorizationCode],
            scopes: ["openid", "__ferroehr.platform", "__ferroehr.audit", "admin"]
                .into_iter()
                .map(String::from)
                .collect(),
            ..ClientMetadata::default()
        },
        Material::default(),
    )
    .expect("admitted");
    let roles = [(
        String::from("administrator"),
        vec![
            String::from("__ferroehr.platform"),
            String::from("__ferroehr.other"),
        ],
    )]
    .into_iter()
    .collect();
    let requested = "openid __ferroehr.platform __ferroehr.audit __ferroehr.other admin";
    // NOTE: the ceiling and the role list __ferroehr.platform; the ceiling alone
    // lists __ferroehr.audit and the role alone __ferroehr.other.
    assert_eq!(
        vec!["openid", "__ferroehr.platform"],
        offer(
            requested,
            &client,
            &[String::from("administrator")],
            &roles,
            FhirUser::Absent,
            None,
            Reach::Nothing
        )
    );
    assert_eq!(
        vec!["openid"],
        offer(
            requested,
            &client,
            &[],
            &roles,
            FhirUser::Absent,
            None,
            Reach::Nothing
        ),
        "no held role grants no extension scope"
    );
}

#[test]
fn the_consent_page_offers_what_the_ceiling_and_the_roles_allow() {
    let client = resolve(
        &ClientMetadata {
            client_id: String::from("app"),
            auth_method: AuthMethod::None,
            redirect_uris: vec![String::from(REDIRECT)],
            grant_types: vec![GrantType::AuthorizationCode],
            scopes: [
                "openid",
                "fhirUser",
                "user/Observation.rs",
                "user/Patient.rs",
                "offline_access",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            ..ClientMetadata::default()
        },
        Material::default(),
    )
    .expect("admitted");
    let roles = [(
        String::from("clinician"),
        vec![String::from("user/Observation.rs")],
    )]
    .into_iter()
    .collect();
    let held = vec![String::from("clinician")];
    let requested = "openid fhirUser user/Observation.rs user/Patient.rs system/Patient.rs offline_access user/Observation.rs";
    assert_eq!(
        vec!["openid", "fhirUser", "user/Observation.rs"],
        offer(
            requested,
            &client,
            &held,
            &roles,
            FhirUser::Present,
            None,
            Reach::Nothing
        )
    );
    assert_eq!(
        vec!["openid", "user/Observation.rs"],
        offer(
            requested,
            &client,
            &held,
            &roles,
            FhirUser::Absent,
            None,
            Reach::Nothing
        ),
        "no fhirUser to give"
    );
    assert_eq!(
        vec!["user/Observation.rs"],
        offer(
            "fhirUser user/Observation.rs",
            &client,
            &held,
            &roles,
            FhirUser::Present,
            None,
            Reach::Nothing
        ),
        "fhirUser rides on openid"
    );
    assert!(
        offer(
            requested,
            &client,
            &[],
            &roles,
            FhirUser::Present,
            None,
            Reach::Nothing
        )
        .iter()
        .all(|scope| !scope.starts_with("user/")),
        "no role, no user scope"
    );
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_remembered_consent_answers_again_until_it_is_withdrawn() {
    let smart = Smart::serving(Over::default()).await;
    let (cookie, challenge) = smart.to_challenge(&[]).await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(
        json!(true),
        shown["remember_allowed"],
        "the person may choose to remember"
    );
    let back = smart
        .accept(
            (&cookie, &challenge),
            &json!({ "scope": "user/Observation.rs", "remember": true }),
        )
        .await;
    assert!(param(&back, "code").is_some(), "{back}");

    // NOTE: docs/architecture.md §13.6 item 6, the remembered consent covers
    // the same request, so the browser goes back with a code at once.
    let (_, back) = smart.login(&[]).await;
    assert!(back.as_str().starts_with(REDIRECT), "{back}");
    assert!(param(&back, "code").is_some(), "no consent step this time");

    // NOTE: SMART App Launch 2.2.0, Conformance, management_endpoint.
    let manage = interaction_manage::to_manage(&smart).await;
    let shown = smart.shown(&manage).await;
    assert_eq!(json!("manage"), shown["kind"]);
    assert_eq!(json!("Synthetic App"), shown["apps"][0]["client_name"]);
    // NOTE: docs/architecture.md §13.6 item 9, the person sees their own
    // pairwise sub, the one `ferrosmart subject` prints (#733).
    let own = ferrosmart::upstream::pairwise(&smart.provider.server.uri(), "synthetic-person");
    assert_eq!(json!(own), shown["person"]["sub"]);
    assert!(
        !shown.to_string().contains("synthetic-person"),
        "no upstream sub: {shown}"
    );
    let ui = smart.token("ui", "system/interaction").await;
    let (status, _, after) = smart
        .api(
            &route(&manage, "/disconnect"),
            Some(&ui),
            Some(&json!({ "client_id": "app" })),
        )
        .await;
    assert_eq!(StatusCode::OK, status, "{after}");
    assert_eq!(json!([]), after["apps"], "withdrawn");

    // The next request asks again.
    let (_, back) = smart.login(&[]).await;
    assert_eq!("/consent", back.path(), "asked again");
    // NOTE: docs/architecture.md §13.2, each code and each consent change commits
    // with its record.
    let happened = events(&records(&smart.store).await);
    for event in [
        "authorization-code",
        "consent-remembered",
        "consent-withdrawn",
    ] {
        assert!(
            happened.contains(&String::from(event)),
            "{event}: {happened:?}"
        );
    }
    smart.stop().await;
}

/// Logs the person in at the management page and returns the cookie and
/// the page (SMART App Launch 2.2.0, Conformance, `management_endpoint`).
async fn manage_visit(smart: &Smart) -> (String, String) {
    let (status, headers, _) = smart.get("/manage", None).await;
    assert_eq!(
        StatusCode::SEE_OTHER,
        status,
        "the visit begins with a login"
    );
    let upstream = location(&headers);
    let cookie = set_cookie(&headers);
    smart
        .provider
        .answer(&param(&upstream, "nonce").expect("a nonce"), &["clinician"])
        .await;
    let callback = format!(
        "/callback?code=m&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (status, headers, _) = smart.get(&callback, Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "the login returns");
    assert_eq!("/manage", location(&headers).path(), "to the page");
    let (status, _, page) = smart.get("/manage", Some(&cookie)).await;
    assert_eq!(StatusCode::OK, status, "{page}");
    (cookie, page)
}

// NOTE: SMART App Launch 2.2.0, Best Practices, remind users which apps have offline
// access; the management step lists a live refresh grant that no consent remembered.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_management_step_lists_an_app_with_offline_access_and_withdraws_it() {
    let (smart, body) = launch_with("offline_access").await;
    let token = body["refresh_token"].as_str().expect("a refresh token");
    let manage = interaction_manage::to_manage(&smart).await;
    let shown = smart.shown(&manage).await;
    assert_eq!(json!("Synthetic App"), shown["apps"][0]["client_name"]);
    assert_eq!(
        json!("offline"),
        shown["apps"][0]["access"],
        "the app stays connected after the person signs out: {shown}"
    );
    // NOTE: SMART App Launch 2.2.0, Best Practices, Considerations for Scope
    // Consent: plain words before the resource type.
    assert!(
        shown
            .to_string()
            .contains("Measurements and test results (Observation)"),
        "{shown}"
    );
    let ui = smart.token("ui", "system/interaction").await;
    let (status, _, after) = smart
        .api(
            &route(&manage, "/disconnect"),
            Some(&ui),
            Some(&json!({ "client_id": "app" })),
        )
        .await;
    assert_eq!(StatusCode::OK, status, "{after}");
    let (status, refused) = refresh(&smart, token).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "withdrawn: {refused}");
    assert_eq!(json!([]), after["apps"], "no app keeps access: {after}");
    smart.stop().await;
}
/// Starts FerroSMART whose app may refresh, and runs a launch asking for
/// `access` (`offline_access` or `online_access`) to its token response.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn launch_with(access: &str) -> (Smart, Value) {
    launch_holding(access, &["clinician"]).await
}

/// Runs the launch of [`launch_with`] as a person holding `roles`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn launch_holding(access: &str, roles: &[&str]) -> (Smart, Value) {
    let smart = Smart::serving(Over {
        grants: "[\"authorization_code\", \"refresh_token\"]",
        ceiling: "[\"openid\", \"fhirUser\", \"user/Observation.rs\", \"offline_access\", \"online_access\"]",
        ..Over::default()
    })
    .await;
    let scope = format!("openid fhirUser user/Observation.rs {access}");
    let (cookie, back) = smart
        .login_holding(&[("scope", &scope)], roles, ("synthetic-person", PERSON))
        .await;
    let challenge = smart.challenged(&cookie, &back).await;
    let back = smart
        .accept(
            (&cookie, &challenge),
            &json!({ "scope": "user/Observation.rs" }),
        )
        .await;
    let body = smart.redeem(&back).await;
    (smart, body)
}

/// Refreshes with `token` as the public app and returns the status and
/// the JSON body.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn refresh(smart: &Smart, token: &str) -> (StatusCode, Value) {
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", token),
        ("client_id", "app"),
    ];
    let (status, _, body) = smart.post("/token", &form, None).await;
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

// NOTE: RFC 9068 §2.2.3.1, the roles attribute; the owner's decision on #649: the
// roles FerroSMART maps, in a user flow, and through every refresh.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_access_token_carries_the_person_s_mapped_roles_through_a_refresh() {
    let (smart, body) = launch_holding("offline_access", &["reception", "clinician"]).await;
    let roles = |body: &Value| -> Value {
        let claims: Value = jsonwebtoken::dangerous::insecure_decode_claims(
            body["access_token"].as_str().expect("a token"),
        )
        .expect("claims");
        claims["roles"].clone()
    };
    assert_eq!(
        json!(["clinician"]),
        roles(&body),
        "a role no [[ferrosmart.role]] names stays at the provider"
    );
    let (status, refreshed) = refresh(
        &smart,
        body["refresh_token"].as_str().expect("a refresh token"),
    )
    .await;
    assert_eq!(StatusCode::OK, status, "{refreshed}");
    assert_eq!(json!(["clinician"]), roles(&refreshed));
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_offline_access_launch_issues_a_refresh_token_that_rotates() {
    let (smart, body) = launch_with("offline_access").await;
    // NOTE: SMART App Launch 2.2.0, Obtain access token, Response: refresh_token.
    let first = body["refresh_token"].as_str().expect("a refresh token");
    assert_eq!(
        json!("openid fhirUser user/Observation.rs offline_access"),
        body["scope"]
    );
    let (status, renewed) = refresh(&smart, first).await;
    assert_eq!(StatusCode::OK, status, "{renewed}");
    assert_eq!(json!("bearer"), renewed["token_type"]);
    assert_eq!(body["scope"], renewed["scope"]);
    assert_eq!(
        json!(STYLE),
        renewed["smart_style_url"],
        "the launch context"
    );
    assert!(renewed["id_token"].is_null());
    let access: Value = jsonwebtoken::dangerous::insecure_decode_claims(
        renewed["access_token"].as_str().expect("a token"),
    )
    .expect("claims");
    // NOTE: docs/architecture.md §13.6 item 2, fhirUser rides in the access token.
    assert_eq!(json!(PERSON), access["fhirUser"]);
    let second = renewed["refresh_token"].as_str().expect("rotated");
    assert_ne!(first, second);
    // NOTE: RFC 9700 §4.14.2, the rotated token presented again after the repeat
    // window revokes the grant (docs/architecture.md §13.6 item 11).
    crate::support::rotated_ago(
        secrecy::ExposeSecret::expose_secret(&smart.database.url),
        first,
        11,
    )
    .await;
    let (status, replay) = refresh(&smart, first).await;
    assert_eq!(StatusCode::BAD_REQUEST, status);
    assert_eq!(json!("invalid_grant"), replay["error"]);
    let (status, _) = refresh(&smart, second).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "the grant is revoked");
    let jti = access["jti"].as_str().expect("a jti");
    assert!(smart.store.revoked(jti).await.expect("read"));
    smart.stop().await;
}

#[tokio::test]
async fn an_online_access_launch_ends_with_its_upstream_login() {
    let (smart, body) = launch_with("online_access").await;
    let token = body["refresh_token"].as_str().expect("a refresh token");
    let (status, renewed) = refresh(&smart, token).await;
    assert_eq!(StatusCode::OK, status, "{renewed}");
    let session: String = {
        use sqlx::Connection as _;
        let mut connection =
            sqlx::PgConnection::connect(secrecy::ExposeSecret::expose_secret(&smart.database.url))
                .await
                .expect("connects");
        sqlx::query_scalar("SELECT upstream_session FROM authorization_grant")
            .fetch_one(&mut connection)
            .await
            .expect("the grant names its session")
    };
    let mut tx = smart.store.begin().await.expect("begins");
    assert!(tx.end_session(&session).await.expect("ended"));
    commit(tx).await;
    // NOTE: docs/architecture.md §13.6 item 7, online_access ends with the upstream login.
    let next = renewed["refresh_token"].as_str().expect("rotated");
    let (status, refused) = refresh(&smart, next).await;
    assert_eq!(StatusCode::BAD_REQUEST, status);
    assert_eq!(json!("invalid_grant"), refused["error"]);
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn withdrawing_a_consent_revokes_the_grants_it_covered() {
    let (smart, body) = launch_with("offline_access").await;
    let token = body["refresh_token"].as_str().expect("a refresh token");
    let access: Value = jsonwebtoken::dangerous::insecure_decode_claims(
        body["access_token"].as_str().expect("a token"),
    )
    .expect("claims");
    let subject = access["sub"].as_str().expect("a sub");
    let mut tx = smart.store.begin().await.expect("begins");
    tx.revoke_consent(subject, "app").await.expect("withdrawn");
    commit(tx).await;
    // NOTE: docs/architecture.md §13.6 item 6, revoking a consent revokes its grants.
    let (status, refused) = refresh(&smart, token).await;
    assert_eq!(StatusCode::BAD_REQUEST, status);
    assert_eq!(json!("invalid_grant"), refused["error"]);
    smart.stop().await;
}

#[test]
fn offline_and_online_access_are_offered_to_a_client_that_refreshes() {
    let client = resolve(
        &ClientMetadata {
            client_id: String::from("app"),
            auth_method: AuthMethod::None,
            redirect_uris: vec![String::from(REDIRECT)],
            grant_types: vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
            scopes: ["openid", "offline_access", "online_access"]
                .into_iter()
                .map(String::from)
                .collect(),
            ..ClientMetadata::default()
        },
        Material::default(),
    )
    .expect("admitted");
    let roles = std::collections::BTreeMap::new();
    assert_eq!(
        vec!["openid", "offline_access", "online_access"],
        offer(
            "openid offline_access online_access",
            &client,
            &[],
            &roles,
            FhirUser::Absent,
            None,
            Reach::Nothing,
        )
    );
}

/// Posts the Logout Token `token` to the back-channel logout URI and
/// returns the status, the headers and the body.
async fn log_out(smart: &Smart, token: &str) -> (StatusCode, http::HeaderMap, String) {
    smart
        .post("/backchannel-logout", &[("logout_token", token)], None)
        .await
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_back_channel_logout_ends_the_online_access_grants_of_the_login() {
    let (smart, body) = launch_with("online_access").await;
    let token = body["refresh_token"].as_str().expect("a refresh token");
    let access: Value = jsonwebtoken::dangerous::insecure_decode_claims(
        body["access_token"].as_str().expect("a token"),
    )
    .expect("claims");
    let logout = smart.provider.logout_token(&json!({}));
    // NOTE: Back-Channel Logout 1.0 §2.8, a 200 that is never cached.
    let (status, headers, _) = log_out(&smart, &logout).await;
    assert_eq!(StatusCode::OK, status, "the logout succeeds");
    assert_eq!(
        Some("no-store"),
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        "Back-Channel Logout 1.0 §2.8, SHOULD include no-store"
    );
    // NOTE: Back-Channel Logout 1.0 §2.7, a refresh token without offline_access
    // SHOULD be revoked; docs/architecture.md §13.6 item 7.
    let (status, refused) = refresh(&smart, token).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(json!("invalid_grant"), refused["error"]);
    let jti = access["jti"].as_str().expect("a jti");
    assert!(
        smart.store.revoked(jti).await.expect("read"),
        "the grant's access token is revoked with it"
    );
    // NOTE: DICOM PS3.15 A.5.3.12, the session end commits with its Logout record.
    let logged_out = |records: &[Value]| {
        records
            .iter()
            .filter(|record| {
                record.pointer("/type/code") == Some(&json!("110114"))
                    && record.pointer("/subtype/0/code") == Some(&json!("110123"))
            })
            .count()
    };
    let stored = records(&smart.store).await;
    assert_eq!(1, logged_out(&stored), "one Logout record");
    assert!(events(&stored).contains(&String::from("session-ended")));
    let (status, _, _) = log_out(&smart, &logout).await;
    assert_eq!(StatusCode::OK, status, "a second logout ends nothing more");
    assert_eq!(
        1,
        logged_out(&records(&smart.store).await),
        "a logout that ends nothing writes nothing"
    );
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_back_channel_logout_leaves_an_offline_access_grant() {
    let (smart, body) = launch_with("offline_access").await;
    let token = body["refresh_token"].as_str().expect("a refresh token");
    let logout = smart.provider.logout_token(&json!({}));
    let (status, _, _) = log_out(&smart, &logout).await;
    assert_eq!(StatusCode::OK, status, "the logout succeeds");
    // NOTE: Back-Channel Logout 1.0 §2.7, offline_access SHOULD NOT be revoked.
    let (status, renewed) = refresh(&smart, token).await;
    assert_eq!(StatusCode::OK, status, "{renewed}");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_logout_token_that_does_not_check_is_a_400() {
    let (smart, body) = launch_with("online_access").await;
    let token = body["refresh_token"].as_str().expect("a refresh token");
    let cases = [
        smart
            .provider
            .logout_token(&json!({"aud": "another-client"})),
        smart.provider.logout_token(&json!({"events": {}})),
        smart.provider.logout_token(&json!({"nonce": "n-1"})),
        String::from("not-a-token"),
    ];
    for logout in &cases {
        let (status, headers, refused) = log_out(&smart, logout).await;
        // NOTE: Back-Channel Logout 1.0 §2.6 and §2.8, a 400 with an error body.
        assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
        assert!(refused.contains("invalid_request"), "{refused}");
        assert_eq!(
            Some("no-store"),
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            "never cached"
        );
    }
    let (status, _, _) = smart.post("/backchannel-logout", &[], None).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "no logout_token");
    let (status, renewed) = refresh(&smart, token).await;
    assert_eq!(StatusCode::OK, status, "the login lives on: {renewed}");
    smart.stop().await;
}

/// A FHIR server that holds the patient `p-1`, which only the person whose
/// `fhirUser` is `Practitioner/synthetic-1` may see, and keeps the claims
/// of every token it was shown.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
struct Fhir {
    /// The claims of the tokens it was shown.
    seen: Arc<std::sync::Mutex<Vec<Value>>>,
}

impl wiremock::Respond for Fhir {
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
        let token = request
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .unwrap_or_default();
        let Ok(claims) = jsonwebtoken::dangerous::insecure_decode_claims::<Value>(token) else {
            return ResponseTemplate::new(401);
        };
        // The clinician sees every patient, and so does a Backend Services client
        // (SMART App Launch 2.2.0, Backend Services: `sub` is the client).
        let person = claims.get("scope") == Some(&json!("user/Patient.rs"))
            && claims.get("fhirUser") == Some(&json!("Practitioner/synthetic-1"));
        let system = claims.get("scope") == Some(&json!("system/Patient.rs"))
            && claims.get("fhirUser").is_none()
            && claims.get("sub").is_some()
            && claims.get("sub") == claims.get("client_id");
        let allowed = person || system;
        self.seen.lock().expect("held").push(claims);
        let patient = json!({
            "resourceType": "Patient", "id": "p-1",
            "name": [{"given": ["Synthetic"], "family": "Patient"}],
            "birthDate": "1970-01-01", "gender": "other",
            "identifier": [{"system": "urn:example:mrn", "value": "MRN-1"}]
        });
        if let Some((_, id)) = request.url.path().rsplit_once("/Patient/") {
            return match (allowed, id) {
                (true, "p-1") => ResponseTemplate::new(200).set_body_json(patient),
                (true, _) => ResponseTemplate::new(404),
                (false, _) => ResponseTemplate::new(403),
            };
        }
        let entry = if allowed {
            vec![json!({ "resource": patient })]
        } else {
            Vec::new()
        };
        ResponseTemplate::new(200)
            .set_body_json(json!({ "resourceType": "Bundle", "type": "searchset", "entry": entry }))
    }
}

/// Starts FerroSMART over a FHIR server for a standalone launch with
/// `launch/patient`, and returns them with the claims the server sees.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn picker_launch() -> (Smart, MockServer, Arc<std::sync::Mutex<Vec<Value>>>) {
    let fhir = MockServer::start().await;
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    Mock::given(matchers::method("GET"))
        .respond_with(Fhir {
            seen: Arc::clone(&seen),
        })
        .mount(&fhir)
        .await;
    let base = format!("{}/fhir", fhir.uri());
    let smart = Smart::start_on(
        "[\"authorization_code\"]",
        "[\"openid\", \"fhirUser\", \"launch/patient\", \"patient/Observation.rs\"]",
        "[\"patient/Observation.rs\"]",
        Some(&base),
    )
    .await;
    (smart, fhir, seen)
}

/// Runs the standalone launch to the picker as the person `subject` with
/// `fhir_user`, and returns the cookie.
async fn to_picker(smart: &Smart, base: &str, subject: &str, fhir_user: &str) -> String {
    to_picker_asking(
        smart,
        base,
        "openid fhirUser launch/patient patient/Observation.rs",
        subject,
        fhir_user,
    )
    .await
}

/// Runs the standalone launch asking for `scope` at `base` to the picker as
/// the person `subject` with `fhir_user`, and returns the cookie.
async fn to_picker_asking(
    smart: &Smart,
    base: &str,
    scope: &str,
    subject: &str,
    fhir_user: &str,
) -> String {
    // NOTE: OpenID Connect Core 1.0 §3.1.2.1, prompt=consent drives the page that a
    // professional's administered app would spare, which the picker cases go on to.
    let path = authorize_path(&[("aud", base), ("scope", scope), ("prompt", "consent")]);
    let (_, headers, _) = smart.get(&path, None).await;
    let upstream = location(&headers);
    let cookie = set_cookie(&headers);
    smart
        .provider
        .answer_as(
            &param(&upstream, "nonce").expect("a nonce"),
            &["clinician"],
            subject,
            fhir_user,
        )
        .await;
    let callback = format!(
        "/callback?code=synthetic-upstream-code&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (status, headers, _) = smart.get(&callback, Some(&cookie)).await;
    assert_eq!(
        StatusCode::SEE_OTHER,
        status,
        "the callback sends the browser on"
    );
    // NOTE: SMART App Launch 2.2.0, Obtain authorization code, a standalone
    // launch/patient is answered by the patient selection widget.
    assert_eq!("/picker", location(&headers).path(), "to the picker");
    cookie
}

/// Returns the form token of the page `page`.
pub(crate) fn form_token(page: &str) -> String {
    page.split("name=\"form_token\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("a form token")
        .to_owned()
}

/// Runs the standalone launch asking `scope` at `base` through the callback
/// as the person `subject` with `fhir_user` and no role, and returns the
/// cookie with the callback's answer.
async fn as_patient(
    smart: &Smart,
    base: &str,
    scope: &str,
    fhir_user: &str,
) -> (String, (StatusCode, http::HeaderMap, String)) {
    let path = authorize_path(&[("aud", base), ("scope", scope)]);
    let (_, headers, _) = smart.get(&path, None).await;
    let upstream = location(&headers);
    let cookie = set_cookie(&headers);
    smart
        .provider
        .answer_as(
            &param(&upstream, "nonce").expect("a nonce"),
            &[],
            "synthetic-patient",
            fhir_user,
        )
        .await;
    let callback = format!(
        "/callback?code=synthetic-upstream-code&state={}",
        param(&upstream, "state").expect("a state")
    );
    let answer = smart.get(&callback, Some(&cookie)).await;
    (cookie, answer)
}

/// Asserts that each of the `reads` Backend Services reads of the own-record
/// case was acquired at the token endpoint and recorded for the patient `person`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn backend_reads_recorded(smart: &Smart, reads: usize, person: &Value) {
    // NOTE: IHE IUA §3.71.5.1, each Backend Services token's acquisition is the
    // token endpoint's record, and the access record names the patient it was for.
    let records = records(&smart.store).await;
    let acquired = records
        .iter()
        .filter(|record| iua_71(record).is_ok())
        .filter(|record| record.pointer("/agent/0/who/display") == Some(&json!(ISSUER)))
        .filter(|record| record.get("agent").and_then(Value::as_array).map(Vec::len) == Some(2))
        .count();
    assert_eq!(reads, acquired, "one token request per read, no user agent");
    // NOTE: no specification governs a system read's beneficiary: our own design,
    // each access record of the client's reads is filed under the patient.
    let on_behalf = smart
        .store
        .audit_records(&ferrosmart::store::audit::AuditQuery {
            subject: person.as_str().map(str::to_owned),
            client: Some(String::from(ISSUER)),
            limit: 100,
            ..ferrosmart::store::audit::AuditQuery::default()
        })
        .await
        .expect("the records read");
    let reads_recorded = on_behalf
        .iter()
        .filter(|record| record.get("action") == Some(&json!("R")))
        .filter(|record| {
            record
                .get("entity")
                .and_then(Value::as_array)
                .is_some_and(|entities| {
                    entities.iter().any(|entity| {
                        entity.pointer("/role/code") == Some(&json!("1"))
                            && entity.pointer("/what/identifier/value") == Some(&json!("p-1"))
                    })
                })
        })
        .count();
    assert_eq!(reads, reads_recorded, "{on_behalf:?}");
}

// NOTE: SMART App Launch 2.2.0, Obtain authorization code: the server acquires
// the context it needs; a patient's own record needs no picker (#673).
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_patient_gets_their_own_record_in_context_with_no_picker_and_no_role() {
    let (smart, fhir, seen) = picker_launch().await;
    let base = format!("{}/fhir", fhir.uri());
    let mut person = Value::Null;
    for fhir_user in ["Patient/p-1", &format!("{base}/Patient/p-1")] {
        let (cookie, (status, headers, body)) = as_patient(
            &smart,
            &base,
            "openid fhirUser launch/patient patient/Observation.rs",
            fhir_user,
        )
        .await;
        assert_eq!(StatusCode::SEE_OTHER, status, "{body}");
        assert_eq!(
            "/consent",
            location(&headers).path(),
            "no picker: {fhir_user}"
        );
        let (_, _, page) = smart.get("/consent", Some(&cookie)).await;
        assert!(
            page.contains("value=\"patient/Observation.rs\""),
            "their own patient/ scope with no role: {page}"
        );
        let token = form_token(&page);
        let (_, headers, _) = smart
            .post(
                "/consent",
                &[
                    ("form_token", token.as_str()),
                    ("decision", "approve"),
                    ("scope", "openid"),
                    ("scope", "fhirUser"),
                    ("scope", "launch/patient"),
                    ("scope", "patient/Observation.rs"),
                ],
                Some(&cookie),
            )
            .await;
        let code = param(&location(&headers), "code").expect("a code");
        let exchange = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
            ("client_id", "app"),
        ];
        let (status, _, body) = smart.post("/token", &exchange, None).await;
        assert_eq!(StatusCode::OK, status, "{body}");
        let body: Value = serde_json::from_str(&body).expect("JSON");
        assert_eq!(json!("p-1"), body["patient"]);
        person = jwt_claims(&body, "access_token")["sub"].clone();
        assert_eq!(
            json!("openid fhirUser launch/patient patient/Observation.rs"),
            body["scope"]
        );
        // NOTE: docs/architecture.md §3.13, a resource server reads the patient's
        // own token under the `ferrosmart` preset as the person (#681).
        let (_, _, jwks) = smart.get("/jwks", None).await;
        let caller = crate::support::read_at_resource_server(
            &serde_json::from_str(&jwks).expect("a JWK Set"),
            ISSUER,
            &base,
            ferrohealth_smart::kind::IssuerKind::Smart,
            &ferrohealth_smart::profile::ProfileKeys::default(),
            body["access_token"].as_str().expect("a token"),
        )
        .await
        .expect("admitted");
        assert!(caller.is_the_person(), "{fhir_user}: {:?}", caller.kind());
    }
    // NOTE: SMART App Launch 2.2.0, Backend Services, the record is read by
    // FerroSMART's own client, whose token's `sub` is its `client_id` (IUA
    // §3.71.4.2.2.1), and never by a token issued for the person with no grant.
    let reads = seen.lock().expect("held").clone();
    assert!(!reads.is_empty(), "the record is read");
    for claims in &reads {
        assert_eq!(json!("system/Patient.rs"), claims["scope"], "{claims}");
        assert_eq!(json!(ISSUER), claims["sub"], "{claims}");
        assert_eq!(json!(ISSUER), claims["client_id"], "{claims}");
        assert!(claims.get("fhirUser").is_none(), "{claims}");
    }
    backend_reads_recorded(&smart, reads.len(), &person).await;
    smart.stop().await;
}

#[tokio::test]
async fn a_patient_whose_own_record_cannot_be_read_is_told_so_and_never_picks() {
    let (smart, fhir, _) = picker_launch().await;
    let base = format!("{}/fhir", fhir.uri());
    let (_, (status, headers, page)) = as_patient(
        &smart,
        &base,
        "openid fhirUser launch/patient patient/Observation.rs",
        "Patient/p-2",
    )
    .await;
    assert_eq!(StatusCode::FORBIDDEN, status, "{page}");
    assert!(headers.get(header::LOCATION).is_none(), "never the picker");
    assert!(
        page.contains("Your own record cannot be opened here"),
        "{page}"
    );
    smart.stop().await;
}

#[tokio::test]
async fn a_patient_at_another_server_s_record_still_picks() {
    let (smart, fhir, _) = picker_launch().await;
    let base = format!("{}/fhir", fhir.uri());
    let (_, (status, headers, _)) = as_patient(
        &smart,
        &base,
        "openid fhirUser launch/patient",
        "https://elsewhere.example.org/fhir/Patient/p-1",
    )
    .await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    assert_eq!(
        "/picker",
        location(&headers).path(),
        "not their record here"
    );
    smart.stop().await;
}

// NOTE: SMART App Launch 2.2.0, Scopes and Launch Context, Standalone apps: the
// server may infer launch/patient for a patient/ scope (#669).
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_standalone_patient_scope_without_launch_patient_goes_to_the_picker() {
    let (smart, fhir, _) = picker_launch().await;
    let base = format!("{}/fhir", fhir.uri());
    let cookie = to_picker_asking(
        &smart,
        &base,
        "openid fhirUser patient/Observation.rs",
        "synthetic-person",
        "Practitioner/synthetic-1",
    )
    .await;
    let (_, _, page) = smart.get("/picker?name=Synthetic", Some(&cookie)).await;
    let token = form_token(&page);
    let (_, headers, _) = smart
        .post(
            "/picker",
            &[("form_token", &token), ("patient", "p-1")],
            Some(&cookie),
        )
        .await;
    assert_eq!("/consent", location(&headers).path());
    let (_, _, page) = smart.get("/consent", Some(&cookie)).await;
    assert!(page.contains("value=\"patient/Observation.rs\""), "{page}");
    let token = form_token(&page);
    let (_, headers, _) = smart
        .post(
            "/consent",
            &[
                ("form_token", token.as_str()),
                ("decision", "approve"),
                ("scope", "openid"),
                ("scope", "fhirUser"),
                ("scope", "launch/patient"),
                ("scope", "patient/Observation.rs"),
            ],
            Some(&cookie),
        )
        .await;
    let code = param(&location(&headers), "code").expect("a code");
    let exchange = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
        ("client_id", "app"),
    ];
    let (status, _, body) = smart.post("/token", &exchange, None).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let body: Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(
        json!("openid fhirUser patient/Observation.rs launch/patient"),
        body["scope"],
        "the granted scope names the inferred launch/patient"
    );
    assert_eq!(json!("p-1"), body["patient"]);
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_standalone_launch_picks_a_patient_the_person_may_see() {
    let (smart, fhir, seen) = picker_launch().await;
    let base = format!("{}/fhir", fhir.uri());
    let cookie = to_picker(
        &smart,
        &base,
        "synthetic-person",
        "Practitioner/synthetic-1",
    )
    .await;
    let (status, _, page) = smart.get("/picker", Some(&cookie)).await;
    assert_eq!(StatusCode::OK, status, "{page}");
    assert!(page.contains("<h1 class=\"fui-page-card-title\">Choose a patient</h1>"));
    let (status, _, page) = smart.get("/picker?name=Synthetic", Some(&cookie)).await;
    assert_eq!(StatusCode::OK, status, "{page}");
    assert!(
        page.contains("value=\"p-1\"") && page.contains("Synthetic Patient"),
        "{page}"
    );
    let token = form_token(&page);
    let (status, headers, _) = smart
        .post(
            "/picker",
            &[("form_token", &token), ("patient", "p-1")],
            Some(&cookie),
        )
        .await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    assert_eq!("/consent", location(&headers).path());
    let (_, _, page) = smart.get("/consent", Some(&cookie)).await;
    let token = form_token(&page);
    let (_, headers, _) = smart
        .post(
            "/consent",
            &[
                ("form_token", token.as_str()),
                ("decision", "approve"),
                ("scope", "openid"),
                ("scope", "launch/patient"),
                ("scope", "patient/Observation.rs"),
            ],
            Some(&cookie),
        )
        .await;
    let code = param(&location(&headers), "code").expect("a code");
    let exchange = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
        ("client_id", "app"),
    ];
    let (status, _, body) = smart.post("/token", &exchange, None).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let body: Value = serde_json::from_str(&body).expect("JSON");
    // NOTE: SMART App Launch 2.2.0, Launch context arrives with your access_token.
    assert_eq!(json!("p-1"), body["patient"]);
    let access: Value = jsonwebtoken::dangerous::insecure_decode_claims(
        body["access_token"].as_str().expect("a token"),
    )
    .expect("claims");
    assert_eq!(json!("p-1"), access["patient"], "the token carries it too");

    // The picker searched and read as the person, with a token for this
    // request alone, revoked once it was answered.
    let shown = seen.lock().expect("held").clone();
    assert_eq!(2, shown.len(), "the search and the read");
    for claims in &shown {
        assert_eq!(access["sub"], claims["sub"], "the person, never a system");
        assert_eq!(json!("Practitioner/synthetic-1"), claims["fhirUser"]);
        assert_eq!(json!(base), claims["aud"]);
        let lifetime = claims["exp"].as_i64().expect("exp") - claims["iat"].as_i64().expect("iat");
        assert!(lifetime <= 30, "a minimal lifetime: {lifetime}");
        let jti = claims["jti"].as_str().expect("a jti");
        assert!(
            smart.store.revoked(jti).await.expect("read"),
            "revoked after use"
        );
    }
    let stored = records(&smart.store).await;
    let happened = events(&stored);
    assert!(
        happened.contains(&String::from("picker-token")),
        "{happened:?}"
    );
    // NOTE: Regulation (EU) 2025/327 Annex II 3.2, the search and the read are
    // each an access record.
    let accesses = stored
        .iter()
        .filter(|record| {
            matches!(
                record.pointer("/subtype/0/code").and_then(Value::as_str),
                Some("search" | "read")
            )
        })
        .count();
    let subtypes: Vec<_> = stored
        .iter()
        .map(|record| record.pointer("/subtype"))
        .collect();
    assert_eq!(2, accesses, "{subtypes:?}");
    smart.stop().await;
}

// NOTE: FerroHEALTH/FerroUI#686: FerroSMART's own mark, the shield with the
// keyhole, drawn by FerroUI on the consent, picker and error pages.
#[tokio::test]
async fn every_page_draws_the_ferrosmart_mark() {
    let mark = "fui-mark fui-mark-ferrosmart";
    let smart = Smart::start().await;
    let (cookie, _) = to_consent(&smart, &["clinician"]).await;
    let (_, _, consent) = smart.get("/consent", Some(&cookie)).await;
    assert!(consent.contains(mark), "the consent page: {consent}");
    let (status, _, fault) = smart.get("/consent", None).await;
    assert!(status.is_client_error(), "{status}");
    assert!(fault.contains(mark), "an error page: {fault}");
    smart.stop().await;
    let (smart, fhir, _seen) = picker_launch().await;
    let base = format!("{}/fhir", fhir.uri());
    let cookie = to_picker(
        &smart,
        &base,
        "synthetic-person",
        "Practitioner/synthetic-1",
    )
    .await;
    let (_, _, picker) = smart.get("/picker", Some(&cookie)).await;
    assert!(picker.contains(mark), "the picker: {picker}");
    smart.stop().await;
}

// TODO(#1291): the markup of the server-drawn pages goes with the pages; each
// behaviour it shows is pinned through the interaction API beside it.
#[tokio::test]
async fn the_built_in_pages_draw_their_own_markup() {
    let smart = Smart::start().await;
    let (cookie, _token) = to_consent(&smart, &["clinician"]).await;
    let (_, headers, page) = smart.get("/consent", Some(&cookie)).await;
    assert_eq!(
        1,
        page.matches("<h1").count(),
        "the page card titles the page: {page}"
    );
    assert!(
        page.contains("<h1 class=\"fui-page-card-title\">Allow"),
        "{page}"
    );
    assert!(page.contains("name=\"remember\""), "{page}");
    for fixed in ["openid", "fhirUser"] {
        assert!(
            !page.contains(&format!("value=\"{fixed}\"")),
            "no box: {page}"
        );
        assert!(
            page.contains(&format!("<code class=\"fui-scope-raw\">{fixed}</code>")),
            "a fixed line: {page}"
        );
    }
    assert!(
        page.contains("value=\"user/Observation.rs\" checked"),
        "{page}"
    );
    for link in [
        "href=\"https://app.example.org/\"",
        "href=\"https://app.example.org/privacy\"",
        "href=\"https://app.example.org/terms\"",
        "<img src=\"https://cdn.example.org/app.png\" alt=\"Logo of Synthetic App\"",
    ] {
        assert!(page.contains(link), "{link}: {page}");
    }
    let policy = headers
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|value| value.to_str().ok())
        .expect("a policy");
    assert!(
        policy.contains("img-src 'self' https://cdn.example.org;"),
        "the logo's origin alone: {policy}"
    );
    let (status, _, _) = smart
        .post(
            "/consent",
            &[("form_token", "forged"), ("decision", "approve")],
            Some(&cookie),
        )
        .await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "RFC 6749 §10.12");
    for overrides in [
        &[("client_id", "unknown")][..],
        &[("redirect_uri", "https://evil.example.org/cb")][..],
    ] {
        let (status, headers, page) = smart.get(&authorize_path(overrides), None).await;
        assert_eq!(StatusCode::BAD_REQUEST, status, "{overrides:?}");
        assert!(headers.get(header::LOCATION).is_none(), "RFC 6749 §4.1.2.1");
        assert!(
            page.contains("Bad request · 400") && page.contains("<h1>"),
            "the error page of a 400: {page}"
        );
    }
    let (status, _, page) = through_callback(&smart, &[], "user/Observation.rs").await;
    assert_eq!(StatusCode::FORBIDDEN, status, "{page}");
    assert!(
        page.contains("Synthetic App cannot be given any access for your account")
            && page.contains("A role that would: clinician."),
        "{page}"
    );
    let (status, _, page) = through_callback(&smart, &["clinician"], "user/Encounter.rs").await;
    assert_eq!(StatusCode::FORBIDDEN, status, "{page}");
    assert!(
        page.contains("Synthetic App asks for access this server does not give it."),
        "{page}"
    );
    let (_cookie, page) = manage_visit(&smart).await;
    assert!(
        page.contains("<h1 class=\"fui-page-card-title\">Apps you allowed</h1>")
            && page.contains("No app keeps access to your data."),
        "{page}"
    );
    smart.stop().await;
}
#[tokio::test]
async fn a_person_never_sees_or_picks_a_patient_they_may_not_see() {
    let (smart, fhir, _seen) = picker_launch().await;
    let base = format!("{}/fhir", fhir.uri());
    let cookie = to_picker(&smart, &base, "other-person", "Practitioner/synthetic-2").await;
    let (status, _, page) = smart.get("/picker?name=Synthetic", Some(&cookie)).await;
    assert_eq!(StatusCode::OK, status, "{page}");
    assert!(
        !page.contains("p-1"),
        "the server shows them no such patient: {page}"
    );
    assert!(page.contains("No patient you may see matches the search."));
    let token = smart
        .store
        .pending(&cookie)
        .await
        .expect("read")
        .expect("pending")
        .form_token;
    let (status, _, _) = smart
        .post(
            "/picker",
            &[("form_token", &token), ("patient", "p-1")],
            Some(&cookie),
        )
        .await;
    assert_eq!(
        StatusCode::BAD_REQUEST,
        status,
        "a forged choice is refused"
    );
    let (_, headers, _) = smart.get("/consent", Some(&cookie)).await;
    assert_eq!(
        "/picker",
        location(&headers).path(),
        "no patient entered the context"
    );
    smart.stop().await;
}

#[tokio::test]
async fn a_failed_search_is_an_error_page_never_an_empty_context() {
    let fhir = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&fhir)
        .await;
    let base = format!("{}/fhir", fhir.uri());
    let smart = Smart::start_on(
        "[\"authorization_code\"]",
        "[\"openid\", \"fhirUser\", \"launch/patient\", \"patient/Observation.rs\"]",
        "[\"patient/Observation.rs\"]",
        Some(&base),
    )
    .await;
    let cookie = to_picker(
        &smart,
        &base,
        "synthetic-person",
        "Practitioner/synthetic-1",
    )
    .await;
    let (status, _, page) = smart.get("/picker?name=Synthetic", Some(&cookie)).await;
    assert_eq!(StatusCode::INTERNAL_SERVER_ERROR, status, "{page}");
    assert!(!page.contains("No patient"), "a failure is no empty result");
    let pending = smart
        .store
        .pending(&cookie)
        .await
        .expect("read")
        .expect("pending");
    assert!(pending.launch_context.is_none(), "no context entered");
    smart.stop().await;
}

// NOTE: SMART App Launch 2.2.0, App Launch, Considerations for CORS support: the token
// endpoint is readable from a client's registered origins and from no other.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_token_response_is_readable_from_the_app_s_origin_alone() {
    let smart = Smart::serving(Over::default()).await;
    let (cookie, challenge) = smart.to_challenge(&[]).await;
    let back = smart
        .accept(
            (&cookie, &challenge),
            &json!({ "scope": "user/Observation.rs" }),
        )
        .await;
    let code = param(&back, "code").expect("a code");
    let exchange = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
        ("client_id", "app"),
    ];
    let allowed = |headers: &http::HeaderMap| {
        headers
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let (status, headers, body) = smart
        .post_from("/token", &exchange, "https://app.example.org")
        .await;
    assert_eq!(StatusCode::OK, status, "{body}");
    assert_eq!(
        Some(String::from("https://app.example.org")),
        allowed(&headers)
    );
    assert!(
        headers
            .get_all(header::VARY)
            .iter()
            .any(|value| value.as_bytes().eq_ignore_ascii_case(b"origin")),
        "the answer varies by origin"
    );

    // A second use is refused; from another origin the browser reads nothing.
    let (status, headers, _) = smart
        .post_from("/token", &exchange, "https://elsewhere.example.org")
        .await;
    assert_eq!(StatusCode::BAD_REQUEST, status);
    assert_eq!(None, allowed(&headers));
    let (_, headers, _) = smart.post_from("/token", &exchange, "null").await;
    assert_eq!(None, allowed(&headers));
    smart.stop().await;
}

mod assertion_issuer;
mod assurance;
mod consent_basis;
mod core_op;
mod dpop_binding;
mod ehr_picker;
mod encounter_picker;
mod fhir_user_lookup;
mod id_token_algorithms;
mod interaction;
mod interaction_context;
mod interaction_errors;
mod interaction_login;
mod interaction_logout;
mod interaction_manage;
mod interaction_step_up;
mod logout;
mod onward_exchange;
mod onward_resource;
mod paired_picker;
mod par;
mod picker_purpose;
mod picker_shortcuts;
mod preset;
mod providers;
mod public_redirect;
mod registration;
mod saml;
mod secret_basic;
mod self_registered;
mod token_exchange;
mod userinfo;
pub(crate) mod wallet;

/// The capabilities FerroSMART supports with a FHIR resource server and a
/// SMART style document configured, each with the case that exercises it
/// (`docs/architecture.md` §13.23).
const SUPPORTED: [(&str, &str); 19] = [
    (
        "authorize-post",
        "an_authorization_request_by_post_is_the_get_s_twin",
    ),
    (
        "client-confidential-asymmetric",
        "token::a_backend_services_client_gets_an_rfc_9068_token",
    ),
    (
        "client-confidential-symmetric",
        "symmetric::a_symmetric_client_authenticates_by_http_basic",
    ),
    (
        "client-public",
        "a_standalone_launch_logs_in_upstream_asks_consent_and_issues_tokens",
    ),
    (
        "context-banner",
        "ehr_launch::an_ehr_launch_carries_its_context_to_the_token_response",
    ),
    (
        "context-ehr-encounter",
        "ehr_launch::an_ehr_launch_carries_its_context_to_the_token_response",
    ),
    (
        "context-ehr-patient",
        "ehr_launch::an_ehr_launch_carries_its_context_to_the_token_response",
    ),
    (
        "context-standalone-encounter",
        "encounter_picker::a_standalone_launch_picks_an_encounter_of_the_chosen_patient",
    ),
    (
        "context-standalone-patient",
        "a_standalone_launch_picks_a_patient_the_person_may_see",
    ),
    (
        "context-style",
        "a_standalone_launch_logs_in_upstream_asks_consent_and_issues_tokens",
    ),
    (
        "launch-ehr",
        "ehr_launch::an_ehr_launch_carries_its_context_to_the_token_response",
    ),
    (
        "launch-standalone",
        "a_standalone_launch_logs_in_upstream_asks_consent_and_issues_tokens",
    ),
    (
        "permission-offline",
        "an_offline_access_launch_issues_a_refresh_token_that_rotates",
    ),
    (
        "permission-online",
        "an_online_access_launch_ends_with_its_upstream_login",
    ),
    (
        "permission-patient",
        "a_standalone_launch_picks_a_patient_the_person_may_see",
    ),
    (
        "permission-user",
        "a_standalone_launch_logs_in_upstream_asks_consent_and_issues_tokens",
    ),
    (
        "permission-v1",
        "a_v1_scope_is_offered_by_its_v2_form_and_granted_as_asked",
    ),
    (
        "permission-v2",
        "a_standalone_launch_logs_in_upstream_asks_consent_and_issues_tokens",
    ),
    (
        "sso-openid-connect",
        "a_standalone_launch_logs_in_upstream_asks_consent_and_issues_tokens",
    ),
];

// NOTE: RFC 8414 §2, `grant_types_supported` lists the grant types the
// server supports, and RFC 6749 §5.2 refuses any other as unsupported.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn with_a_login_every_listed_grant_is_served_and_every_served_one_listed() {
    let smart = Smart::start().await;
    let read = |body: String| -> Vec<String> {
        crate::support::listed_grants(&serde_json::from_str(&body).expect("JSON"))
    };
    let (_, _, metadata) = smart
        .get("/.well-known/oauth-authorization-server", None)
        .await;
    let listed = read(metadata);
    assert_eq!(
        vec![
            "authorization_code",
            "client_credentials",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:token-exchange"
        ],
        listed
    );
    let (_, _, openid) = smart.get("/.well-known/openid-configuration", None).await;
    assert_eq!(
        listed,
        read(openid),
        "both metadata documents list the same"
    );
    // NOTE: SMART App Launch 2.2.0, Conformance, Metadata, `grant_types_supported`
    // names two options, so the SMART document keeps those of the metadata.
    let (_, _, smart_document) = smart.get("/.well-known/smart-configuration", None).await;
    assert_eq!(
        vec!["authorization_code", "client_credentials"],
        read(smart_document)
    );
    for grant in crate::support::GRANT_TYPES {
        let (_, _, body) = smart.post("/token", &[("grant_type", grant)], None).await;
        let answer: Value = serde_json::from_str(&body).expect("JSON");
        let supported = answer["error"] != json!("unsupported_grant_type");
        assert_eq!(
            listed.iter().any(|listed| listed == grant),
            supported,
            "{grant}"
        );
    }
    smart.stop().await;
}

// NOTE: SMART App Launch 2.2.0, Conformance, Metadata: `capabilities` lists the
// SMART capabilities "that the server supports", and nothing else.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_document_lists_exactly_the_capabilities_the_server_supports() {
    let fhir = MockServer::start().await;
    let smart = Smart::start_on(
        "[\"authorization_code\"]",
        "[\"openid\", \"fhirUser\"]",
        "[\"user/Observation.rs\"]",
        Some(&format!("{}/fhir", fhir.uri())),
    )
    .await;
    let (_, _, body) = smart.get("/.well-known/smart-configuration", None).await;
    let document: Value = serde_json::from_str(&body).expect("JSON");
    let mut listed: Vec<String> = document["capabilities"]
        .as_array()
        .expect("capabilities")
        .iter()
        .map(|capability| capability.as_str().expect("a string").to_owned())
        .collect();
    listed.sort();
    let supported: Vec<String> = SUPPORTED
        .iter()
        .map(|(capability, _)| (*capability).to_owned())
        .collect();
    assert_eq!(supported, listed);
    for (capability, case) in SUPPORTED {
        let (source, name) = match case.split_once("::") {
            Some(("token", name)) => (include_str!("token.rs"), name),
            Some(("ehr_launch", name)) => (include_str!("ehr_launch.rs"), name),
            Some(("symmetric", name)) => (include_str!("symmetric.rs"), name),
            Some(("encounter_picker", name)) => {
                (include_str!("authorize/encounter_picker.rs"), name)
            }
            Some((module, _)) => panic!("{capability}: no source for {module}"),
            None => (include_str!("authorize.rs"), case),
        };
        assert!(
            source.contains(&format!("fn {name}()")),
            "{capability}: the case {case} exists"
        );
    }
    // NOTE: SMART App Launch 2.2.0, Client Authentication: Asymmetric, Advertising
    // server support, the algorithms beside `private_key_jwt`.
    assert_eq!(
        json!([
            "RS384",
            "ES384",
            "PS256",
            "ES256",
            "EdDSA",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87"
        ]),
        document["token_endpoint_auth_signing_alg_values_supported"]
    );
    assert_eq!(
        json!(["S256"]),
        document["code_challenge_methods_supported"]
    );
    assert_eq!(
        json!(["authorization_code", "client_credentials"]),
        document["grant_types_supported"]
    );
    assert_eq!(
        json!([
            "openid",
            "fhirUser",
            "profile",
            "email",
            "launch",
            "launch/patient",
            "launch/encounter",
            "offline_access",
            "online_access"
        ]),
        document["scopes_supported"]
    );
    smart.stop().await;
}

// NOTE: SMART App Launch 2.2.0, Conformance, Capabilities, the capabilities the
// server does not support stay unlisted and their requests are refused.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn what_the_document_leaves_out_the_server_refuses() {
    let smart = Smart::start().await;
    let (_, _, body) = smart.get("/.well-known/smart-configuration", None).await;
    let document: Value = serde_json::from_str(&body).expect("JSON");
    let listed = document["capabilities"].as_array().expect("capabilities");
    assert!(
        !listed.contains(&json!("smart-app-state")),
        "App State lives at the resource server"
    );
    let client = resolve(
        &ClientMetadata {
            client_id: String::from("app"),
            auth_method: AuthMethod::None,
            redirect_uris: vec![String::from(REDIRECT)],
            grant_types: vec![GrantType::AuthorizationCode],
            scopes: vec![
                String::from("launch/patient"),
                String::from("launch/encounter"),
            ],
            ..ClientMetadata::default()
        },
        Material::default(),
    )
    .expect("admitted");
    let roles = std::collections::BTreeMap::new();
    assert_eq!(
        vec!["launch/patient"],
        offer(
            "launch/patient launch/encounter",
            &client,
            &[],
            &roles,
            FhirUser::Present,
            None,
            Reach::Patient
        ),
        "at an openEHR server the picker puts a patient in context and no encounter"
    );
    assert_eq!(
        vec!["launch/encounter"],
        offer(
            "launch/encounter",
            &client,
            &[],
            &roles,
            FhirUser::Present,
            Some(&ferrosmart::launch::context::Context {
                encounter: Some(String::from("e-1")),
                ..ferrosmart::launch::context::Context::default()
            }),
            Reach::Nothing
        ),
        "an EHR launch's encounter is offered"
    );
    assert!(
        offer(
            "launch/encounter",
            &client,
            &[],
            &roles,
            FhirUser::Present,
            None,
            Reach::Encounter
        )
        .is_empty(),
        "the picker chooses an encounter only with a patient"
    );
    smart.stop().await;
}

// NOTE: SMART App Launch 2.2.0, Obtain authorization code, the endpoint SHALL
// support both GET and POST (`authorize-post`).
#[tokio::test]
async fn an_authorization_request_by_post_is_the_get_s_twin() {
    let smart = Smart::start().await;
    let path = authorize_path(&[]);
    let query = path.split_once('?').expect("a query").1.to_owned();
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    let borrowed: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let (status, headers, _) = smart.post("/authorize", &borrowed, None).await;
    assert_eq!(StatusCode::SEE_OTHER, status);
    let upstream = location(&headers);
    assert!(
        upstream.as_str().starts_with(&smart.provider.server.uri()),
        "the browser goes to the provider"
    );
    assert!(param(&upstream, "state").is_some() && param(&upstream, "nonce").is_some());
    smart.stop().await;
}

// NOTE: SMART App Launch 2.2.0, Scopes and Launch Context, Scopes for requesting
// FHIR Resources: v1 scopes are processed as v2 and returned as v1.
#[test]
fn a_v1_scope_is_offered_by_its_v2_form_and_granted_as_asked() {
    let client = resolve(
        &ClientMetadata {
            client_id: String::from("app"),
            auth_method: AuthMethod::None,
            redirect_uris: vec![String::from(REDIRECT)],
            grant_types: vec![GrantType::AuthorizationCode],
            scopes: vec![String::from("user/Observation.rs")],
            ..ClientMetadata::default()
        },
        Material::default(),
    )
    .expect("admitted");
    let roles = [(
        String::from("clinician"),
        vec![String::from("user/Observation.rs")],
    )]
    .into_iter()
    .collect();
    let held = vec![String::from("clinician")];
    assert_eq!(
        vec!["user/Observation.read"],
        offer(
            "user/Observation.read user/Observation.write user/Patient.read",
            &client,
            &held,
            &roles,
            FhirUser::Present,
            None,
            Reach::Nothing
        )
    );
}
