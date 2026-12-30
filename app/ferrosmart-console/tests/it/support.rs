// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A console over a `wiremock` FerroSMART whose token endpoint answers the
//! console's client, with a key generated when the case runs.

use std::collections::BTreeMap;
use std::error::Error;

use ferrohealth_session::clock::Clock;
use laravel::Application;
use laravel::testing::TestResponse;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// The synthetic access token FerroSMART issues the console's client.
pub(crate) const ACCESS: &str = "synthetic-console-access-token";

/// The page that lists every refusal of FerroSMART's admin API.
const REFUSALS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../website/book/src/configure/admin-api.md"
));

/// Whether FerroSMART's admin API answers `status` with the code `error`,
/// as its list of refusals says.
pub(crate) fn listed(status: u16, error: &str) -> bool {
    REFUSALS.contains(&format!("| `{status}` | `{error}` |"))
}

/// The refusal `status` of FerroSMART's admin API with the code `error`, as
/// the server writes it.
///
/// # Panics
/// Panics for a pair the server does not answer.
pub(crate) fn refusal(status: u16, error: &str) -> ResponseTemplate {
    assert!(
        listed(status, error),
        "FerroSMART answers no {status} {error}"
    );
    ResponseTemplate::new(status)
        .set_body_json(serde_json::json!({ "error": error }))
        .insert_header("cache-control", "no-store")
}

#[test]
fn an_invented_refusal_is_not_listed() {
    assert!(listed(403, "insufficient_scope"));
    assert!(listed(409, "launch_uri_taken"));
    assert!(!listed(403, "forbidden"));
    assert!(!listed(400, "launch_uri_taken"));
}

/// A challenge of the shape FerroSMART draws, invented for the tests.
pub(crate) const CHALLENGE: &str = "synthetic-challenge-0123456789abcdefghijklmnop";

/// A console over a `wiremock` FerroSMART.
pub(crate) struct Console {
    /// The app.
    pub(crate) app: Application,
    /// FerroSMART.
    pub(crate) smart: MockServer,
    /// The directory holding the client's key, kept while the case runs.
    _keys: tempfile::TempDir,
}

impl Console {
    /// A console whose FerroSMART is fresh, its token endpoint mounted.
    pub(crate) async fn start() -> Result<Self, Box<dyn Error>> {
        let smart = MockServer::start().await;
        let issuer = smart.uri();
        Self::over(smart, issuer, "").await
    }

    /// A console whose FerroSMART answers nothing: a loopback port bound
    /// and released again.
    pub(crate) async fn unreachable() -> Result<Self, Box<dyn Error>> {
        let released = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        Self::over(MockServer::start().await, format!("http://{released}"), "").await
    }

    /// A console over `smart`, reached at `issuer`, its file closing with
    /// `tail`; `{key}` in `tail` names the client's key file.
    pub(crate) async fn over(
        smart: MockServer,
        issuer: String,
        tail: &str,
    ) -> Result<Self, Box<dyn Error>> {
        crate::served::guard(&smart).await?;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": ACCESS,
                "token_type": "Bearer",
                "expires_in": 300,
                "scope": "system/interaction",
            })))
            .mount(&smart)
            .await;
        let keys = tempfile::tempdir()?;
        let key = keys.path().join("console.pem");
        std::fs::write(&key, rcgen::KeyPair::generate()?.serialize_pem())?;
        let file = format!(
            "[site]\norganisation = \"Example Hospital\"\n\
             [ferrosmart]\nissuer = \"{issuer}\"\n\
             [ferrosmart.oauth]\ntoken_endpoint = \"{token}/token\"\nclient_id = \"console\"\n\
             client_auth = \"private_key_jwt\"\nprivate_key_file = \"{key}\"\n\
             scope = \"system/interaction\"\n{tail}",
            token = smart.uri(),
            key = key.display(),
            tail = tail.replace("{key}", &key.display().to_string()),
        );
        let settings =
            app::config::Config::from_sources(Some(&file), &BTreeMap::new())?.resolve()?;
        let interaction = app::interaction::Interaction::new(
            settings.issuer.clone(),
            settings.credentials.clone(),
            settings.timeout,
        )?;
        let admin = app::admin::Admin::new(settings.issuer.clone(), settings.timeout)?;
        let sign_in = app::sign_in::sign_in(&settings, Clock::system()).await?;
        let services = app::console::Services {
            interaction,
            admin,
            sign_in,
        };
        let app =
            app::testing::configure(settings.server, settings.site, &settings.issuer, services)
                .create();
        Ok(Self {
            app,
            smart,
            _keys: keys,
        })
    }

    /// Answers `GET /interaction/challenges/{CHALLENGE}` with `status` and
    /// `body`.
    pub(crate) async fn challenge(&self, status: u16, body: serde_json::Value) {
        Mock::given(method("GET"))
            .and(path(format!("/interaction/challenges/{CHALLENGE}")))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(&self.smart)
            .await;
    }

    /// Answers `POST /interaction/challenges/{CHALLENGE}/{tail}` with
    /// `status` and `body`.
    pub(crate) async fn decision(&self, tail: &str, status: u16, body: serde_json::Value) {
        Mock::given(method("POST"))
            .and(path(format!("/interaction/challenges/{CHALLENGE}/{tail}")))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(&self.smart)
            .await;
    }
}

/// An invented app's display metadata.
pub(crate) fn app() -> serde_json::Value {
    serde_json::json!({
        "client_id": "ward-board",
        "client_name": "Ward Board",
        "client_uri": null,
        "logo_uri": null,
        "policy_uri": null,
        "tos_uri": null,
        "registered_by": "admin",
    })
}

/// A `login` challenge offering a provider and the wallet.
pub(crate) fn login(ui_locales: Option<&str>) -> serde_json::Value {
    serde_json::json!({
        "kind": "login",
        "client": app(),
        "upstreams": [
            { "name": "hospital", "label": "Hospital account", "protocol": "oidc" },
            { "name": "wallet", "label": "EUDI Wallet", "protocol": "openid4vp" },
        ],
        "login_hint": null,
        "ui_locales": ui_locales,
        "expires_at": 1_900_000_000,
        "presentation": null,
    })
}

/// Everything `response` carries: its status, every header and its body.
pub(crate) fn carried(response: &TestResponse) -> String {
    let headers: Vec<String> = response
        .headers()
        .iter()
        .map(|(name, value)| format!("{name}: {}", String::from_utf8_lossy(value.as_bytes())))
        .collect();
    format!(
        "{}\n{}\n{}",
        response.status(),
        headers.join("\n"),
        response.text()
    )
}

/// A `consent` challenge offering two resource scopes and the fixed ones,
/// the app's logo at `logo`.
pub(crate) fn consent(logo: Option<&str>) -> serde_json::Value {
    let mut client = app();
    client["logo_uri"] = serde_json::json!(logo);
    client["policy_uri"] = serde_json::json!("https://wardboard.example/privacy");
    serde_json::json!({
        "kind": "consent",
        "consent": true,
        "client": client,
        "person": { "name": "Sam Example" },
        "aud": "https://fhir.example.org/r4",
        "locale": "nl",
        "scopes": [
            { "scope": "openid", "fixed": true, "words": "Uw naam", "operations": [] },
            { "scope": "online_access", "fixed": true, "words": "Zolang u bent ingelogd", "operations": [] },
            { "scope": "patient/Observation.rs", "fixed": false, "words": "Patiënt · Metingen", "operations": ["lezen", "zoeken"] },
            { "scope": "patient/Condition.rs", "fixed": false, "words": "Patiënt · Problemen", "operations": ["lezen", "zoeken"] },
        ],
        "remembered": false,
        "remembered_scopes": [],
        "remember_allowed": true,
        "fhir_user_unknown": false,
        "own_record_merged": false,
        "representative": false,
        "prompt": [],
        "consent_text": "Synthetic consent text.",
        "expires_at": 1_900_000_000,
        "needs": [],
        "patient": null,
        "purpose": null,
        "purposes": [],
        "patients": null,
        "search_by": [],
    })
}
