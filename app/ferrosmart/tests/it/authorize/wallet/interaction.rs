// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The EUDI Wallet login through the interaction API (`docs/architecture.md`
//! §13.34, #833): the `login` challenge lists the wallet, choosing it answers
//! the link that invokes the wallet on the same device, the challenge reports
//! the presentation's state, and the wallet's way back with its response
//! code is checked against the request cookie (OpenID4VP 1.0 §8.2, §14.2;
//! HAIP 1.0 §5.1). No cross-device flow is offered. The presentation checks
//! of #689 are those of the other cases. No specification governs the API:
//! our own design.

use ferrohealth_smart::client::assertion::AssertionKey;

use super::super::interaction::error_code;
use super::*;

/// Where the UI answers.
const UI: &str = "https://ui.example.org/consent";

/// FerroSMART over the wallet and a second provider, with an external UI
/// whose client signs with `key`, and the second provider kept alive.
struct Case {
    /// The wallet case.
    wallet: Wallet,
    /// The UI client's key.
    key: AssertionKey,
    /// The second provider.
    _staff: Provider,
    /// The key directory of the second provider's assertion and the UI's key.
    _dir: tempfile::TempDir,
}

impl Case {
    /// Starts the case.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    async fn start() -> Self {
        let staff = Provider::start().await;
        let dir = tempfile::tempdir().expect("a directory");
        let pem = std::fs::read(crate::support::ec_key(dir.path(), "ui.pem")).expect("the key");
        let key = AssertionKey::from_pem(
            &pem,
            Some(ferrohealth_smart::jws::algorithm::Algorithm::Es384),
            Some(String::from("ui-1")),
        )
        .expect("a client key");
        let set = crate::support::inline(&json!({ "keys": [key.public_jwk()] }));
        let assertion = crate::support::upstream_assertion(dir.path());
        let extra = format!(
            "[ferrosmart.interaction]\nurl = {UI:?}\nclient_id = \"ui\"\n\
             [[ferrosmart.upstream]]\nname = \"staff\"\nlabel = \"Hospital staff\"\n\
             [ferrosmart.upstream.oidc]\nissuer = {:?}\nclient_id = {UPSTREAM_CLIENT:?}\n\
             fhir_user_claim = \"fhir_user\"\n{assertion}{ASSURANCE}\
             [[client]]\nclient_id = \"ui\"\ntoken_endpoint_auth_method = \"private_key_jwt\"\n\
             jwks = {set}\nscope = [\"system/interaction\"]\n\
             grant_types = [\"client_credentials\"]\n",
            staff.server.uri()
        );
        let wallet = Wallet::start_at(
            |pki, dir| {
                format!(
                    "issuer_anchor_files = [{}]\n",
                    written(dir, "pid-root.pem", &pki.pid_root.pem)
                )
            },
            &extra,
        )
        .await;
        Self {
            wallet,
            key,
            _staff: staff,
            _dir: dir,
        }
    }

    /// Returns the UI client's access token for FerroSMART itself.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    async fn token(&self) -> String {
        let now = jiff::Timestamp::now().as_second();
        let mut jti = [0_u8; 16];
        aws_lc_rs::rand::fill(&mut jti).expect("random");
        let claims = json!({
            "iss": "ui", "sub": "ui", "aud": format!("{ISSUER}/token"), "exp": now + 120,
            "jti": ferrosmart::authorize::sha256(&format!("{jti:?}")),
        });
        let assertion = self.key.sign("JWT", &claims).expect("signs");
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", "system/interaction"),
            ("resource", ISSUER),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", assertion.as_str()),
        ];
        let (status, _, body) = self.wallet.smart.post("/token", &form, None).await;
        assert_eq!(StatusCode::OK, status, "{body}");
        let body: Value = serde_json::from_str(&body).expect("JSON");
        body.get("access_token")
            .and_then(Value::as_str)
            .expect("a token")
            .to_owned()
    }

    /// Calls the interaction API at `path` with `token`, posting `body` when
    /// it names one.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    async fn api(&self, path: &str, token: &str, body: Option<&Value>) -> (StatusCode, Value) {
        let request = match body {
            Some(body) => Request::post(path)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(body.to_string())),
            None => Request::get(path)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty()),
        }
        .expect("a request");
        let (status, _, text) = self.wallet.smart.send(request).await;
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    /// Runs a request to the UI's `login` challenge and returns the cookie
    /// and the challenge.
    async fn to_login(&self) -> (String, String) {
        let path = authorize_path(&[("scope", SCOPE), ("aud", &self.wallet.base())]);
        let (status, headers, page) = self.wallet.smart.get(&path, None).await;
        assert_eq!(StatusCode::SEE_OTHER, status, "{page}");
        assert_eq!("/login", location(&headers).path(), "two providers");
        let cookie = set_cookie(&headers);
        let (status, headers, page) = self.wallet.smart.get("/login", Some(&cookie)).await;
        assert_eq!(StatusCode::SEE_OTHER, status, "never the page: {page}");
        let ui = location(&headers);
        assert!(ui.as_str().starts_with(UI), "{ui}");
        (cookie, param(&ui, "challenge").expect("a challenge"))
    }

    /// Fetches the request object the wallet `link` names, as the wallet
    /// does.
    async fn fetched(&self, cookie: &str, link: &str) -> Begun {
        let invocation = Url::parse(link).expect("the wallet link");
        let request_uri =
            Url::parse(&param(&invocation, "request_uri").expect("a request_uri")).expect("a URL");
        let (status, _, token) = self.wallet.smart.get(request_uri.path(), None).await;
        assert_eq!(StatusCode::OK, status, "{token}");
        let (header, object) = read_jws(&token);
        Begun {
            cookie: cookie.to_owned(),
            invocation,
            header,
            object,
        }
    }
}

/// Returns the challenge route of `challenge` with `suffix`.
fn route(challenge: &str, suffix: &str) -> String {
    format!("/interaction/challenges/{challenge}{suffix}")
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_ui_starts_the_wallet_on_the_same_device_and_the_cookie_ends_it() {
    let case = Case::start().await;
    let ui = case.token().await;
    let (cookie, challenge) = case.to_login().await;
    let (status, shown) = case.api(&route(&challenge, ""), &ui, None).await;
    assert_eq!(StatusCode::OK, status, "{shown}");
    let wallet = shown["upstreams"]
        .as_array()
        .expect("the providers")
        .iter()
        .find(|upstream| upstream["name"] == json!("wallet"))
        .cloned()
        .expect("the wallet is listed");
    assert_eq!(json!("openid4vp"), wallet["protocol"]);
    assert_eq!(Value::Null, shown["presentation"]);

    let (status, chosen) = case
        .api(
            &route(&challenge, "/login"),
            &ui,
            Some(&json!({ "upstream": "wallet" })),
        )
        .await;
    assert_eq!(StatusCode::OK, status, "{chosen}");
    assert!(
        chosen.get("redirect_to").is_none(),
        "the wallet link instead: {chosen}"
    );
    assert!(
        chosen.get("qr").is_none(),
        "no cross-device payload: {chosen}"
    );
    let link = chosen["wallet"]["link"]
        .as_str()
        .expect("the wallet link")
        .to_owned();
    assert!(link.starts_with("eu-eaap:"), "{link}");
    let page = chosen["wallet"]["page"].as_str().expect("the page");
    assert!(page.ends_with("/wallet"), "{page}");
    let (status, _) = case
        .api(
            &route(&challenge, "/login"),
            &ui,
            Some(&json!({ "upstream": "staff" })),
        )
        .await;
    assert_eq!(
        StatusCode::BAD_REQUEST,
        status,
        "a provider is chosen already"
    );

    let (_, shown) = case.api(&route(&challenge, ""), &ui, None).await;
    assert_eq!(json!("waiting"), shown["presentation"]["state"]);
    assert_eq!(json!(link), shown["presentation"]["link"]);
    assert_eq!(json!(page), shown["presentation"]["page"]);
    assert!(
        shown["presentation"]["claims"]
            .as_array()
            .is_some_and(|claims| claims.contains(&json!("family_name"))),
        "the claims asked for: {shown}"
    );

    let begun = case.fetched(&cookie, &link).await;
    let presentation = case.wallet.presentation(&Credential::pid(), &begun);
    let (status, body) = case.wallet.answer(&begun, &presentation).await;
    assert_eq!(StatusCode::OK, status, "{body}");
    let (_, shown) = case.api(&route(&challenge, ""), &ui, None).await;
    assert_eq!(json!("presented"), shown["presentation"]["state"]);

    let (status, headers, page) = case.wallet.come_back(&body, Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{page}");
    assert_eq!("/consent", location(&headers).path(), "logged in");
    let (status, headers, _) = case.wallet.come_back(&body, Some(&cookie)).await;
    // NOTE: #828, the lapsed answer of a live request is an error challenge for the UI.
    assert_eq!(
        StatusCode::SEE_OTHER,
        status,
        "a response code is used once"
    );
    let again = location(&headers);
    assert!(
        again.as_str().starts_with(UI),
        "never a second login: {again}"
    );
    let error = param(&again, "challenge").expect("an error challenge");
    let (_, shown) = case.api(&route(&error, ""), &ui, None).await;
    assert_eq!(json!("lapsed"), shown["error"]);
    case.wallet.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_presentation_brought_back_in_another_browser_is_refused() {
    let case = Case::start().await;
    let ui = case.token().await;
    let (cookie, challenge) = case.to_login().await;
    let (_, chosen) = case
        .api(
            &route(&challenge, "/login"),
            &ui,
            Some(&json!({ "upstream": "wallet" })),
        )
        .await;
    let link = chosen["wallet"]["link"]
        .as_str()
        .expect("the wallet link")
        .to_owned();
    let begun = case.fetched(&cookie, &link).await;
    let presentation = case.wallet.presentation(&Credential::pid(), &begun);
    let (_, body) = case.wallet.answer(&begun, &presentation).await;
    let (status, headers, _) = case.wallet.come_back(&body, None).await;
    assert_eq!(
        "other_browser",
        error_code(status, &headers),
        "no request cookie"
    );
    let (status, headers, _) = case
        .wallet
        .come_back(&body, Some("synthetic-other-request"))
        .await;
    assert_eq!(
        "lapsed",
        error_code(status, &headers),
        "the answer was taken, never a login in another browser"
    );
    case.wallet.stop().await;
}
