// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! Each kind of challenge draws its page (`docs/architecture.md` 13.34),
//! and each failure of the read draws the page that says so.

use laravel::testing::MakesHttpRequests as _;

use crate::support::{CHALLENGE, Console, app, login};

fn at() -> String {
    format!("/interaction?challenge={CHALLENGE}")
}

#[tokio::test]
async fn a_login_challenge_draws_the_chooser_with_each_provider() {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, login(None)).await;
    let page = console.app.get(at()).await;
    page.assert_ok();
    page.assert_inertia()
        .component("Auth/SignIn")
        .equals("signIn.challenge", CHALLENGE)
        .equals("signIn.app.name", "Ward Board")
        .equals("signIn.app.registeredByAdmin", true)
        .equals("signIn.ways.0.name", "hospital")
        .equals("signIn.ways.0.wallet", false)
        .equals("signIn.ways.1.wallet", true)
        .equals("site.organisation", "Example Hospital");
}

#[tokio::test]
async fn the_requests_ui_locales_picks_the_language() {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, login(Some("fr nl"))).await;
    let page = console.app.get(at()).await;
    page.assert_inertia()
        .component("Auth/SignIn")
        .equals("locale", "nl");
}

#[tokio::test]
async fn a_logout_challenge_draws_the_confirmation() {
    let console = Console::start().await.expect("the console starts");
    console
        .challenge(
            200,
            serde_json::json!({
                "kind": "logout",
                "client_id": "ward-board",
                "deployment": "Example Hospital",
                "person_known": true,
                "returns_to_app": true,
                "apps": [
                    { "client_id": "medication-review", "client_name": "Medication Review", "stops": false },
                    { "client_id": "ward-board", "client_name": "Ward Board", "stops": true },
                ],
                "expires_at": 1_900_000_000,
            }),
        )
        .await;
    let page = console.app.get(at()).await;
    page.assert_ok();
    page.assert_inertia()
        .component("Auth/LogoutConfirm")
        .equals("confirm.deployment", "Example Hospital")
        .equals("confirm.appAsked", true)
        .equals("confirm.returnsToApp", true)
        .equals("confirm.askedBy", "Ward Board")
        .equals("confirm.apps.0.name", "Medication Review")
        .equals("confirm.apps.0.stops", false)
        .equals("confirm.apps.1.name", "Ward Board")
        .equals("confirm.apps.1.stops", true);
}

#[tokio::test]
async fn a_logout_of_an_unknown_person_names_no_app() {
    let console = Console::start().await.expect("the console starts");
    console
        .challenge(
            200,
            serde_json::json!({
                "kind": "logout",
                "client_id": "ward-board",
                "deployment": "Example Hospital",
                "person_known": false,
                "returns_to_app": false,
                "apps": [],
                "expires_at": 1_900_000_000,
            }),
        )
        .await;
    let page = console.app.get(at()).await;
    page.assert_ok();
    page.assert_inertia()
        .component("Auth/LogoutConfirm")
        .equals("confirm.appAsked", true)
        .equals("confirm.askedBy", serde_json::Value::Null)
        .equals("confirm.apps", serde_json::json!([]));
}

#[tokio::test]
async fn an_error_challenge_draws_the_refusal_with_the_roles_and_the_way_back() {
    let console = Console::start().await.expect("the console starts");
    console
        .challenge(
            200,
            serde_json::json!({
                "kind": "error",
                "error": "no_scope",
                "client": app(),
                "roles": ["ward-nurse", "clinician"],
                "redirect_to": "https://ward.example.org/cb?error=access_denied",
                "expires_at": 1_900_000_000,
            }),
        )
        .await;
    let page = console.app.get(at()).await;
    page.assert_ok();
    page.assert_inertia()
        .component("Auth/Refused")
        .equals("refused.fault", "no_scope")
        .equals("refused.roles.1", "clinician")
        .equals(
            "refused.back",
            "https://ward.example.org/cb?error=access_denied",
        );
}

#[tokio::test]
async fn an_unknown_expired_or_used_challenge_draws_the_ended_page() {
    let console = Console::start().await.expect("the console starts");
    console
        .challenge(404, serde_json::json!({ "error": "not_found" }))
        .await;
    console
        .app
        .get(at())
        .await
        .assert_inertia()
        .component("Auth/Ended");
}

#[tokio::test]
async fn a_malformed_or_missing_challenge_draws_the_ended_page_without_a_call() {
    let console = Console::start().await.expect("the console starts");
    for query in [
        "/interaction",
        "/interaction?challenge=short",
        "/interaction?challenge=a%2F..%2Fadmin%2Fclients0000",
    ] {
        console
            .app
            .get(query)
            .await
            .assert_inertia()
            .component("Auth/Ended");
    }
    let reads = console
        .smart
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|request| request.url.path().starts_with("/interaction"))
        .count();
    assert_eq!(reads, 0, "no challenge was read");
}

#[tokio::test]
async fn a_failing_ferrosmart_draws_the_unavailable_page() {
    let console = Console::start().await.expect("the console starts");
    console
        .challenge(500, serde_json::json!({ "error": "server_error" }))
        .await;
    console
        .app
        .get(at())
        .await
        .assert_inertia()
        .component("Auth/Unavailable")
        .equals("reason", "unreachable");
}

#[tokio::test]
async fn an_unreachable_ferrosmart_draws_the_unavailable_page() {
    let console = Console::unreachable().await.expect("the console starts");
    console
        .app
        .get(at())
        .await
        .assert_inertia()
        .component("Auth/Unavailable");
}

#[tokio::test]
async fn the_signed_out_stayed_and_fault_pages_need_no_challenge() {
    let console = Console::start().await.expect("the console starts");
    console
        .app
        .get("/signed-out")
        .await
        .assert_inertia()
        .component("Auth/SignedOut");
    console
        .app
        .get("/stayed")
        .await
        .assert_inertia()
        .component("Auth/Stayed");
    console
        .app
        .get("/error?code=unknown_client")
        .await
        .assert_inertia()
        .component("Auth/Fault")
        .equals("fault", "unknown_client");
    console
        .app
        .get("/error?code=lapsed")
        .await
        .assert_inertia()
        .component("Auth/Ended");
    console
        .app
        .get("/error?code=no-such-code")
        .await
        .assert_inertia()
        .component("Auth/Fault")
        .equals("fault", "server_error");
}
