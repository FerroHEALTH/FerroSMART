// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The EUDI Wallet sign-in of a `login` challenge (`docs/architecture.md`
//! 13.34, The EUDI Wallet): choosing the wallet goes back to the challenge,
//! which then draws the presentation it waits for.

use std::collections::BTreeMap;

use laravel::testing::MakesHttpRequests as _;

use crate::support::{CHALLENGE, Console, login};

/// The `login` challenge once the wallet was chosen, its presentation in
/// `state`.
fn chosen(state: &str) -> serde_json::Value {
    let mut document = login(None);
    document["presentation"] = serde_json::json!({
        "upstream": "wallet",
        "state": state,
        "link": "eu-eaap://?client_id=x509_hash%3Asynthetic&request_uri=https%3A%2F%2Fsmart.example.org%2Fwallet%2Frequest%2Fsynthetic",
        "page": "https://smart.example.org/wallet",
        "claims": ["family_name", "given_name"],
    });
    document
}

#[tokio::test]
async fn a_waiting_presentation_draws_the_wallet_page() {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, chosen("waiting")).await;
    let page = console
        .app
        .get(format!("/interaction?challenge={CHALLENGE}"))
        .await;
    page.assert_inertia()
        .component("Auth/Wallet")
        .equals("wallet.label", "EUDI Wallet")
        .equals("wallet.state", "waiting")
        .equals("wallet.page", "https://smart.example.org/wallet")
        .equals("wallet.claims.0", "family_name")
        .equals("wallet.expiresAt", 1_900_000_000)
        .equals("wallet.app.name", "Ward Board");
}

#[tokio::test]
async fn a_presented_presentation_draws_the_wallet_page_presented() {
    let console = Console::start().await.expect("the console starts");
    console.challenge(200, chosen("presented")).await;
    let page = console
        .app
        .get(format!("/interaction?challenge={CHALLENGE}"))
        .await;
    page.assert_inertia()
        .component("Auth/Wallet")
        .equals("wallet.state", "presented");
}

#[tokio::test]
async fn choosing_the_wallet_goes_back_to_the_challenge() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision(
            "login",
            200,
            serde_json::json!({
                "wallet": {
                    "link": "eu-eaap://?request_uri=https%3A%2F%2Fsmart.example.org%2Fwallet%2Frequest%2Fsynthetic",
                    "page": "https://smart.example.org/wallet",
                },
            }),
        )
        .await;
    let answer = console
        .app
        .post("/interaction/login")
        .header("sec-fetch-site", "same-origin")
        .form(BTreeMap::from([
            ("challenge", CHALLENGE),
            ("upstream", "wallet"),
        ]))
        .await;
    answer.assert_redirect_to(format!("/interaction?challenge={CHALLENGE}"));
}

#[tokio::test]
async fn an_answer_that_is_neither_a_redirect_nor_a_wallet_draws_the_unavailable_page() {
    let console = Console::start().await.expect("the console starts");
    console
        .decision("login", 200, serde_json::json!({ "next": "somewhere" }))
        .await;
    let answer = console
        .app
        .post("/interaction/login")
        .header("sec-fetch-site", "same-origin")
        .form(BTreeMap::from([
            ("challenge", CHALLENGE),
            ("upstream", "wallet"),
        ]))
        .await;
    answer.assert_inertia().component("Auth/Unavailable");
}
