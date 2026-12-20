// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! An operator signs in for FerroSMART's own issuer, the admin API's
//! audience, and calls the admin API with their own token
//! (`docs/architecture.md` §13.27; no specification governs the admin API:
//! our own design).

use super::*;

/// Starts a server whose app may hold `user/admin`, which the role
/// `clinician` grants.
async fn operator_server() -> Smart {
    Smart::start_with(
        "[\"authorization_code\"]",
        "[\"openid\", \"user/admin\"]",
        "[\"user/admin\"]",
    )
    .await
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_operator_signs_in_for_the_issuer_and_reaches_the_admin_api() {
    let smart = operator_server().await;
    let (cookie, challenge) = smart
        .to_challenge(&[("scope", "openid user/admin"), ("aud", ISSUER)])
        .await;
    let back = smart
        .accept((&cookie, &challenge), &json!({ "scope": "user/admin" }))
        .await;
    assert!(back.as_str().starts_with(REDIRECT), "{back}");
    let body = smart.redeem(&back).await;
    let token = body["access_token"].as_str().expect("a token");
    let claims: Value = jsonwebtoken::dangerous::insecure_decode_claims(token).expect("claims");
    assert_eq!(json!(ISSUER), claims["aud"], "the issuer is the audience");
    assert_eq!(json!("openid user/admin"), body["scope"]);

    let request = Request::get("/admin/clients")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .expect("a request");
    let (status, _, answer) = smart.send(request).await;
    assert_eq!(StatusCode::OK, status, "{answer}");
    smart.stop().await;
}

#[tokio::test]
async fn the_issuer_is_named_with_or_without_its_closing_slash() {
    let smart = operator_server().await;
    for aud in [ISSUER.to_owned(), format!("{ISSUER}/")] {
        let (_, headers, _) = smart
            .get(
                &authorize_path(&[("scope", "openid user/admin"), ("aud", &aud)]),
                None,
            )
            .await;
        let upstream = location(&headers);
        assert!(
            param(&upstream, "error").is_none() && param(&upstream, "nonce").is_some(),
            "{aud}: on to the login: {upstream}"
        );
    }
    smart.stop().await;
}

#[tokio::test]
async fn another_server_of_the_issuer_s_host_is_no_audience() {
    let smart = operator_server().await;
    let (_, headers, _) = smart
        .get(
            &authorize_path(&[
                ("scope", "openid user/admin"),
                ("aud", &format!("{ISSUER}/other")),
            ]),
            None,
        )
        .await;
    assert_eq!(
        Some(String::from("invalid_request")),
        param(&location(&headers), "error")
    );
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_operator_s_refresh_keeps_the_issuer_as_the_audience() {
    let smart = Smart::serving(Over {
        grants: "[\"authorization_code\", \"refresh_token\"]",
        ceiling: "[\"openid\", \"user/admin\", \"offline_access\"]",
        role: "[\"user/admin\"]",
        ..Over::default()
    })
    .await;
    let (cookie, challenge) = smart
        .to_challenge(&[
            ("scope", "openid user/admin offline_access"),
            ("aud", ISSUER),
        ])
        .await;
    let back = smart
        .accept((&cookie, &challenge), &json!({ "scope": "user/admin" }))
        .await;
    let body = smart.redeem(&back).await;
    let refresh_token = body["refresh_token"].as_str().expect("a refresh token");
    let (status, refreshed) = refresh(&smart, refresh_token).await;
    assert_eq!(StatusCode::OK, status, "{refreshed}");
    let claims: Value = jsonwebtoken::dangerous::insecure_decode_claims(
        refreshed["access_token"].as_str().expect("a token"),
    )
    .expect("claims");
    assert_eq!(json!(ISSUER), claims["aud"], "the refresh keeps the issuer");
    smart.stop().await;
}
