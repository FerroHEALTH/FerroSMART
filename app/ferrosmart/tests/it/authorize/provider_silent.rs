// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! Lasting access that rests on a role while the identity provider gives no
//! answer (`docs/architecture.md` §13.6 item 15): it stands for
//! `role_access_lifetime` from when the roles were last confirmed, each time is
//! recorded, and any answer the provider does give counts at once.

use super::roles_again::{
    GRANTED, UPSTREAM, access_of, answers, asked_with, ends, holds_now, launched, launched_at,
    made_long_ago, renewed_as, slowly, token_of,
};
use super::*;

/// The roles the person of these cases logs in with.
const BOTH: [&str; 2] = ["clinician", "pharmacist"];

/// The provider's refresh tokens after the login's.
const SECOND: &str = "synthetic-upstream-refresh-2";
const THIRD: &str = "synthetic-upstream-refresh-3";
const FOURTH: &str = "synthetic-upstream-refresh-4";

/// Returns how many records of `smart` say that access stood on silence.
async fn unanswered(smart: &Smart) -> usize {
    let happened = events(&records(&smart.store).await);
    happened
        .iter()
        .filter(|event| *event == "refresh-unanswered")
        .count()
}

/// Refreshes with the token of `body`, which stands on silence with
/// everything it had, and returns the answer.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn stands(smart: &Smart, body: &Value) -> Value {
    let before = unanswered(smart).await;
    let (status, renewed) = refresh(smart, token_of(body)).await;
    assert_eq!(StatusCode::OK, status, "{renewed}");
    let scope = renewed.get("scope");
    assert_eq!(Some(&json!(GRANTED)), scope, "every scope stands");
    let claims = access_of(&renewed);
    let roles = claims.get("roles");
    assert_eq!(Some(&json!(BOTH)), roles, "every role stands");
    assert_eq!(before + 1, unanswered(smart).await, "each time is recorded");
    renewed
}

/// Returns the answer of a provider at which the login is over.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
fn over() -> ResponseTemplate {
    // NOTE: RFC 6749 §5.2, invalid_grant: the refresh token is invalid, expired or revoked.
    ResponseTemplate::new(400).set_body_json(json!({ "error": "invalid_grant" }))
}

#[tokio::test]
async fn access_stands_on_silence_until_the_provider_is_back_and_says_no() {
    let (smart, body) = launched(Some(UPSTREAM), &BOTH).await;
    answers(&smart, UPSTREAM, ResponseTemplate::new(503)).await;
    let renewed = stands(&smart, &body).await;
    let told = records(&smart.store).await;
    let record = told
        .iter()
        .find(|record| record.to_string().contains("refresh-unanswered"));
    let record = record.expect("the record").to_string();
    assert!(
        record.contains("\"idp\""),
        "it names the provider: {record}"
    );
    answers(&smart, UPSTREAM, ResponseTemplate::new(502)).await;
    let renewed = stands(&smart, &renewed).await;
    answers(&smart, UPSTREAM, over()).await;
    ends(&smart, &renewed).await;
    smart.stop().await;
}

#[tokio::test]
async fn a_role_lost_during_the_silence_goes_with_the_first_answer() {
    let (smart, body) = launched(Some(UPSTREAM), &BOTH).await;
    answers(&smart, UPSTREAM, ResponseTemplate::new(503)).await;
    let renewed = stands(&smart, &body).await;
    holds_now(&smart, UPSTREAM, &["clinician"], SECOND).await;
    let (status, less) = refresh(&smart, token_of(&renewed)).await;
    assert_eq!(StatusCode::OK, status, "{less}");
    assert_eq!(json!(["clinician"]), access_of(&less)["roles"]);
    assert_eq!(1, unanswered(&smart).await, "an answer is no silence");
    smart.stop().await;
}

#[tokio::test]
async fn silence_ends_the_access_once_its_time_is_over() {
    let (smart, body) = launched(Some(UPSTREAM), &BOTH).await;
    answers(&smart, UPSTREAM, ResponseTemplate::new(503)).await;
    let renewed = stands(&smart, &body).await;
    made_long_ago(&smart).await;
    answers(&smart, UPSTREAM, ResponseTemplate::new(503)).await;
    ends(&smart, &renewed).await;
    assert_eq!(1, unanswered(&smart).await, "nothing stood on it");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_answer_that_cannot_be_trusted_ends_the_access() {
    let stranger = Provider::start().await;
    for forged in [false, true] {
        let (smart, body) = launched(Some(UPSTREAM), &BOTH).await;
        let answer = if forged {
            let person = json!({
                "iss": smart.provider.server.uri(), "sub": "synthetic-person", "roles": BOTH
            });
            ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "synthetic-upstream-token", "token_type": "Bearer",
                "id_token": stranger.id_token(&person), "refresh_token": SECOND
            }))
        } else {
            ResponseTemplate::new(200).set_body_string("no token response")
        };
        answers(&smart, UPSTREAM, answer).await;
        ends(&smart, &body).await;
        assert_eq!(0, unanswered(&smart).await, "forged: {forged}");
        smart.stop().await;
    }
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_silent_userinfo_endpoint_never_hides_a_role_the_id_token_leaves_out() {
    let provider = Provider::start_naming(&json!({ "userinfo_endpoint": "/userinfo" })).await;
    let person = ResponseTemplate::new(200).set_body_json(json!({ "sub": "synthetic-person" }));
    for (answer, times) in [
        (person.clone(), 1),
        (ResponseTemplate::new(503), 2),
        (person, 9),
    ] {
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/userinfo"))
            .respond_with(answer)
            .up_to_n_times(times)
            .mount(&provider.server)
            .await;
    }
    let (smart, body) = launched_at(provider, Some(UPSTREAM), &BOTH).await;
    let unsaid = json!({ "sub": "synthetic-person" });
    answers(&smart, UPSTREAM, renewed_as(&smart, &unsaid, SECOND)).await;
    let renewed = stands(&smart, &body).await;

    holds_now(&smart, SECOND, &["clinician"], THIRD).await;
    let (status, failed) = refresh(&smart, token_of(&renewed)).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{failed}");
    assert_eq!(json!("server_error"), failed["error"]);
    assert_eq!(1, unanswered(&smart).await, "half an answer is no silence");

    holds_now(&smart, THIRD, &["clinician"], FOURTH).await;
    let (status, less) = refresh(&smart, token_of(&renewed)).await;
    assert_eq!(StatusCode::OK, status, "{less}");
    assert_eq!(json!(["clinician"]), access_of(&less)["roles"]);
    smart.stop().await;
}

/// Gives `smart` one turn to ask its provider: a quarter of four connections.
async fn with_one_turn(mut smart: Smart) -> Smart {
    let mut settings = smart.settings.clone();
    settings.max_connections = 4;
    let providers = crate::support::providers(&settings).await;
    let lane = audit(&settings);
    let state = AppState::new(settings, smart.store.clone(), lane).with_login(providers);
    smart.app = router(Arc::new(state));
    smart
}

// The provider holds its answer back past the ten seconds FerroSMART waits, so this case
// takes that long.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_provider_that_never_answers_is_asked_once_and_stops_no_sign_in() {
    let (smart, body) = launched(Some(UPSTREAM), &BOTH).await;
    let smart = with_one_turn(smart).await;
    let both = json!({ "scope": "user/Observation.rs user/Patient.rs" });
    let person = ("another-person", PERSON);
    let (cookie, back) = smart
        .login_holding(&[("scope", GRANTED)], &BOTH, person)
        .await;
    let challenge = smart.challenged(&cookie, &back).await;
    let back = smart.accept((&cookie, &challenge), &both).await;
    let other = smart.redeem(&back).await;

    let never = over().set_delay(std::time::Duration::from_secs(60));
    answers(&smart, UPSTREAM, never).await;
    let beside = async {
        asked_with(&smart, UPSTREAM).await;
        let (_, back) = smart.login(&[]).await;
        assert_eq!("/consent", back.path(), "a sign-in goes on: {back}");
        refresh(&smart, token_of(&other)).await
    };
    let (asked, waited) = tokio::join!(refresh(&smart, token_of(&body)), beside);
    for (status, answer) in [asked, waited] {
        assert_eq!(StatusCode::OK, status, "{answer}");
        assert_eq!(json!(GRANTED), answer["scope"]);
    }
    assert_eq!(2, unanswered(&smart).await, "one asked and one that waited");
    smart.stop().await;
}

/// Makes the client `app` a confidential one with a secret.
async fn confidential(smart: &Smart) {
    use sqlx::Connection as _;
    let url = secrecy::ExposeSecret::expose_secret(&smart.database.url);
    let mut connection = sqlx::PgConnection::connect(url).await.expect("connects");
    let hash = ferrosmart::clients::hash_secret("synthetic-secret").expect("hashed");
    let changed = sqlx::query(
        "UPDATE client SET token_endpoint_auth_method = 'client_secret_post', secret_hash = $1 \
         WHERE client_id = 'app'",
    )
    .bind(ferrosmart::clients::SecretHash::from(hash).phc())
    .execute(&mut connection)
    .await
    .expect("runs");
    assert_eq!(1, changed.rows_affected(), "the client is there");
}

/// Refreshes with `token` as the confidential client `app`, with a `DPoP`
/// proof of a fresh key.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn kept(smart: &Smart, token: &str) -> (StatusCode, Value) {
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", token),
        ("client_id", "app"),
        ("client_secret", "synthetic-secret"),
    ];
    let proof = dpop_binding::proof(&dpop_binding::dpop_key(), "/token");
    dpop_binding::post_proved(smart, "/token", &form, Some(&proof)).await
}

// NOTE: FAPI 2.0 Security Profile §5.3.2.1: this client keeps its refresh token, so two
// refreshes at once both ask, the second with what the provider gave the first.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_kept_token_refreshed_twice_at_once_asks_with_the_provider_s_last_token() {
    let (smart, body) = launched(Some(UPSTREAM), &BOTH).await;
    confidential(&smart).await;
    let person = json!({ "sub": "synthetic-person", "roles": BOTH });
    let first = slowly(renewed_as(&smart, &person, SECOND));
    answers(&smart, UPSTREAM, first).await;
    holds_now(&smart, SECOND, &BOTH, THIRD).await;
    // The provider spends a token at its use, so the first one is over from now on.
    let spent = format!("refresh_token={UPSTREAM}&");
    Mock::given(matchers::path("/token"))
        .and(matchers::body_string_contains(spent))
        .respond_with(over())
        .expect(0)
        .mount(&smart.provider.server)
        .await;
    let token = token_of(&body);
    let (one, other) = tokio::join!(kept(&smart, token), kept(&smart, token));
    for (status, answer) in [&one, &other] {
        assert_eq!(StatusCode::OK, *status, "{answer}");
        assert_eq!(json!(GRANTED), answer["scope"]);
        assert_eq!(None, answer.get("refresh_token"), "it keeps its own");
    }
    holds_now(&smart, THIRD, &BOTH, FOURTH).await;
    let (status, answer) = kept(&smart, token).await;
    assert_eq!(StatusCode::OK, status, "the access goes on: {answer}");
    smart.stop().await;
}
