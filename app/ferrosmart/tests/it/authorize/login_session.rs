// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The session of a login lives from the ID Token on: a logout at the
//! provider ends a login still being completed (OpenID Connect Back-Channel
//! Logout 1.0 §2.7), and a login that leads to no access leaves no live
//! session. No specification governs the second: our own design
//! (`docs/architecture.md` §13.6 item 7).

use std::pin::pin;

use tokio::sync::Notify;

use super::interaction::error_code;
use super::interaction_login::{over_two, to_login};
use super::interaction_step_up::logged_in;
use super::logout::SID;
use super::representative::{DECIDES, PARENT, RECORDS, Registry, before, from_the_ehr};
use super::withdrawal::connected;
use super::*;

/// The scope the held logins ask for.
const ASKED: &str = "openid fhirUser user/Observation.rs";
/// The ceiling of the app.
const CEILING: &str = "[\"openid\", \"fhirUser\", \"user/Observation.rs\"]";

/// Returns how many login sessions of `smart` live and how many have ended.
pub(super) async fn sessions(smart: &Smart) -> (i64, i64) {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE ended_at IS NULL), \
         count(*) FILTER (WHERE ended_at IS NOT NULL) FROM upstream_session",
    )
    .fetch_one(&mut connected(smart).await)
    .await
    .expect("counted")
}

/// A server that says when it is asked and answers once it is let go.
struct Held {
    /// Where it is reached.
    base: String,
    /// Told at each request.
    asked: Arc<Notify>,
    /// Lets one request be answered.
    go: Arc<Notify>,
}

impl Held {
    /// Starts a server that answers every request with `answer`.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    async fn answering(answer: Value) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("binds");
        let base = format!("http://{}", listener.local_addr().expect("an address"));
        let (asked, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let (tell, wait) = (Arc::clone(&asked), Arc::clone(&go));
        let app = Router::new().fallback(move || async move {
            tell.notify_one();
            wait.notified().await;
            axum::Json(answer)
        });
        tokio::spawn(async move { axum::serve(listener, app).await });
        Self { base, asked, go }
    }

    /// Starts a server that answers the UserInfo Response of the person.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    async fn userinfo() -> Self {
        Self::answering(json!({ "sub": "synthetic-person" })).await
    }
}

/// Starts FerroSMART with a provider whose UserInfo Endpoint is `held`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn with_userinfo_at(held: &Held) -> Smart {
    let endpoint = format!("{}/userinfo", held.base);
    let provider = Provider::start_naming(&json!({ "userinfo_endpoint": endpoint })).await;
    let over = Over {
        ceiling: CEILING,
        ..Over::default()
    };
    Smart::serving_at(provider, over).await
}

/// Starts FerroSMART with a FHIR server that keeps the lookup of a login
/// without a `fhirUser` waiting, and returns both and the server's base.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn with_a_held_lookup() -> (Smart, Held, String) {
    let held = Held::answering(json!({
        "resourceType": "Bundle", "type": "searchset",
        "entry": [{ "resource": { "resourceType": "Practitioner", "id": "synthetic-1" } }]
    }))
    .await;
    let base = format!("{}/fhir", held.base);
    let resource = format!(
        "[[ferrosmart.resource]]\nbase = {base:?}\n\
         [[ferrosmart.resource.fhir_user_lookup]]\nresource_type = \"Practitioner\"\n\
         claim = \"staff_id\"\nsystem = \"urn:example:staff\"\n"
    );
    let smart = Smart::serving(Over {
        ceiling: CEILING,
        resource: &resource,
        ..Over::default()
    })
    .await;
    (smart, held, base)
}

/// Begins a request with `overrides` and returns the cookie and where the
/// browser is sent to log in.
async fn begun(smart: &Smart, overrides: &[(&str, &str)]) -> (String, Url) {
    let mut asked = vec![("scope", ASKED), ("prompt", "consent")];
    asked.extend_from_slice(overrides);
    let (status, headers, body) = smart.get(&authorize_path(&asked), None).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{body}");
    (set_cookie(&headers), location(&headers))
}

/// Has the provider answer the login at `upstream` with the session [`SID`]
/// and `extra`, and returns the path the browser comes back at.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn answered(smart: &Smart, upstream: &Url, extra: &Value) -> String {
    let mut claims = json!({
        "sub": "synthetic-person", "roles": ["clinician"], "sid": SID,
        "nonce": param(upstream, "nonce").expect("a nonce"),
    });
    if let (Some(base), Some(over)) = (claims.as_object_mut(), extra.as_object()) {
        base.extend(over.clone());
    }
    smart.provider.answer_claims(&claims).await;
    format!(
        "/callback?code=synthetic-upstream-code&state={}",
        param(upstream, "state").expect("a state")
    )
}

/// Sends the provider's notice that its session `sid` ended to `app`, which
/// takes it.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn noticed(smart: &Smart, app: &Router, sid: &str) {
    let token = smart.provider.logout_token(&json!({ "sid": sid }));
    let request = Request::post("/backchannel-logout")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!("logout_token={token}")))
        .expect("a request");
    let (status, _, body) = crate::interface::send(app, request).await;
    assert_eq!(StatusCode::OK, status, "the logout succeeds: {body}");
}

/// Comes back from the login at `callback`, runs `end` while `held` keeps the
/// login waiting, and returns the callback's answer.
async fn meanwhile(
    smart: &Smart,
    (cookie, callback): (&str, &str),
    held: &Held,
    end: impl Future<Output = ()>,
) -> (StatusCode, http::HeaderMap, String) {
    let mut answer = pin!(smart.get(callback, Some(cookie)));
    tokio::select! {
        _ = &mut answer => panic!("the login waits for the held server"),
        () = held.asked.notified() => {}
    }
    end.await;
    held.go.notify_one();
    answer.await
}

/// Asserts that the login which came back with `answer` is over: the browser
/// with `cookie` reads that it lapsed, no consent step waits, and `ended`
/// sessions have ended and none lives.
async fn over(
    smart: &Smart,
    cookie: &str,
    (status, headers, _): (StatusCode, http::HeaderMap, String),
    ended: i64,
) {
    assert_eq!("lapsed", error_code(status, &headers), "the login is over");
    let (status, headers, _) = smart.get("/consent", Some(cookie)).await;
    assert_eq!("lapsed", error_code(status, &headers), "no consent step");
    assert_eq!((0, ended), sessions(smart).await, "no session lives");
}

/// Returns another replica of `smart`: its settings over its database.
async fn replica(smart: &Smart) -> Router {
    let store = Store::connect(&smart.settings.database_url, 2)
        .await
        .expect("connects");
    let providers = crate::support::providers(&smart.settings).await;
    let lane = audit(&smart.settings);
    let state = AppState::new(smart.settings.clone(), store, lane).with_login(providers);
    router(Arc::new(state))
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_logout_at_the_provider_ends_a_login_that_waits_for_userinfo() {
    let held = Held::userinfo().await;
    let smart = with_userinfo_at(&held).await;
    let (cookie, upstream) = begun(&smart, &[]).await;
    let callback = answered(&smart, &upstream, &json!({ "fhir_user": PERSON })).await;
    let answer = meanwhile(
        &smart,
        (&cookie, &callback),
        &held,
        noticed(&smart, &smart.app, SID),
    )
    .await;
    over(&smart, &cookie, answer, 1).await;
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_logout_at_one_replica_ends_a_login_that_waits_at_another() {
    let held = Held::userinfo().await;
    let smart = with_userinfo_at(&held).await;
    let other = replica(&smart).await;
    let (cookie, upstream) = begun(&smart, &[]).await;
    let callback = answered(&smart, &upstream, &json!({ "fhir_user": PERSON })).await;
    let answer = meanwhile(
        &smart,
        (&cookie, &callback),
        &held,
        noticed(&smart, &other, SID),
    )
    .await;
    over(&smart, &cookie, answer, 1).await;
    drop(other);
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_logout_at_the_provider_ends_a_login_that_waits_for_its_lookup() {
    let (smart, held, base) = with_a_held_lookup().await;
    let (cookie, upstream) = begun(&smart, &[("aud", &base)]).await;
    let callback = answered(&smart, &upstream, &json!({ "staff_id": "synthetic-7" })).await;
    let answer = meanwhile(
        &smart,
        (&cookie, &callback),
        &held,
        noticed(&smart, &smart.app, SID),
    )
    .await;
    over(&smart, &cookie, answer, 1).await;
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_login_goes_on_when_another_session_ends() {
    let held = Held::userinfo().await;
    let smart = with_userinfo_at(&held).await;
    let (cookie, upstream) = begun(&smart, &[]).await;
    let callback = answered(&smart, &upstream, &json!({ "fhir_user": PERSON })).await;
    let other = noticed(&smart, &smart.app, "synthetic-other-sid");
    let (status, headers, body) = meanwhile(&smart, (&cookie, &callback), &held, other).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{body}");
    let challenge = smart.challenged(&cookie, &location(&headers)).await;
    let back = smart.accept((&cookie, &challenge), &json!({})).await;
    let tokens = smart.redeem(&back).await;
    assert_eq!(json!(PERSON), jwt_claims(&tokens, "id_token")["fhirUser"]);
    assert_eq!((1, 0), sessions(&smart).await, "the session lives");
    smart.stop().await;
}

/// Ends the sessions of the provider's person `person` as an administrator.
async fn ended_by_an_administrator(smart: &Smart, person: &str) {
    let subject = ferrosmart::upstream::pairwise(&smart.provider.server.uri(), person);
    let mut tx = smart.store.begin().await.expect("begins");
    tx.end_sessions(&subject).await.expect("ends");
    commit(tx).await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_administrator_s_end_of_the_sessions_ends_a_login_that_waits() {
    let held = Held::userinfo().await;
    let smart = with_userinfo_at(&held).await;
    let (cookie, upstream) = begun(&smart, &[]).await;
    let callback = answered(&smart, &upstream, &json!({ "fhir_user": PERSON })).await;
    let end = ended_by_an_administrator(&smart, "synthetic-person");
    let answer = meanwhile(&smart, (&cookie, &callback), &held, end).await;
    over(&smart, &cookie, answer, 1).await;
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn an_administrator_s_end_of_the_sessions_ends_the_second_login_of_a_request() {
    let (smart, held, base) = with_a_held_lookup().await;
    let (cookie, upstream) = begun(&smart, &[("aud", &base)]).await;
    let first = json!({ "sub": "synthetic-first", "fhir_user": PERSON });
    let callback = answered(&smart, &upstream, &first).await;
    let (_, headers, _) = smart.get(&callback, Some(&cookie)).await;
    assert_eq!("/consent", location(&headers).path(), "the first login");
    let callback = answered(&smart, &upstream, &json!({ "staff_id": "synthetic-7" })).await;
    let end = ended_by_an_administrator(&smart, "synthetic-person");
    let (status, headers, _) = meanwhile(&smart, (&cookie, &callback), &held, end).await;
    assert_eq!("lapsed", error_code(status, &headers), "the second is over");
    let (_, ended) = sessions(&smart).await;
    assert_eq!(1, ended, "the second person's session");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_login_goes_on_when_an_administrator_ends_another_person_s_sessions() {
    let held = Held::userinfo().await;
    let smart = with_userinfo_at(&held).await;
    let (cookie, upstream) = begun(&smart, &[]).await;
    let callback = answered(&smart, &upstream, &json!({ "fhir_user": PERSON })).await;
    let end = ended_by_an_administrator(&smart, "synthetic-other");
    let (status, headers, body) = meanwhile(&smart, (&cookie, &callback), &held, end).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{body}");
    assert_eq!("/consent", location(&headers).path(), "the login goes on");
    assert_eq!((1, 0), sessions(&smart).await, "the session lives");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_logout_at_ferrosmart_ends_the_person_s_login_that_waits() {
    let held = Held::userinfo().await;
    let smart = with_userinfo_at(&held).await;
    let person = json!({ "fhir_user": PERSON });
    held.go.notify_one();
    let (cookie, upstream) = begun(&smart, &[]).await;
    let callback = answered(&smart, &upstream, &person).await;
    let (_, headers, _) = smart.get(&callback, Some(&cookie)).await;
    held.asked.notified().await;
    let challenge = smart.challenged(&cookie, &location(&headers)).await;
    let back = smart.accept((&cookie, &challenge), &json!({})).await;
    let tokens = smart.redeem(&back).await;
    let hint = tokens["id_token"].as_str().expect("an ID Token");

    let (cookie, upstream) = begun(&smart, &[]).await;
    let callback = answered(&smart, &upstream, &person).await;
    let end = logout_codes::log_out(&smart, hint);
    let answer = meanwhile(&smart, (&cookie, &callback), &held, end).await;
    over(&smart, &cookie, answer, 2).await;
    smart.stop().await;
}

#[tokio::test]
async fn a_login_nobody_finishes_leaves_no_live_session() {
    let smart = Smart::serving(Over::default()).await;
    smart.to_challenge(&[]).await;
    assert_eq!((1, 0), sessions(&smart).await, "it lives while it waits");
    sqlx::query("UPDATE pending_authorization SET expires_at = now() - interval '1 second'")
        .execute(&mut connected(&smart).await)
        .await
        .expect("lapsed");
    smart.store.sweep().await.expect("swept");
    assert_eq!((0, 1), sessions(&smart).await);
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_login_whose_userinfo_is_about_another_person_leaves_no_live_session() {
    let held = Held::answering(json!({ "sub": "synthetic-other" })).await;
    held.go.notify_one();
    let smart = with_userinfo_at(&held).await;
    let (cookie, upstream) = begun(&smart, &[]).await;
    let callback = answered(&smart, &upstream, &json!({ "fhir_user": PERSON })).await;
    let (status, headers, body) = smart.get(&callback, Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{body}");
    let back = location(&headers);
    assert_eq!(Some("server_error"), param(&back, "error").as_deref());
    assert_eq!((0, 1), sessions(&smart).await);
    smart.stop().await;
}

// NOTE: OpenID Connect Core 1.0 §3.1.2.1 and §3.1.2.6, a login older than max_age is
// begun again once, and is login_required when it is still older.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_login_older_than_max_age_leaves_no_live_session() {
    let smart = Smart::serving(Over::default()).await;
    let old = json!({ "fhir_user": PERSON, "auth_time": jiff::Timestamp::now().as_second() - 600 });
    let (cookie, upstream) = begun(&smart, &[("max_age", "60")]).await;
    let callback = answered(&smart, &upstream, &old).await;
    let (_, headers, _) = smart.get(&callback, Some(&cookie)).await;
    let again = location(&headers);
    assert_eq!(Some("login"), param(&again, "prompt").as_deref());
    assert_eq!((0, 1), sessions(&smart).await, "the first login's");
    let callback = answered(&smart, &again, &old).await;
    let (_, headers, _) = smart.get(&callback, Some(&cookie)).await;
    let back = location(&headers);
    assert_eq!(Some("login_required"), param(&back, "error").as_deref());
    assert_eq!((0, 2), sessions(&smart).await, "and the second's");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_login_too_weak_for_the_request_leaves_no_live_session() {
    let smart = Smart::serving(Over::default()).await;
    let (cookie, upstream) = begun(&smart, &[]).await;
    let weak = json!({ "fhir_user": PERSON, "acr": "urn:synthetic:loa:low" });
    let callback = answered(&smart, &upstream, &weak).await;
    let (_, headers, _) = smart.get(&callback, Some(&cookie)).await;
    let back = location(&headers);
    assert_eq!(Some("access_denied"), param(&back, "error").as_deref());
    assert_eq!((0, 1), sessions(&smart).await);
    smart.stop().await;
}

#[tokio::test]
async fn a_weak_login_ends_before_the_stronger_one_begins() {
    let (smart, patients, _dir) = over_two().await;
    let ui = smart.token("ui", "system/interaction").await;
    let (cookie, challenge) = to_login(&smart).await;
    let held = (cookie.as_str(), challenge.as_str(), ui.as_str());
    let weak = ("idp", &smart.provider, "urn:synthetic:loa:low");
    let back = logged_in(&smart, held, weak).await;
    assert_eq!((0, 1), sessions(&smart).await, "the weak login's");
    let stepping = param(&back, "challenge").expect("a step-up challenge");
    let held = (cookie.as_str(), stepping.as_str(), ui.as_str());
    logged_in(&smart, held, ("patients", &patients, SUBSTANTIAL_ACR)).await;
    assert_eq!((1, 1), sessions(&smart).await, "the stronger login's lives");
    smart.stop().await;
}

#[tokio::test]
async fn a_login_that_may_grant_nothing_leaves_no_live_session() {
    let smart = Smart::serving(Over::default()).await;
    let (status, headers, _) = through_callback(&smart, &[], "user/Observation.rs").await;
    let shown = error_challenge(&smart, status, &headers).await;
    assert_eq!(Some("no_scope"), shown["error"].as_str(), "{shown}");
    assert_eq!((0, 1), sessions(&smart).await);
    smart.stop().await;
}

#[tokio::test]
async fn a_declined_consent_leaves_no_live_session() {
    let smart = Smart::serving(Over::default()).await;
    let (cookie, challenge) = smart.to_challenge(&[]).await;
    assert_eq!((1, 0), sessions(&smart).await, "it lives until the answer");
    let back = smart.reject((&cookie, &challenge)).await;
    assert_eq!(Some("access_denied"), param(&back, "error").as_deref());
    assert_eq!((0, 1), sessions(&smart).await);
    smart.stop().await;
}

#[tokio::test]
async fn a_launch_of_a_record_that_is_not_for_them_leaves_no_live_session() {
    let registry = Registry::default();
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    let (_, back) = from_the_ehr(&smart, &base, PARENT, RECORDS[0].1).await;
    let shown = smart
        .shown(&param(&back, "challenge").expect("the error page"))
        .await;
    assert_eq!(Some("record_refused"), shown["error"].as_str(), "{shown}");
    assert_eq!((0, 1), sessions(&smart).await);
    smart.stop().await;
}
