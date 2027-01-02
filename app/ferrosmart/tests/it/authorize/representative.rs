// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A representative at an openEHR server that decides who may act for whom
//! (`docs/architecture.md` §13.6 item 16; Regulation (EU) 2025/327 Art 4(2)):
//! the server's answer alone opens a record, and ends the access to it.

#![expect(
    clippy::disallowed_types,
    reason = "the tests' fixtures and wire assertions are JSON"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::*;
use crate::interface::route;
use ferrosmart::audit::{Event, Happening};
use ferrosmart::launch::context::Context;
use ferrosmart::store::launch::NewLaunch;

/// The namespace of the numbers.
const NAMESPACE: &str = "examples";
/// The records the server holds: the number and the EHR it opens.
pub(super) const RECORDS: [(&str, &str); 3] = [
    ("number-child-1", "11111111-4199-4bad-97dc-d78268e01398"),
    ("number-child-2", "22222222-4199-4bad-97dc-d78268e01398"),
    ("number-parent", "33333333-4199-4bad-97dc-d78268e01398"),
];
/// A number no record has.
pub(super) const NOBODY: &str = "number-nobody";
/// The two parents.
pub(super) const PARENT: &str = "Person/parent-1";
const OTHER_PARENT: &str = "RelatedPerson/parent-2";
/// What the app asks for: a read, a write and a scope about more people.
const ASKED: &str = "openid fhirUser launch/patient patient/composition-*.r \
                     patient/composition-*.cu user/composition-*.r offline_access";
/// The setting that says the server decides.
pub(super) const DECIDES: &str = "[ferrosmart.resource.representatives]\n";

/// The openEHR server, which knows who may open which record.
#[derive(Clone, Default)]
pub(super) struct Registry {
    /// Who may open which number, by their `fhirUser`.
    open: Arc<Mutex<BTreeSet<(&'static str, &'static str)>>>,
    /// The `fhirUser` of each login by its `sub`, from the first token that names both.
    logins: Arc<Mutex<BTreeMap<String, String>>>,
    /// Whether it answers `503` to everything.
    silent: Arc<Mutex<bool>>,
}

impl Registry {
    pub(super) fn opens(&self, who: &'static str, number: &'static str) {
        self.open.lock().expect("held").insert((who, number));
    }

    fn ends(&self, who: &'static str, number: &'static str) {
        self.open.lock().expect("held").remove(&(who, number));
    }

    fn silent(&self, silent: bool) {
        *self.silent.lock().expect("held") = silent;
    }
}

impl wiremock::Respond for Registry {
    fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
        if *self.silent.lock().expect("held") {
            return ResponseTemplate::new(503);
        }
        let token = request
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .unwrap_or_default();
        let claims = jsonwebtoken::dangerous::insecure_decode_claims::<Value>(token)
            .expect("a token of FerroSMART's");
        let asked = request
            .url
            .query_pairs()
            .find(|(name, _)| name == "subject_id")
            .map(|(_, number)| number.into_owned());
        let last = request.url.path().rsplit('/').next().unwrap_or_default();
        let record = RECORDS
            .iter()
            .find(|(number, ehr_id)| asked.as_deref() == Some(number) || last == *ehr_id);
        // NOTE: openEHR ITS-REST 1.1.0, ehr_get_by_subject and ehr_get_by_id, `404` when
        // there is no such EHR; FerroEHR refuses who represents nobody there with `403`.
        let Some((number, ehr_id)) = record else {
            return ResponseTemplate::new(404);
        };
        // NOTE: FerroEHR binds a login to its PERSON by `sub` and never by `fhirUser`, which a
        // token carries only for an app that asks for it.
        let named = |name| claims.get(name).and_then(Value::as_str).map(str::to_owned);
        let mut logins = self.logins.lock().expect("held");
        let sub = named("sub").expect("a sub");
        if let Some(fhir_user) = named("fhirUser") {
            logins.insert(sub.clone(), fhir_user);
        }
        let who = logins.get(&sub).map(String::as_str);
        let open = self.open.lock().expect("held");
        if !open
            .iter()
            .any(|(person, opened)| Some(*person) == who && opened == number)
        {
            return ResponseTemplate::new(403);
        }
        ResponseTemplate::new(200).set_body_json(json!({ "ehr_id": { "value": ehr_id } }))
    }
}

/// Starts FerroSMART before `registry` with `setting` on its resource table.
pub(super) async fn before(registry: &Registry, setting: &str) -> (Smart, String, MockServer) {
    serving(registry, setting, "").await
}

/// Starts FerroSMART before `registry`, which decides, and the resource tables
/// `more`, with the site's own app, which an administrator marked first party.
async fn before_the_site_s_own_app(registry: &Registry, more: &str) -> (Smart, String, MockServer) {
    let setting = format!("{DECIDES}{more}");
    serving(registry, &setting, "\nfirst_party = true").await
}

/// Starts FerroSMART before `registry` with `setting` after its resource table
/// and `mark` after the app's ceiling.
async fn serving(registry: &Registry, setting: &str, mark: &str) -> (Smart, String, MockServer) {
    let openehr = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .respond_with(registry.clone())
        .mount(&openehr)
        .await;
    let base = format!("{}/openehr/v1", openehr.uri());
    let resource = format!(
        "[[ferrosmart.resource]]\nbase = {base:?}\nkind = \"openehr\"\n\
         subject_namespace = {NAMESPACE:?}\n{setting}"
    );
    let ceiling = format!(
        "[\"openid\", \"fhirUser\", \"launch\", \"launch/patient\", \"offline_access\", \
         \"patient/composition-*.crud\", \"patient/Observation.rs\", \"user/composition-*.r\"]{mark}"
    );
    let smart = Smart::serving(Over {
        grants: "[\"authorization_code\", \"refresh_token\"]",
        ceiling: &ceiling,
        role: "[\"patient/composition-*.r\"]",
        resource: &resource,
        aud: &base,
        ..Over::default()
    })
    .await;
    (smart, base, openehr)
}

impl Smart {
    /// Returns the server once the site gives a representative at `base` the
    /// `scopes` at most, or took the table away.
    async fn now_allowing(mut self, base: &str, scopes: Option<&str>) -> Self {
        let allowed = &mut self.settings.representative_scopes;
        allowed.remove(base);
        allowed.extend(scopes.map(|scopes| (base.to_owned(), vec![scopes.to_owned()])));
        let providers = crate::support::providers(&self.settings).await;
        let audit = audit(&self.settings);
        let state = AppState::new(self.settings.clone(), self.store.clone(), audit);
        self.app = router(Arc::new(state.with_login(providers)));
        self
    }
}

/// Signs `who` in with `roles` for a standalone launch, and returns the cookie
/// and the challenge of the page.
pub(super) async fn at_the_page(
    smart: &Smart,
    base: &str,
    who: &str,
    roles: &[&str],
) -> (String, String) {
    let asked = [("aud", base), ("scope", ASKED), ("prompt", "consent")];
    let (cookie, back) = smart.login_holding(&asked, roles, (who, who)).await;
    let challenge = smart.challenged(&cookie, &back).await;
    (cookie, challenge)
}

/// Opens the record `number` as `who`, and returns the token response.
pub(super) async fn opened(smart: &Smart, base: &str, who: &str, number: &str) -> Value {
    let (cookie, challenge) = at_the_page(smart, base, who, &[]).await;
    let body = json!({ "patient": number, "scope": "patient/composition-*.r" });
    let back = smart.accept((&cookie, &challenge), &body).await;
    smart.redeem(&back).await
}

/// Searches `number`, and returns the status, the answer and how long it took.
async fn typed(smart: &Smart, challenge: &str, number: &str) -> (StatusCode, Value, Duration) {
    let began = Instant::now();
    let (status, found) = search(smart, challenge, &format!("identifier={number}")).await;
    (status, found, began.elapsed())
}

/// Registers an EHR launch of the record `ehr_id` at `base`, and logs `who` in.
pub(super) async fn from_the_ehr(
    smart: &Smart,
    base: &str,
    who: &str,
    ehr_id: &str,
) -> (String, Url) {
    let context = Context {
        ehr_id: Some(ehr_id.to_owned()),
        ..Context::default()
    };
    let launch = format!("launch-of-{ehr_id}");
    let mut tx = smart.store.begin().await.expect("begins");
    tx.record_launch(&NewLaunch {
        launch_hash: &ferrosmart::authorize::sha256(&launch),
        ehr_client_id: "ui",
        client_id: "app",
        audience: base,
        context: &context,
        expires_at: jiff::Timestamp::now().as_second() + 60,
    })
    .await
    .expect("records");
    let endpoint = Url::parse(base).expect("a URL");
    let happening = Happening {
        event: Event::LaunchRegistered,
        issuer: base,
        client_id: Some("ui"),
        subject: None,
        from: std::net::Ipv4Addr::LOCALHOST.into(),
        endpoint: &endpoint,
        details: Vec::new(),
    };
    audit(&smart.settings)
        .commit_happening(tx, &happening)
        .await
        .expect("commits");
    let scope = "openid launch patient/composition-*.r";
    let asked = [("aud", base), ("scope", scope), ("launch", launch.as_str())];
    smart.login_holding(&asked, &[], (who, who)).await
}

/// Returns the claims of the access token of `body`.
fn access(body: &Value) -> Value {
    jsonwebtoken::dangerous::insecure_decode_claims(body["access_token"].as_str().expect("a token"))
        .expect("claims")
}

#[tokio::test]
async fn a_live_relation_opens_that_one_record_with_no_role() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    let body = opened(&smart, &base, PARENT, RECORDS[0].0).await;
    assert_eq!(json!(RECORDS[0].1), body["ehrId"]);
    let access = access(&body);
    assert_eq!(json!(PARENT), access["fhirUser"], "the person who acts");
    assert_eq!(json!(RECORDS[0].1), access["ehrId"], "the record");
    assert!(access.get("act").is_none(), "{access}");
    // The write and the scope about more people are not in the offer.
    assert_eq!(
        Some("openid fhirUser launch/patient patient/composition-*.r offline_access"),
        access["scope"].as_str()
    );
    smart.stop().await;
}

#[tokio::test]
async fn a_representative_is_offered_what_the_site_allows_and_keeps_no_more() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    let (_, challenge) = at_the_page(&smart, &base, PARENT, &[]).await;
    let shown = smart.shown(&challenge).await;
    let mut resource = offered(&shown);
    resource.retain(|scope| scope.starts_with("patient/") || scope.starts_with("user/"));
    assert_eq!(vec!["patient/composition-*.r"], resource, "{shown}");
    let ui = smart.token("ui", "system/interaction").await;
    let body = json!({ "patient": RECORDS[0].0, "scope": "patient/composition-*.cu" });
    let (status, _, refused) = smart
        .api(&route(&challenge, "/accept"), Some(&ui), Some(&body))
        .await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(json!("invalid_scope"), refused["error"]);
    smart.stop().await;
}

#[tokio::test]
async fn a_live_relation_opens_the_record_an_ehr_launches() {
    let registry = Registry::default();
    registry.opens(OTHER_PARENT, RECORDS[0].0);
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    let (cookie, back) = from_the_ehr(&smart, &base, OTHER_PARENT, RECORDS[0].1).await;
    let challenge = smart.challenged(&cookie, &back).await;
    let body = json!({ "scope": "patient/composition-*.r" });
    let back = smart.accept((&cookie, &challenge), &body).await;
    let body = smart.redeem(&back).await;
    assert_eq!(json!(RECORDS[0].1), access(&body)["ehrId"]);
    assert_eq!(
        Some("openid launch patient/composition-*.r"),
        body["scope"].as_str()
    );
    smart.stop().await;
}

#[tokio::test]
async fn an_ehr_launch_of_a_record_that_is_not_for_them_ends_there() {
    let registry = Registry::default();
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    for ehr_id in [RECORDS[0].1, "99999999-4199-4bad-97dc-d78268e01398"] {
        let (_, back) = from_the_ehr(&smart, &base, PARENT, ehr_id).await;
        let challenge = param(&back, "challenge").expect("the error page");
        let shown = smart.shown(&challenge).await;
        assert_eq!(json!("record_refused"), shown["error"], "{shown}");
    }
    smart.stop().await;
}

#[tokio::test]
async fn no_such_record_and_not_for_you_get_one_answer_at_one_time() {
    let registry = Registry::default();
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    let (_, challenge) = at_the_page(&smart, &base, PARENT, &[]).await;
    let (absent, nothing, absent_took) = typed(&smart, &challenge, NOBODY).await;
    let (refused, same, refused_took) = typed(&smart, &challenge, RECORDS[0].0).await;
    assert_eq!(
        (StatusCode::OK, StatusCode::OK),
        (absent, refused),
        "{nothing} {same}"
    );
    assert_eq!(nothing, same);
    assert!(ids(&same["patients"]).is_empty(), "{same}");
    for took in [absent_took, refused_took] {
        assert!(took >= Duration::from_secs(1), "answered early: {took:?}");
    }
    let ui = smart.token("ui", "system/interaction").await;
    let mut answers = Vec::new();
    for number in [NOBODY, RECORDS[0].0] {
        let body = json!({ "patient": number, "scope": "patient/composition-*.r" });
        let answer = smart
            .api(&route(&challenge, "/accept"), Some(&ui), Some(&body))
            .await;
        answers.push((answer.0, answer.2));
    }
    assert_eq!(answers.first(), answers.last());
    assert_eq!(
        Some(StatusCode::FORBIDDEN),
        answers.first().map(|answer| answer.0)
    );
    smart.stop().await;
}

#[tokio::test]
async fn one_person_s_lookups_that_open_nothing_are_limited() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    registry.opens(OTHER_PARENT, RECORDS[0].0);
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    let (_, challenge) = at_the_page(&smart, &base, PARENT, &[]).await;
    let (status, _, _) = typed(&smart, &challenge, RECORDS[0].0).await;
    assert_eq!(StatusCode::OK, status);
    for _ in 0..ferrosmart::store::lookup::MISSES {
        assert_eq!(StatusCode::OK, typed(&smart, &challenge, NOBODY).await.0);
    }
    let (status, refused, _) = typed(&smart, &challenge, RECORDS[0].0).await;
    assert_eq!(StatusCode::TOO_MANY_REQUESTS, status, "{refused}");
    assert_eq!(json!("too_many_lookups"), refused["error"]);
    let (_, challenge) = at_the_page(&smart, &base, OTHER_PARENT, &[]).await;
    let (status, found, _) = typed(&smart, &challenge, RECORDS[0].0).await;
    assert_eq!(
        (StatusCode::OK, 1),
        (status, ids(&found["patients"]).len()),
        "another person"
    );
    smart.stop().await;
}

#[tokio::test]
async fn each_of_two_children_opens_and_a_token_names_one_alone() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    registry.opens(PARENT, RECORDS[1].0);
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    for (number, ehr_id) in &RECORDS[..2] {
        let body = opened(&smart, &base, PARENT, number).await;
        assert_eq!(json!(ehr_id), access(&body)["ehrId"], "{number}");
    }
    smart.stop().await;
}

#[tokio::test]
async fn a_person_s_own_record_opens_as_themselves() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[2].0);
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    let body = opened(&smart, &base, PARENT, RECORDS[2].0).await;
    assert_eq!(json!(RECORDS[2].1), access(&body)["ehrId"]);
    smart.stop().await;
}

#[tokio::test]
async fn a_relation_that_ended_ends_the_access_at_the_next_refresh_and_no_other() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    registry.opens(OTHER_PARENT, RECORDS[0].0);
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    let ended = opened(&smart, &base, PARENT, RECORDS[0].0).await;
    let stays = opened(&smart, &base, OTHER_PARENT, RECORDS[0].0).await;
    registry.ends(PARENT, RECORDS[0].0);
    let token = |body: &Value| body["refresh_token"].as_str().expect("one").to_owned();
    let (status, refused) = refresh(&smart, &token(&ended)).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(json!("invalid_grant"), refused["error"]);
    let jti = access(&ended)["jti"].as_str().expect("a jti").to_owned();
    assert!(
        smart.store.revoked(&jti).await.expect("read"),
        "its tokens end too"
    );
    let (status, renewed) = refresh(&smart, &token(&stays)).await;
    assert_eq!(StatusCode::OK, status, "{renewed}");
    // The record of the end names the person and the record, never the number.
    let stored = records(&smart.store).await;
    let end = stored
        .iter()
        .find(|record| record.pointer("/subtype/0/code") == Some(&json!("refresh-ended")))
        .expect("the end is recorded")
        .to_string();
    let person = access(&ended)["sub"].as_str().expect("a sub").to_owned();
    assert!(end.contains(&person) && end.contains(RECORDS[0].1), "{end}");
    assert!(!end.contains(RECORDS[0].0), "{end}");
    smart.stop().await;
}

#[tokio::test]
async fn a_silent_record_server_gives_no_token_and_leaves_the_access() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    let body = opened(&smart, &base, PARENT, RECORDS[0].0).await;
    let token = body["refresh_token"].as_str().expect("one");
    registry.silent(true);
    let (status, refused) = refresh(&smart, token).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(json!("server_error"), refused["error"]);
    assert!(refused.get("access_token").is_none(), "{refused}");
    registry.silent(false);
    let (status, renewed) = refresh(&smart, token).await;
    assert_eq!(StatusCode::OK, status, "the same token: {renewed}");
    smart.stop().await;
}

#[tokio::test]
async fn a_refresh_carries_what_the_site_still_allows_a_representative() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    let setting = format!("{DECIDES}scopes = [\"patient/composition-*.crud\"]\n");
    let (smart, base, _openehr) = before(&registry, &setting).await;
    let (cookie, challenge) = at_the_page(&smart, &base, PARENT, &[]).await;
    let both = "patient/composition-*.r patient/composition-*.cu";
    let body = json!({ "patient": RECORDS[0].0, "scope": both });
    let back = smart.accept((&cookie, &challenge), &body).await;
    let given = smart.redeem(&back).await;
    let holds = |body: &Value| {
        let scope = access(body)["scope"].as_str().expect("scopes").to_owned();
        both.split(' ')
            .map(|one| scope.split(' ').any(|held| held == one))
            .collect::<Vec<_>>()
    };
    assert_eq!(vec![true, true], holds(&given), "{given}");
    let smart = smart.now_allowing(&base, Some("patient/*.rs")).await;
    let token = given["refresh_token"].as_str().expect("one");
    let (status, renewed) = refresh(&smart, token).await;
    assert_eq!(StatusCode::OK, status, "{renewed}");
    assert_eq!(vec![true, false], holds(&renewed), "{renewed}");
    smart.stop().await;
}

#[tokio::test]
async fn a_site_that_took_the_setting_away_ends_the_access_at_the_next_refresh() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    let given = opened(&smart, &base, PARENT, RECORDS[0].0).await;
    let smart = smart.now_allowing(&base, None).await;
    let token = given["refresh_token"].as_str().expect("one");
    let (status, refused) = refresh(&smart, token).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(json!("invalid_grant"), refused["error"]);
    let jti = access(&given)["jti"].as_str().expect("a jti").to_owned();
    assert!(smart.store.revoked(&jti).await.expect("read"));
    smart.stop().await;
}

#[tokio::test]
async fn a_person_with_a_role_and_a_server_without_the_setting_are_as_they_were() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    let (_, challenge) = at_the_page(&smart, &base, PARENT, &["clinician"]).await;
    assert_eq!(
        json!(false),
        smart.shown(&challenge).await["representative"]
    );
    let (status, _, _) = typed(&smart, &challenge, RECORDS[1].0).await;
    assert_eq!(
        StatusCode::FORBIDDEN,
        status,
        "a refusal of theirs is told as one, and never as no record"
    );
    smart.stop().await;

    let (smart, base, _openehr) = before(&registry, "").await;
    let (_, challenge) = at_the_page(&smart, &base, PARENT, &[]).await;
    let shown = smart.shown(&challenge).await;
    assert!(
        !offered(&shown)
            .iter()
            .any(|scope| scope.starts_with("patient/")),
        "no role, no patient/ scope: {shown}"
    );
    smart.stop().await;
}

#[tokio::test]
async fn a_professional_with_no_role_is_no_representative() {
    const DOCTOR: &str = "Practitioner/synthetic-1";
    let registry = Registry::default();
    registry.opens(DOCTOR, RECORDS[0].0);
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    let (_, challenge) = at_the_page(&smart, &base, DOCTOR, &[]).await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(json!(false), shown["representative"], "{shown}");
    assert!(
        !offered(&shown)
            .iter()
            .any(|scope| scope.starts_with("patient/")),
        "{shown}"
    );
    smart.stop().await;
}

#[tokio::test]
async fn a_representative_is_asked_each_time_and_nothing_is_remembered() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    let (_, challenge) = at_the_page(&smart, &base, PARENT, &[]).await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(json!(true), shown["representative"], "{shown}");
    assert_eq!(json!(false), shown["remember_allowed"], "{shown}");
    let ui = smart.token("ui", "system/interaction").await;
    let body = json!({
        "patient": RECORDS[0].0, "scope": "patient/composition-*.r", "remember": true
    });
    let (status, _, refused) = smart
        .api(&route(&challenge, "/accept"), Some(&ui), Some(&body))
        .await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    smart.stop().await;
}

#[tokio::test]
async fn of_two_parents_the_one_whose_relation_ended_opens_nothing() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    registry.opens(OTHER_PARENT, RECORDS[0].0);
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    registry.ends(PARENT, RECORDS[0].0);
    for (who, records) in [(PARENT, 0), (OTHER_PARENT, 1)] {
        let (_, challenge) = at_the_page(&smart, &base, who, &[]).await;
        let (status, found, _) = typed(&smart, &challenge, RECORDS[0].0).await;
        assert_eq!(
            (StatusCode::OK, records),
            (status, ids(&found["patients"]).len()),
            "{who}"
        );
    }
    smart.stop().await;
}

/// Runs the launch of an app that asks for no `openid fhirUser` as the parent
/// for the first child, keeping `scope`, and returns the token response.
async fn opened_with_no_identity(smart: &Smart, base: &str, scope: &str) -> Value {
    let asked = format!("launch/patient {scope} offline_access");
    let asked = [("aud", base), ("scope", asked.as_str())];
    let (cookie, back) = smart.login_holding(&asked, &[], (PARENT, PARENT)).await;
    let challenge = smart.challenged(&cookie, &back).await;
    let body = json!({ "patient": RECORDS[0].0, "scope": scope });
    let back = smart.accept((&cookie, &challenge), &body).await;
    let given = smart.redeem(&back).await;
    assert!(access(&given).get("fhirUser").is_none(), "{given}");
    given
}

#[tokio::test]
async fn an_app_that_asks_for_no_identity_keeps_the_access_while_the_relation_lives() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    let given = opened_with_no_identity(&smart, &base, "patient/composition-*.r").await;
    let token = given["refresh_token"].as_str().expect("one");
    let (status, renewed) = refresh(&smart, token).await;
    assert_eq!(StatusCode::OK, status, "{renewed}");
    assert_eq!(json!(RECORDS[0].1), access(&renewed)["ehrId"]);
    smart.stop().await;
}

#[tokio::test]
async fn an_app_that_asks_for_no_identity_loses_the_access_once_the_relation_ended() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    let (smart, base, _openehr) = before(&registry, DECIDES).await;
    let given = opened_with_no_identity(&smart, &base, "patient/composition-*.r").await;
    let token = given["refresh_token"].as_str().expect("one");
    let (status, renewed) = refresh(&smart, token).await;
    assert_eq!(StatusCode::OK, status, "live: {renewed}");
    registry.ends(PARENT, RECORDS[0].0);
    let token = renewed["refresh_token"].as_str().expect("the next one");
    let (status, refused) = refresh(&smart, token).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{refused}");
    assert_eq!(json!("invalid_grant"), refused["error"]);
    let jti = access(&renewed)["jti"].as_str().expect("a jti").to_owned();
    assert!(
        smart.store.revoked(&jti).await.expect("read"),
        "its tokens end too"
    );
    smart.stop().await;
}

#[tokio::test]
async fn an_app_that_asks_for_no_identity_keeps_no_more_than_the_site_still_allows() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    let setting = format!("{DECIDES}scopes = [\"patient/composition-*.crud\"]\n");
    let (smart, base, _openehr) = before(&registry, &setting).await;
    let both = "patient/composition-*.r patient/composition-*.cu";
    let given = opened_with_no_identity(&smart, &base, both).await;
    let smart = smart.now_allowing(&base, Some("patient/*.rs")).await;
    let token = given["refresh_token"].as_str().expect("one");
    let (status, renewed) = refresh(&smart, token).await;
    assert_eq!(StatusCode::OK, status, "{renewed}");
    let access = access(&renewed);
    let scope = access["scope"].as_str().expect("scopes");
    assert!(scope.contains("patient/composition-*.r"), "{scope}");
    assert!(!scope.contains("patient/composition-*.cu"), "{scope}");
    smart.stop().await;
}

#[tokio::test]
async fn a_first_party_app_shows_the_page_before_a_representative_opens_a_record() {
    let registry = Registry::default();
    registry.opens(PARENT, RECORDS[0].0);
    let (smart, base, _openehr) = before_the_site_s_own_app(&registry, "").await;
    let scope = "openid fhirUser launch/patient patient/composition-*.r";
    let asked = [("aud", base.as_str()), ("scope", scope)];
    let (cookie, back) = smart.login_holding(&asked, &[], (PARENT, PARENT)).await;
    let challenge = smart.challenged(&cookie, &back).await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(json!(true), shown["representative"], "{shown}");
    assert_eq!(json!(true), shown["consent"], "{shown}");
    let body = json!({ "patient": RECORDS[0].0, "scope": "patient/composition-*.r" });
    let back = smart.accept((&cookie, &challenge), &body).await;
    let given = smart.redeem(&back).await;
    assert_eq!(json!(RECORDS[0].1), given["ehrId"]);
    smart.stop().await;
}

#[tokio::test]
async fn a_first_party_app_shows_the_page_at_an_ehr_launch_for_a_representative() {
    let registry = Registry::default();
    registry.opens(OTHER_PARENT, RECORDS[0].0);
    let (smart, base, _openehr) = before_the_site_s_own_app(&registry, "").await;
    let (cookie, back) = from_the_ehr(&smart, &base, OTHER_PARENT, RECORDS[0].1).await;
    assert!(!back.as_str().starts_with(REDIRECT), "no page: {back}");
    let challenge = smart.challenged(&cookie, &back).await;
    let shown = smart.shown(&challenge).await;
    assert_eq!(json!(true), shown["representative"], "{shown}");
    assert_eq!(json!(true), shown["consent"], "{shown}");
    smart.stop().await;
}

#[tokio::test]
async fn a_patient_s_own_record_opens_in_a_first_party_app_with_no_page() {
    let fhir = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .respond_with(Fhir {
            seen: Arc::default(),
        })
        .mount(&fhir)
        .await;
    let own = format!("{}/fhir", fhir.uri());
    let more = format!("[[ferrosmart.resource]]\nbase = {own:?}\n");
    let (smart, _, _openehr) = before_the_site_s_own_app(&Registry::default(), &more).await;
    let scope = "openid fhirUser launch/patient patient/Observation.rs";
    let (_, (status, headers, body)) = as_patient(&smart, &own, scope, "Patient/p-1").await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{body}");
    let back = location(&headers);
    assert!(back.as_str().starts_with(REDIRECT), "a page: {back}");
    assert_eq!(json!("p-1"), smart.redeem(&back).await["patient"]);
    smart.stop().await;
}

#[tokio::test]
async fn a_sign_in_that_opens_no_record_in_a_first_party_app_shows_no_page() {
    let (smart, base, _openehr) = before_the_site_s_own_app(&Registry::default(), "").await;
    let asked = [("aud", base.as_str()), ("scope", "openid fhirUser")];
    let (_, back) = smart.login_holding(&asked, &[], (PARENT, PARENT)).await;
    assert!(back.as_str().starts_with(REDIRECT), "a page: {back}");
    smart.stop().await;
}
