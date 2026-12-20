// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The person's `fhirUser` found by an identifier search when the provider
//! sends no `fhirUser` claim (`docs/architecture.md` §13.6 item 9, #674):
//! one match is the `fhirUser`, none or several leave it out and say so.

use super::*;

/// The system of the staff identifier the lookups search.
const STAFF: &str = "urn:example:staff";

/// A FHIR server whose `Practitioner` search answers `found` ids, and the
/// claims of the tokens it was shown.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
struct Directory {
    /// The ids each search answers.
    found: Vec<&'static str>,
    /// The status it answers with.
    status: u16,
    /// The claims and query of each request.
    seen: Arc<std::sync::Mutex<Vec<(Value, String)>>>,
}

impl wiremock::Respond for Directory {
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
        let claims =
            jsonwebtoken::dangerous::insecure_decode_claims::<Value>(token).unwrap_or(Value::Null);
        self.seen.lock().expect("held").push((
            claims,
            format!(
                "{}?{}",
                request.url.path(),
                request.url.query().unwrap_or_default()
            ),
        ));
        let entry: Vec<Value> = self
            .found
            .iter()
            .map(|id| json!({ "resource": { "resourceType": "Practitioner", "id": id } }))
            .collect();
        ResponseTemplate::new(self.status)
            .set_body_json(json!({ "resourceType": "Bundle", "type": "searchset", "entry": entry }))
    }
}

// TODO(#1291): every case takes the UI once the pages go.
/// Starts FerroSMART over a FHIR server answering as `directory`, with one
/// `Practitioner` lookup by the claim `staff_id`, and the external UI when
/// `interacting`.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn directory(
    found: Vec<&'static str>,
    status: u16,
    interacting: bool,
) -> (
    Smart,
    MockServer,
    Arc<std::sync::Mutex<Vec<(Value, String)>>>,
) {
    let fhir = MockServer::start().await;
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    Mock::given(matchers::method("GET"))
        .respond_with(Directory {
            found,
            status,
            seen: Arc::clone(&seen),
        })
        .mount(&fhir)
        .await;
    let base = format!("{}/fhir", fhir.uri());
    let resource = format!(
        "[[ferrosmart.resource]]\nbase = {base:?}\n\
             [[ferrosmart.resource.fhir_user_lookup]]\nresource_type = \"Practitioner\"\n\
             claim = \"staff_id\"\nsystem = {STAFF:?}\n"
    );
    let ceiling = "[\"openid\", \"fhirUser\", \"user/Observation.rs\"]";
    let smart = if interacting {
        Smart::serving(Over {
            ceiling,
            resource: &resource,
            ..Over::default()
        })
        .await
    } else {
        Smart::start_over(
            "[\"authorization_code\"]",
            ceiling,
            "[\"user/Observation.rs\"]",
            &resource,
        )
        .await
    };
    (smart, fhir, seen)
}

/// Logs in with `claims` asking `openid fhirUser user/Observation.rs` at
/// `base`, and returns the cookie and the consent step the callback sends
/// the browser to.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn log_in(smart: &Smart, base: &str, claims: Value) -> (String, Url) {
    // NOTE: OpenID Connect Core 1.0 §3.1.2.1, prompt=consent drives the consent step
    // that a professional's administered app would spare, where the cases read the fhirUser.
    let path = authorize_path(&[
        ("aud", base),
        ("scope", "openid fhirUser user/Observation.rs"),
        ("prompt", "consent"),
    ]);
    let (_, headers, _) = smart.get(&path, None).await;
    let upstream = location(&headers);
    let cookie = set_cookie(&headers);
    let mut claims = claims;
    if let Some(members) = claims.as_object_mut() {
        members.insert(
            String::from("nonce"),
            json!(param(&upstream, "nonce").expect("a nonce")),
        );
        members.insert(String::from("sub"), json!("synthetic-person"));
        members.insert(String::from("roles"), json!(["clinician"]));
    }
    smart.provider.answer_claims(&claims).await;
    let callback = format!(
        "/callback?code=synthetic-upstream-code&state={}",
        param(&upstream, "state").expect("a state")
    );
    let (status, headers, body) = smart.get(&callback, Some(&cookie)).await;
    assert_eq!(StatusCode::SEE_OTHER, status, "{body}");
    let back = location(&headers);
    assert_eq!("/consent", back.path(), "to the consent step");
    (cookie, back)
}

/// Logs in as [`log_in`] does and returns the cookie, the consent challenge
/// and what it shows.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn consent_with(smart: &Smart, base: &str, claims: Value) -> (String, String, Value) {
    let (cookie, back) = log_in(smart, base, claims).await;
    let challenge = smart.challenged(&cookie, &back).await;
    let shown = smart.shown(&challenge).await;
    (cookie, challenge, shown)
}

/// Accepts every offered scope on `challenge` and returns the ID Token's
/// claims.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn id_token(smart: &Smart, cookie: &str, challenge: &str) -> Value {
    let back = smart
        .accept(
            (cookie, challenge),
            &json!({ "scope": "user/Observation.rs" }),
        )
        .await;
    let body = smart.redeem(&back).await;
    let id_token = body
        .get("id_token")
        .and_then(Value::as_str)
        .expect("an ID Token");
    jsonwebtoken::dangerous::insecure_decode_claims(id_token).expect("claims")
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn one_match_is_the_person_s_fhir_user() {
    let (smart, fhir, seen) = directory(vec!["pr-7"], 200, true).await;
    let base = format!("{}/fhir", fhir.uri());
    let (cookie, challenge, shown) =
        consent_with(&smart, &base, json!({ "staff_id": "S-42" })).await;
    assert_eq!(json!(false), shown["fhir_user_unknown"], "{shown}");
    let claims = id_token(&smart, &cookie, &challenge).await;
    // NOTE: SMART App Launch 2.2.0, fhirUser relative to the request's FHIR base.
    assert_eq!(json!("Practitioner/pr-7"), claims["fhirUser"]);
    let asked = seen.lock().expect("held").clone();
    assert_eq!(1, asked.len(), "{asked:?}");
    let (token_claims, query) = &asked[0];
    // NOTE: FHIR R4 search, token parameter identifier=[system]|[code].
    assert_eq!(
        "/fhir/Practitioner?identifier=urn%3Aexample%3Astaff%7CS-42",
        query
    );
    assert_eq!(
        json!("user/Practitioner.rs"),
        token_claims["scope"],
        "as the person"
    );
    assert_eq!(json!(base), token_claims["aud"]);
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_claim_wins_over_the_lookup() {
    let (smart, fhir, seen) = directory(vec!["pr-7"], 200, true).await;
    let base = format!("{}/fhir", fhir.uri());
    let (cookie, challenge, _) = consent_with(
        &smart,
        &base,
        json!({ "staff_id": "S-42", "fhir_user": "Practitioner/from-claim" }),
    )
    .await;
    let claims = id_token(&smart, &cookie, &challenge).await;
    assert_eq!(json!("Practitioner/from-claim"), claims["fhirUser"]);
    assert!(seen.lock().expect("held").is_empty(), "no search");
    smart.stop().await;
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn no_match_several_matches_or_a_refusal_leave_fhir_user_out_and_say_so() {
    for (found, status) in [
        (vec![], 200),
        (vec!["pr-7", "pr-8"], 200),
        (vec!["pr-7"], 403),
    ] {
        let (smart, fhir, _) = directory(found.clone(), status, true).await;
        let base = format!("{}/fhir", fhir.uri());
        let (_, _, shown) = consent_with(&smart, &base, json!({ "staff_id": "S-42" })).await;
        assert_eq!(
            json!(true),
            shown["fhir_user_unknown"],
            "{found:?} {status}: {shown}"
        );
        assert!(
            shown["scopes"]
                .as_array()
                .expect("the scopes")
                .iter()
                .all(|offered| offered["scope"] != "fhirUser"),
            "fhirUser not offered: {shown}"
        );
        smart.stop().await;
    }
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn a_person_without_the_claim_is_not_searched() {
    let (smart, fhir, seen) = directory(vec!["pr-7"], 200, true).await;
    let base = format!("{}/fhir", fhir.uri());
    let (_, _, shown) = consent_with(&smart, &base, json!({})).await;
    assert_eq!(json!(true), shown["fhir_user_unknown"], "{shown}");
    assert!(seen.lock().expect("held").is_empty(), "no value, no search");
    smart.stop().await;
}

// TODO(#1291): the case goes with the built-in consent page.
// NOTE: docs/architecture.md §13.6 item 9, the built-in consent page tells the
// person that the app is not told who they are.
#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn the_built_in_page_tells_the_person_their_record_is_unknown() {
    for (found, told) in [(vec!["pr-7"], false), (vec!["pr-7", "pr-8"], true)] {
        let (smart, fhir, _) = directory(found.clone(), 200, false).await;
        let base = format!("{}/fhir", fhir.uri());
        let (cookie, _) = log_in(&smart, &base, json!({ "staff_id": "S-42" })).await;
        let (status, _, page) = smart.get("/consent", Some(&cookie)).await;
        assert_eq!(StatusCode::OK, status, "{page}");
        assert_eq!(
            told,
            page.contains("is linked to no single record here, so it is not told"),
            "{found:?}: {page}"
        );
        let offered = page.contains("<code class=\"fui-scope-raw\">fhirUser</code>")
            || page.contains("value=\"fhirUser\"");
        assert!(!(told && offered), "fhirUser not offered: {page}");
        smart.stop().await;
    }
}
