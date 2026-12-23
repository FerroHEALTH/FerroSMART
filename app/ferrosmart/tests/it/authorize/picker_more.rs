// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! A picker list that is cut says so: a patient search, the assigned
//! patients and a patient's encounters each answer `more` when the FHIR
//! server holds more than the list shows, and the encounters are the latest
//! (FHIR R4 search, Page Count and Sorting, and `http.html`, Paging). No
//! specification governs the lists: our own design (`docs/architecture.md`
//! §13.34).

use super::*;
use crate::interface::route;

/// How many resources a list shows.
const SHOWN: usize = ferrosmart::picker::MAX_RESULTS;

/// The practitioner every search runs as.
const PERSON: &str = "Practitioner/synthetic-1";

/// A FHIR server that holds `held` patients, each on a care team of
/// [`PERSON`], and `held` encounters of the patient `p-0`, the oldest
/// first; a page holds at most `page` matches and links the next one when
/// others follow.
struct Paging {
    /// The resources of each kind it holds.
    held: usize,
    /// The most matches its page holds.
    page: usize,
}

impl Paging {
    /// The resource `n` of `kind`, with what a search for it includes.
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    fn matched(kind: &str, n: usize) -> Vec<Value> {
        let patient = json!({
            "resourceType": "Patient", "id": format!("p-{n}"),
            "name": [{"given": ["Synthetic"], "family": format!("Patient {n}")}]
        });
        match kind {
            "Patient" => vec![patient],
            "CareTeam" => vec![
                json!({
                    "resourceType": "CareTeam", "id": format!("t-{n}"),
                    "subject": {"reference": format!("Patient/p-{n}")}
                }),
                patient,
            ],
            _ => vec![json!({
                "resourceType": "Encounter", "id": format!("e-{n}"), "status": "finished",
                "subject": {"reference": "Patient/p-0"},
                "period": {"start": format!("20{n:02}-01-02T09:00:00Z")}
            })],
        }
    }
}

impl wiremock::Respond for Paging {
    #[expect(
        clippy::disallowed_types,
        reason = "the test's fixtures and wire assertions are JSON"
    )]
    fn respond(&self, request: &wiremock::Request) -> ResponseTemplate {
        let kind = request.url.path().rsplit('/').next().unwrap_or_default();
        let named = |name: &str| {
            request
                .url
                .query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
        };
        let count = named("_count")
            .and_then(|count| count.parse().ok())
            .unwrap_or(self.page)
            .min(self.page);
        let mut order: Vec<usize> = (0..self.held).collect();
        if named("_sort").as_deref() == Some("-date") {
            order.reverse();
        }
        let entry: Vec<Value> = order
            .iter()
            .take(count)
            .flat_map(|n| Self::matched(kind, *n))
            .map(|resource| json!({ "resource": resource }))
            .collect();
        let mut link = vec![json!({"relation": "self", "url": request.url.as_str()})];
        if count < self.held {
            link.push(json!({"relation": "next", "url": "https://fhir.example.org/page-2"}));
        }
        ResponseTemplate::new(200).set_body_json(json!({
            "resourceType": "Bundle", "type": "searchset", "link": link, "entry": entry
        }))
    }
}

/// What the three lists of the picker answer over a FHIR server.
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
struct Lists {
    /// The shortcuts of the challenge.
    offered: Value,
    /// The patients a search by name finds.
    patients: Value,
    /// The encounters of the patient `p-0`.
    encounters: Value,
}

/// Runs a standalone launch to the picker over `fhir` and reads its lists.
async fn lists(fhir: Paging) -> Lists {
    let server = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .respond_with(fhir)
        .mount(&server)
        .await;
    let base = format!("{}/fhir", server.uri());
    let resource = format!("[[ferrosmart.resource]]\nbase = {base:?}\nassigned = \"care_team\"\n");
    let smart = Smart::serving(Over {
        ceiling: "[\"openid\", \"fhirUser\", \"launch/patient\", \"launch/encounter\", \"patient/Observation.rs\"]",
        role: "[\"patient/Observation.rs\"]",
        resource: &resource,
        aud: &base,
        ..Over::default()
    })
    .await;
    let scope = "openid fhirUser launch/patient launch/encounter patient/Observation.rs";
    let (_, challenge) = to_picker_asking(&smart, &base, scope, "synthetic-person", PERSON).await;
    let offered = smart
        .shown(&challenge)
        .await
        .get("patients")
        .cloned()
        .unwrap_or_default();
    let (status, patients) = search(&smart, &challenge, "name=Synthetic").await;
    assert_eq!(StatusCode::OK, status, "{patients}");
    let ui = smart.token("ui", "system/interaction").await;
    let (status, _, encounters) = smart
        .api(
            &route(&challenge, "/patients/p-0/encounters"),
            Some(&ui),
            None,
        )
        .await;
    assert_eq!(StatusCode::OK, status, "{encounters}");
    smart.stop().await;
    Lists {
        offered,
        patients,
        encounters,
    }
}

#[tokio::test]
async fn a_list_of_one_more_than_it_shows_says_there_are_more() {
    let read = lists(Paging {
        held: SHOWN + 1,
        page: 100,
    })
    .await;
    assert_eq!(SHOWN, ids(&read.patients["patients"]).len());
    assert_eq!(json!(true), read.patients["more"]);
    assert_eq!(SHOWN, ids(&read.offered["assigned"]).len());
    assert_eq!(json!(true), read.offered["assigned_more"]);
    let encounters = ids(&read.encounters["encounters"]);
    assert_eq!(SHOWN, encounters.len());
    assert_eq!(json!(true), read.encounters["more"]);
    assert_eq!(
        Some(&format!("e-{SHOWN}").as_str()),
        encounters.first(),
        "the latest encounter is the one the cut keeps"
    );
    assert!(!encounters.contains(&"e-0"), "the oldest is left out");
}

#[tokio::test]
async fn a_list_that_shows_all_says_there_are_no_more() {
    let read = lists(Paging {
        held: SHOWN,
        page: 100,
    })
    .await;
    assert_eq!(SHOWN, ids(&read.patients["patients"]).len());
    assert_eq!(json!(false), read.patients["more"]);
    assert_eq!(SHOWN, ids(&read.offered["assigned"]).len());
    assert_eq!(json!(false), read.offered["assigned_more"]);
    assert_eq!(SHOWN, ids(&read.encounters["encounters"]).len());
    assert_eq!(json!(false), read.encounters["more"]);
}

#[tokio::test]
async fn a_server_whose_page_is_smaller_says_more_by_its_next_link() {
    let read = lists(Paging { held: 8, page: 5 }).await;
    assert_eq!(5, ids(&read.patients["patients"]).len());
    assert_eq!(json!(true), read.patients["more"]);
    assert_eq!(json!(true), read.offered["assigned_more"]);
    assert_eq!(json!(true), read.encounters["more"]);
}
