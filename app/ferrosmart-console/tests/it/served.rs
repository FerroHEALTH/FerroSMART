// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The routes FerroSMART serves, which every call of the console is held to.
//!
//! They are the operations of FerroSMART's own OpenAPI documents, which its suite
//! holds against what it serves, and the
//! routes `tests/served/beside.txt` names beside it. [`guard`] stands before every
//! other answer of a test server and fails the case that asked for anything
//! else, so no stub can hide a page that never works. `tests/served/served.ts`
//! holds the stub of the browser suite to the same documents. No specification
//! governs this: our own test design.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::de::IgnoredAny;
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

/// The OpenAPI documents, each with the path its routes stand below.
const DOCUMENTS: &[(&str, &str)] = &[("", include_str!("../../../ferrosmart/openapi.json"))];

/// The part of an OpenAPI document that names its operations.
#[expect(
    clippy::zero_sized_map_values,
    reason = "serde reads a JSON object as a map, never as a set"
)]
#[derive(serde::Deserialize)]
struct Document {
    paths: BTreeMap<String, BTreeMap<String, IgnoredAny>>,
}

/// One route: its method and the segments of its path.
struct Route {
    method: String,
    segments: Vec<String>,
}

impl Route {
    /// The route of `method` on `path`.
    fn new(method: &str, path: &str) -> Self {
        Self {
            method: method.to_ascii_uppercase(),
            segments: path.split('/').map(str::to_owned).collect(),
        }
    }

    /// Whether the route takes `method` on `path`; a parameter takes any one
    /// segment that is not empty.
    fn takes(&self, method: &str, path: &str) -> bool {
        self.method == method
            && self.segments.len() == path.split('/').count()
            && self
                .segments
                .iter()
                .zip(path.split('/'))
                .all(|(own, asked)| {
                    if own.starts_with('{') {
                        !asked.is_empty()
                    } else {
                        own == asked
                    }
                })
    }
}

/// The routes FerroSMART serves.
struct Served(Vec<Route>);

impl Served {
    /// Reads the documents.
    fn read() -> serde_json::Result<Self> {
        let mut routes = Vec::new();
        for (base, text) in DOCUMENTS {
            let document: Document = serde_json::from_str(text)?;
            routes.extend(document.paths.iter().flat_map(|(path, item)| {
                item.keys()
                    .map(move |method| Route::new(method, &format!("{base}{path}")))
            }));
        }
        let beside = include_str!("../served/beside.txt")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| {
                let mut words = line.split(' ');
                Some(Route::new(words.next()?, words.next()?))
            });
        routes.extend(beside);
        Ok(Self(routes))
    }

    /// Whether FerroSMART serves `method` on `path`.
    fn serves(&self, method: &str, path: &str) -> bool {
        self.0.iter().any(|route| route.takes(method, path))
    }
}

/// Fails the case whose console asks `server` for a route FerroSMART does not
/// serve. It answers before every other mock, at the first priority.
pub(crate) async fn guard(server: &MockServer) -> serde_json::Result<()> {
    let routes = Arc::new(Served::read()?);
    Mock::given(move |request: &Request| {
        !routes.serves(request.method.as_str(), request.url.path())
    })
    .respond_with(ResponseTemplate::new(404))
    .with_priority(1)
    .expect(0)
    .named("a call to a route FerroSMART does not serve")
    .mount(server)
    .await;
    Ok(())
}

#[test]
fn a_route_is_served_at_its_own_address_and_method_alone() {
    let served = Served::read().expect("the documents read");
    assert!(served.serves("GET", "/admin/clients"));
    assert!(!served.serves("GET", "/clients"));
    assert!(!served.serves("PATCH", "/admin/clients"));
}

#[test]
fn a_parameter_takes_one_segment_and_never_none() {
    let served = Served::read().expect("the documents read");
    assert!(served.serves("GET", "/admin/audit/7"));
    assert!(!served.serves("GET", "/admin/audit/"));
    assert!(!served.serves("GET", "/admin/audit/7/no/such"));
}
