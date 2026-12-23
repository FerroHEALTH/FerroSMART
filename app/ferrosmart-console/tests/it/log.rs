// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The console's log names the route's template and never the path, the
//! query or an id in either, whatever the answer and whatever the filter. The
//! line of a failure names its request by id.

use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use ferrohealth_telemetry::telemetry::{Console as Terminal, Service, Telemetry};
use http::StatusCode;
use laravel::config::logging::Logging;
use laravel::testing::MakesHttpRequests as _;
use tracing_subscriber::layer::SubscriberExt as _;

use crate::apps::mount_registry;
use crate::operator::{SESSION_COOKIE, operator_console, signed_in};

/// The id every request names, invented.
const NAMED: &str = "Qz7-named-in-the-path";

/// What the log wrote.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl Lines {
    fn text(&self) -> String {
        let written = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&written).into_owned()
    }
}

impl io::Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The log at `level` in `format`, written to the lines it returns, for as
/// long as the guard lives.
fn log(format: &str, level: &str) -> (Lines, tracing::subscriber::DefaultGuard) {
    let logging: Logging = laravel::Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("LOG_FORMAT", format), ("LOG_LEVEL", level)])
        .create()
        .config()
        .logging
        .clone();
    let section = app::log::section(&logging).expect("the level is a filter");
    let lines = Lines::default();
    let written = lines.clone();
    let layers = Telemetry::new(&section, Service::new("console", "0.0.0"))
        .expect("the log builds")
        .layers(&section, &Terminal::new(false, None), move || {
            written.clone()
        })
        .expect("the layers build");
    let subscriber = tracing_subscriber::registry().with(layers.layers);
    (lines, tracing::subscriber::set_default(subscriber))
}

#[tokio::test]
async fn no_line_names_a_path_a_query_or_an_id_in_either() {
    for format in ["json", "text"] {
        let (console, provider) = operator_console().await;
        let (_, session) = signed_in(&console, &provider, "openid user/admin").await;
        let (lines, _logging) = log(format, "trace");
        // FerroSMART answers no client yet, so the first read fails; the second finds no such app.
        for mounted in [false, true] {
            if mounted {
                mount_registry(&console.smart).await;
            }
            for path in [
                format!("/apps/{NAMED}?tab={NAMED}"),
                format!("/audit/{NAMED}"),
                format!("/nowhere/{NAMED}?q={NAMED}"),
                format!("/apps?q={NAMED}"),
            ] {
                console
                    .app
                    .get(&path)
                    .cookie(SESSION_COOKIE, &session)
                    .await;
            }
        }
        let signed_out = console.app.get(format!("/apps/{NAMED}")).await;
        assert_ne!(signed_out.status(), StatusCode::OK, "{format}");

        let text = lines.text();
        assert!(!text.contains("Qz7"), "{format}: {text}");
        for route in ["/apps/{client_id}", "/audit/{id}", "/{fallback}", "/apps"] {
            assert!(text.contains(route), "{format}: {route}: {text}");
        }
        assert!(text.contains("request_id"), "{format}: {text}");
    }
}

/// A handler that fails with an error that has a cause.
async fn broken() -> laravel::Result<&'static str> {
    let cause = io::Error::other("the invented disk is full");
    Err(laravel::Error::from(cause).context("the invented page has no data"))
}

#[tokio::test]
async fn a_failure_is_one_line_with_the_id_of_its_request() {
    let application = laravel::Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("SESSION_DRIVER", "memory"), ("CACHE_STORE", "memory")])
        .with_errors(|errors, _| {
            errors.report_all(app::log::error_line);
        })
        .with_middleware(|middleware, _| {
            middleware.prepend(app::log::keep_request_id);
            middleware.web(|web| {
                web.append(app::log::request_line);
            });
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/broken/{name}", broken);
            });
        })
        .create();
    for format in ["json", "text"] {
        let (lines, _logging) = log(format, "info");
        application
            .get(format!("/broken/{NAMED}?q={NAMED}"))
            .header("x-request-id", "synthetic-request-1")
            .await
            .assert_status(StatusCode::INTERNAL_SERVER_ERROR);
        let text = lines.text();
        assert!(!text.contains("Qz7"), "{format}: {text}");
        let failures: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("the invented page has no data"))
            .collect();
        assert_eq!(failures.len(), 1, "{format}: {text}");
        for part in ["synthetic-request-1", "the invented disk is full"] {
            assert!(failures.concat().contains(part), "{format}: {part}: {text}");
        }
        let named = text
            .lines()
            .filter(|line| line.contains("synthetic-request-1"));
        assert_eq!(named.count(), 2, "{format}: the request's line too: {text}");
    }
}

#[test]
fn the_level_is_the_operators_and_the_frameworks_request_line_stays_off() {
    let (lines, _logging) = log("json", "laravel::request=trace,app=warn");
    tracing::error!(target: "laravel::request", "Qz7line");
    tracing::info!(target: "app::quiet", "Qz7quiet");
    tracing::warn!(target: "app::heard", "Qz7heard");
    let text = lines.text();
    assert!(
        !text.contains("Qz7line") && !text.contains("Qz7quiet"),
        "{text}"
    );
    assert!(text.contains("Qz7heard"), "{text}");
}
