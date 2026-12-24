// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `ferrosmart audit export` over a real PostgreSQL (#1483): every record
//! once, oldest first and as the store holds it, the export's own among
//! them. No specification governs the command: our own design.

use ferrosmart::audit_export::{ExportError, export};
use ferrosmart::server::AppState;
use serde_json::Value;

use crate::introspection::Server;
use crate::support::{RESOURCE, all_records, audit, events};

/// Returns the state the job reads the store of `server` through.
fn state(server: &Server) -> AppState {
    let settings = server.settings();
    AppState::new(settings.clone(), server.store.clone(), audit(settings))
}

#[tokio::test]
#[expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]
async fn every_record_is_written_once_oldest_first_across_pages() {
    let server = Server::start().await;
    for _ in 0..4 {
        server.token("export", "system/Patient.rs", RESOURCE).await;
    }
    let folder = tempfile::tempdir().expect("a folder");
    let out = folder.path().join("access-log.ndjson");
    let exported = export(&state(&server), &out, 2).await.expect("exports");
    let stored = all_records(&server.store).await;
    let text = std::fs::read_to_string(&out).expect("the file");
    let written: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("one resource a line"))
        .collect();
    assert_eq!(stored, written, "each once, in order and as stored");
    assert_eq!(u64::try_from(written.len()).ok(), Some(exported.records));
    assert!(exported.first <= exported.last, "{exported}");
    assert_eq!(
        Some("audit-log-used"),
        events(&written).last().map(String::as_str),
        "the export is recorded too"
    );
    server.stop().await;
}

#[tokio::test]
async fn a_file_that_exists_is_left_as_it_is_and_nothing_is_recorded() {
    let server = Server::start().await;
    let folder = tempfile::tempdir().expect("a folder");
    let out = folder.path().join("access-log.ndjson");
    std::fs::write(&out, "an older export").expect("written");
    let before = all_records(&server.store).await.len();
    let refused = export(&state(&server), &out, 2).await;
    assert!(
        matches!(refused, Err(ExportError::Create(_))),
        "{refused:?}"
    );
    assert_eq!(
        "an older export",
        std::fs::read_to_string(&out).expect("the file")
    );
    assert_eq!(before, all_records(&server.store).await.len());
    server.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn the_file_is_readable_by_its_owner_alone() {
    use std::os::unix::fs::PermissionsExt as _;
    let server = Server::start().await;
    let folder = tempfile::tempdir().expect("a folder");
    let out = folder.path().join("access-log.ndjson");
    export(&state(&server), &out, 2).await.expect("exports");
    let mode = std::fs::metadata(&out).expect("the file").permissions();
    assert_eq!(0o600, mode.mode() & 0o777);
    server.stop().await;
}
