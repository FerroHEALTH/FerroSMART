// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `ferrosmart audit export`: every audit record written out to a file, for a
//! site that keeps them when the database does not stay
//! (`docs/architecture.md` §13.2).
//!
//! A release that changes the schema starts on a new database, and the records
//! go with the old one. Regulation (EU) 2025/327 Art 9(2) has the information
//! on access to a person's electronic health data available for at least three
//! years from each date of access. The file holds one FHIR
//! `AuditEvent` a line, the form of the FHIR Bulk Data Access export
//! (`application/fhir+ndjson`), as the store holds it, oldest first. The job
//! reads the database as it is and migrates nothing, so a newer release reads
//! the records an older one kept. No specification governs the command: our own
//! design.

use std::io::Write as _;
use std::path::Path;

use crate::audit::RecordFailure;
use crate::audit_log::{Reader, record_read};
use crate::server::AppState;
use crate::store::StoreError;

/// How many records are held in memory at one time.
pub const PAGE: i64 = 1000;

/// The endpoint the export's own record names.
const NAMED: &str = "/audit";

/// Why the records were not all written.
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    /// The file exists, or cannot be created.
    #[error("the file cannot be created")]
    Create(#[source] std::io::Error),
    /// The export could not be recorded, so nothing was read.
    #[error("the export could not be recorded")]
    Record(#[source] RecordFailure),
    /// The records could not be read.
    #[error("the records could not be read; the file is not complete")]
    Read(#[source] StoreError),
    /// The file could not be written.
    #[error("the file could not be written; it is not complete")]
    Write(#[source] std::io::Error),
}

/// What was written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Exported {
    /// How many records.
    pub records: u64,
    /// When the oldest was recorded, as RFC 3339.
    pub first: Option<String>,
    /// When the newest was recorded, as RFC 3339.
    pub last: Option<String>,
}

impl std::fmt::Display for Exported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} audit records", self.records)?;
        match (&self.first, &self.last) {
            (Some(first), Some(last)) => write!(f, ", from {first} to {last}"),
            _ => Ok(()),
        }
    }
}

/// Writes every audit record of `state`'s store to `out`, a file that must
/// not exist, readable by its owner alone, `page` records at a time.
///
/// The export is recorded first, as every read of the records is (DICOM
/// PS3.15 A.5.3.2, Audit Log Used), so it holds its own record too.
///
/// # Errors
///
/// Returns the [`ExportError`] that says whether the file was begun.
pub async fn export(state: &AppState, out: &Path, page: i64) -> Result<Exported, ExportError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(out).map_err(ExportError::Create)?;
    let mut file = std::io::BufWriter::new(file);
    let job = Reader {
        client_id: None,
        subject: None,
    };
    let from = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let details = vec![("export", String::from("every record, to a file"))];
    record_read(state, job, from, NAMED, details)
        .await
        .map_err(ExportError::Record)?;
    let mut exported = Exported::default();
    let mut after = 0;
    loop {
        let read = state
            .store()
            .audit_after(after, page)
            .await
            .map_err(ExportError::Read)?;
        let Some(end) = read.last() else {
            break;
        };
        after = end.seq;
        exported.last = Some(end.recorded_at.clone());
        for record in &read {
            exported
                .first
                .get_or_insert_with(|| record.recorded_at.clone());
            exported.records = exported.records.saturating_add(1);
            writeln!(file, "{}", record.document).map_err(ExportError::Write)?;
        }
    }
    file.flush().map_err(ExportError::Write)?;
    file.get_ref().sync_all().map_err(ExportError::Write)?;
    Ok(exported)
}
