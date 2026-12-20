- `GET /admin/audit` answers the audit records that match the filters of
  `GET /audit`, newest first, paged by position with how many match, each
  with its app's name; `GET /admin/audit/{id}` answers one record with its
  `AuditEvent` and whether the Audit Record Repository took or refused it.
  Every read is itself recorded as DICOM Audit Log Used. The console's
  Audit trail page lists the records, filtered by days, event, outcome and
  app, and an event's page shows what happened, where the request came from
  and where the record went (#1301).
