- `ferrosmart audit export --out <file>` writes the whole access log to a file,
  one FHIR `AuditEvent` a line. It reads the database as it is, so a site keeps
  the log of an older release before an upgrade that starts on a new database.
  The upgrade page has the steps.
