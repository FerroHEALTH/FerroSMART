- FerroSMART moves to ferrohealth-server 0.16: a request the server stack
  refuses (a body over `body_limit` or one that did not arrive in time, a
  handler past `request_timeout`, a caller over `caller_rate`) is answered
  with RFC 9457 problem details (`application/problem+json`, an
  `about:blank` problem with the refusal's reason as its `detail` and the
  request id as a `urn:uuid:` `instance`), where the body was the reason as
  plain text. The audit feed builds on ihe-atna and ehds-logging 0.40.0, on
  `fhir-types` 0.8, and the tests on `ferrobridge-validator` 0.31, which
  pins `fhir-types` 0.7; nothing the feed sends changes.
