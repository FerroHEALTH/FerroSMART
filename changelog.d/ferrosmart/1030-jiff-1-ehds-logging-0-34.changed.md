- FerroSMART builds on jiff 1.0 and on `ehds-logging` and `ihe-atna`
  0.34.0. Each access record now carries the regulatory metadata (empty, as
  FerroSMART states no legal basis, controller or processor), the audit
  lane reads the repository's answer body beside its status, and a
  token's `jti` is recorded as the access token the user presented.
