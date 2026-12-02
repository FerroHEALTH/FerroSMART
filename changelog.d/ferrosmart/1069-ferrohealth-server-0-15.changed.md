- FerroSMART moves to ferrohealth-server 0.15: a request whose handler is
  still running at `request_timeout` is answered `503 Service Unavailable`,
  where it was answered `408`, which RFC 9110 §15.5.9 keeps for a request
  whose body did not arrive in time; a client that repeated a timed-out
  write on `408` sees `503` now. A handler panic is answered with RFC 9457
  problem details (`application/problem+json`). The audit feed forwarder
  honours a repository's `Retry-After` (ihe-atna 0.38.1, ehds-logging
  0.38.1).
