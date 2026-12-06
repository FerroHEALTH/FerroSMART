- FerroSMART refuses at start a database URL to a host on the network whose
  `sslmode` is short of `verify-full`, `require` included, naming the key
  and the mode (PostgreSQL 19 documentation, section 32.19.1); a loopback
  host and a Unix socket take any mode. The new
  `[ferrosmart.database] unverified_transport` accepts a weaker mode and
  logs a warning at every start. The quickstart and the ZITADEL example
  run PostgreSQL with TLS 1.3 alone under a development CA a one-shot
  service makes, and connect with `sslmode=verify-full`; an existing
  quickstart writes its `secrets/database_url` again with the URL the
  file's comments now give.
