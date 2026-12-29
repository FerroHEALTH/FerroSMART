- Breaking: `IssuerSet::serve_while_reading` replaces
  `IssuerSet::read_in_background`, and `LazyResourceServer::read_at_start`
  replaces `read_until_read`. The set runs the product's listener and beside it
  reads the issuers, each again for a bounded time while its authorization
  server is not up. A wrong answer (another issuer, metadata that does not
  parse, a certificate that does not hold, `404`) ends the start at once, where
  the old functions read again for ever. `Duration::MAX` waits without an end.
