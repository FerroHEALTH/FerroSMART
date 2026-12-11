- `client::cache::Token::scope` returns the scope a client credentials
  token was granted: the `scope` of the token response, else the scope the
  grant requested, which an omitted `scope` grants (RFC 6749 §5.1), and
  `None` when neither names one. `TokenSource::granted_scope` reads the
  held token's granted scope without sending a request, so a product can
  name each requested scope the authorization server narrowed away
  (`ScopeSet::difference`). A granted `scope` outside the RFC 6749 §3.3
  character set is refused as `TokenError::GrantedScope`.
