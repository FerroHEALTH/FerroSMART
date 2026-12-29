- `RelyingParty::renew` renews an earlier sign-in with its refresh token, and
  `RelyingParty::person_now` then tells who the person is now. It refuses an ID
  Token about anybody else with `OidcError::RefreshedSubject` (OpenID Connect
  Core 1.0 §12.2). Keep the refresh token of the first before you call the
  second: the provider may have spent the old one.
