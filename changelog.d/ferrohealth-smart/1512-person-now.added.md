- `RelyingParty::person_now` asks the provider who the person of an earlier
  sign-in is now, by their refresh token, and refuses an ID Token about anybody
  else with `OidcError::RefreshedSubject` (OpenID Connect Core 1.0 §12.2).
