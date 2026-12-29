- `RelyingParty::renew` renews an earlier sign-in with its refresh token, and
  `RelyingParty::person_now` then tells who the person is now. It refuses an ID
  Token about anybody else with `OidcError::RefreshedSubject` (OpenID Connect
  Core 1.0 §12.2), and hands the UserInfo Response over as its own result. Keep
  the refresh token of the first before you call the second: the provider may
  have spent the old one.
- `OidcError::is_unanswered` says that the provider gave no answer: the request
  never completed, or it answered with a server error, a `408` or a `429`. `roles::carried` says
  whether a claim set holds a role claim, one that names no role included.
