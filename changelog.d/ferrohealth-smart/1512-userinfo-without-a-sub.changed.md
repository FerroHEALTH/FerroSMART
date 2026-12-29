- `RelyingParty::userinfo` answers `OidcError::UserInfoBody` for a UserInfo
  Response that names no `sub` (OpenID Connect Core 1.0 §5.3.2), and
  `OidcError::UserInfoSubject` only for one about another person. Both refuse it.
