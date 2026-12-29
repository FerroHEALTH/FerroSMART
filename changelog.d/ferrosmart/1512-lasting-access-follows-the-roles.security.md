- Lasting access ends with the role it rests on (GHSA-r3cj-62q9-276x). A refresh asks the
  person's OpenID Connect provider again. A role they lost takes its scopes with
  it, and the last role, or the end of the login there, ends the access with
  `invalid_grant` and a `refresh-ended` audit record. Where the provider cannot
  be asked (SAML 2.0, no refresh token) the access ends `role_access_lifetime`
  after the login, `12h` by default. A
  person with no role keeps the lifetimes they had. A trusted issuer's assertion
  is exchanged on such access within the same time.
