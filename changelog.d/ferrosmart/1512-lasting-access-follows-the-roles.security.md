- Lasting access ends with the role it rests on (GHSA-r3cj-62q9-276x). A refresh asks the
  person's OpenID Connect provider again. A role they lost takes its scopes with
  it, and the last role, or the end of the login there, ends the access with
  `invalid_grant` and a `refresh-ended` audit record. Where the provider cannot
  be asked (SAML 2.0, no refresh token, no roles in its answer) the access ends
  `role_access_lifetime` after the app got it, `12h` by default. Affected: 0.2.0
  to 0.25.0, for people who hold a `[[ferrosmart.role]]`. A person with no role
  keeps the lifetimes they had.
