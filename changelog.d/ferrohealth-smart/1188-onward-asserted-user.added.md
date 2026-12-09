- `client::onward::AssertedUser` and `Onward::assert_user`: the token
  exchange of a user the product names itself, such as the clinician a
  verified CDS Hooks client asserts. The client signs a JWT with its
  assertion key ring (`typ` `user-assertion+jwt`, `iss` the client, `sub`
  the user, `aud` the token endpoint, a `jti`, at most five minutes) and
  sends it as the `subject_token` of the JWT type with no actor token
  (RFC 8693 §2.1, §3). The issued token is refused unless its `sub` is the
  user, its `act` names the client (§4.1), its `scope` lies within the
  scope the target asks, which it must name, and its `exp` is no later
  than the assertion's; a refused exchange is a typed error and the client
  never falls back to its own credentials.
