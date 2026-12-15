- SMART App Launch 2.2.0 EHR and standalone launches: `[oidc.launch]`
  names the trusted issuers, the standalone `audience` and the launch
  context scopes; `GET /launch` takes the EHR's `iss` and `launch`, refuses
  an untrusted `iss` or one whose SMART configuration names another
  authorization server, and asks with `launch`, the `launch` scope and
  `aud`; `GET /login` asks with the configured `aud` and context scopes.
  A session keeps a launch context parameter only for a context scope it
  asked for (`Session::context`), and none when it asked for none.
  Breaking: `SignedIn::from_oidc` takes the requested scopes, `OidcSection`
  has the `launch` member, and a console wires the launches with
  `SignIn::with_launch`.
