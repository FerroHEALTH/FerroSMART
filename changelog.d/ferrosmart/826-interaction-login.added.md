- An external UI now also chooses the identity provider a person logs in
  at. Where FerroSMART would draw its chooser, it sends the browser to the
  UI with a `login` challenge listing the providers the app may use, the
  request's `login_hint` and `ui_locales`; `POST
  {issuer}/interaction/challenges/{c}/login` with `upstream` answers
  `redirect_to`, and the return checks the request cookie before that
  provider's login begins. A provider the app may not use is
  `400 invalid_request`, recorded as `interaction-refused`.
- FerroSMART reads an authorization request's `login_hint` and passes it to
  an OpenID Connect upstream login (OpenID Connect Core 1.0 §3.1.2.1). A
  SAML 2.0 or EUDI Wallet login does not receive it, and it never names the
  person or skips a login.
