- The consent step can run in an integrator's own UI. With
  `[ferrosmart.interaction]` (`url`, `client_id`) FerroSMART sends the
  browser to the UI with a challenge instead of drawing its consent page.
  The UI's back end, an administrator's `private_key_jwt` client holding
  `system/interaction`, reads `GET {issuer}/interaction/challenges/{c}` (the
  app, the person's name, the `aud`, the offered scopes in the request's
  `ui_locales`, `remembered`, `remember_allowed`, `prompt` and
  `consent_text`), then posts `.../accept` with the kept `scope` and
  `remember`, or `.../reject`, and sends the browser to the `redirect_to`
  it gets back. `GET {issuer}/interaction/return` checks the one-use
  verifier and the request cookie before the code is issued. A scope
  outside the offer is `invalid_scope`, a `remember` for an app that
  registered itself is `invalid_request`, and an unknown, expired or used
  challenge is one `404`. The audit records `interaction-accepted`,
  `interaction-rejected` and `interaction-refused` name the person and the
  UI's client, and the code's `authorization-code` record names it as
  `interaction_client`. The OpenAPI document and the book's new page "Run
  your own consent UI" describe the API.
