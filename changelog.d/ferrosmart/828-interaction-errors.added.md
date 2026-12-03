- With an external UI, a fault that ends an authorization request in the
  browser goes to the UI as an `error` challenge in place of FerroSMART's
  fault page: the fault's code and the app, and when no role grants a
  scope, the roles that would and a `redirect_to` that returns
  `access_denied` to the app. A fault with no live request in the browser
  keeps the built-in page.
