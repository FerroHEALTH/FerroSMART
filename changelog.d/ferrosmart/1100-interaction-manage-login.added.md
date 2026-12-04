- With an external UI, the management visit's choice of an identity
  provider is a `login` challenge too: its `client` is `null`, and it
  offers every provider `/manage` offers. The return checks the request
  cookie before the chosen provider's login begins.
