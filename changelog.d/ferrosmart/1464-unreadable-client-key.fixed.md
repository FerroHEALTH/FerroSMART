- A client's public key that FerroSMART cannot read is refused when the client
  is registered, by `ferrosmart client apply`, the admin API and dynamic
  registration (#1464). A key with a coordinate cut short was taken before, and
  every token request of that client was then refused as `invalid_client`. If
  `client apply` refuses a document it took until now, that client could not
  authenticate with the key: make the key's public half again.
- FerroSMART logs why it refuses a token request, at `warn` and by a fixed text
  that holds no value of the request (#1464).
