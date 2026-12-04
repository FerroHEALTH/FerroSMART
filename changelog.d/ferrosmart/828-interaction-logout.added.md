- With an external UI, the confirmation of a logout at `{issuer}/logout`
  goes to the UI as a `logout` challenge after FerroSMART's checks: accept
  ends the person's `online_access` grants and goes on to the upstream
  logout, reject keeps them. Each decision is recorded, and the return
  checks the logout cookie before the verifier is used.
