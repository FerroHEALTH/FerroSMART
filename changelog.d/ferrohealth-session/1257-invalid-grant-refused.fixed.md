- An `invalid_grant` answer from the token endpoint to the code exchange, a
  code that expired or a verifier that does not match it, ends the sign-in
  as `Stopped::Rejected` (401) and `Stopped::retry` offers a fresh sign-in;
  it was `NotCompleted` (502), which named the provider as failing
  (RFC 6749 §5.2, RFC 7636 §4.6). Breaking: `Stopped::retry` is no longer
  a `const fn`.
