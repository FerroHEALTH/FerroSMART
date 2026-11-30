- Breaking: `resource::Caller::claims` is no longer a `const fn`. A
  caller's claims are shared with the verdict a cached token is held under,
  so admitting a cached token copies none of them: about 0.8 µs less of
  the guard's work a request for a token of 1.6 KB.
