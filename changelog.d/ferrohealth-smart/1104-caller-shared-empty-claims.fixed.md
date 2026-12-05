- `Caller::new` and `Caller::basic` no longer allocate an empty claims
  map on every call, which 0.40.0 added to every Basic request: callers
  built without claims share one map.
