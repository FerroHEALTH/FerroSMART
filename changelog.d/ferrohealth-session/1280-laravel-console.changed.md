- Breaking: `ferrohealth-session` serves a Laravel for Rust console and no
  longer depends on `ferrohealth-ui`. `lifetime::Left` is the crate's own
  type, so `Session::left()` and `Sessions::left()` return it; a console
  that named `ferrohealth_ui::view::session::Left` names
  `ferrohealth_session::lifetime::Left`, with the same `idle` and
  `absolute` seconds on the wire. `routes::keep_session` is replaced by
  `routes::SessionLayer`, a tower layer: an axum console writes
  `.layer(SessionLayer::new(sign_in.clone()))` where it wrote
  `axum::middleware::from_fn_with_state(sign_in.clone(), keep_session::<P>)`,
  and a Laravel for Rust 0.4 console appends
  `laravel::http::layer(SessionLayer::new(sign_in))` to its `web` group. The
  handlers `login`, `launch`, `callback`, `logout` and `watch` are public
  and read the `SignIn` from the request's extensions, so a page that took
  `State<SignIn<P>>` takes `Extension<SignIn<P>>`. `Stopped::code` names
  why a sign-in stopped, for a console that draws it as an Inertia page.
  A console moves from `=0.44.0` to `=0.45.0`.
