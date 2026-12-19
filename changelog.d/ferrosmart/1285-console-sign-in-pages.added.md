- `app/ferrosmart-console`, FerroSMART's pages as a Laravel for Rust
  application with React, run as the interaction UI of 13.34. It draws the
  sign-in chooser of a `login` challenge, the logout confirmation, the
  signed-out page, the page of a lapsed request and the error pages,
  including the no-access page with the roles that would grant a scope.
  Every answer is `no-store`, refuses framing and carries a nonce CSP whose
  `form-action` admits FerroSMART.
