- An external UI can offer the EUDI Wallet login. Choosing the wallet in
  the `login` challenge answers the link that invokes the wallet on the
  same device (and FerroSMART's Digital Credentials API page where the
  entry offers it) in place of `redirect_to`; the challenge reports the
  presentation as `waiting` or `presented`, and the wallet's way back is
  checked against the request cookie. The presentation checks are
  unchanged. No QR code or cross-device flow is offered for a remote login
  (HAIP 1.0 §5.1; OpenID4VP 1.0 §14.2).
