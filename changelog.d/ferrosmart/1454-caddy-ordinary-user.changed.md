- Caddy runs as an ordinary user without a capability in the HTTPS overlay
  (#1454). Its certificates live in a new volume, `caddy-state`, because the
  old one belongs to root. At the first start Caddy obtains them again; on
  localhost its CA is a new one, so export and trust its certificate again.
  Nothing reads the old volumes any more. One holds the private keys of the
  old certificates, so remove both once the new start works:
  `docker volume rm ferrosmart_caddy-data ferrosmart_caddy-roots`.
