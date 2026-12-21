- The admin API reads the scopes, the roles and the consent words:
  `GET /admin/scopes` answers each scope FerroSMART can grant in plain
  words, with the roles and clients that admit it and how many live grants
  hold it; `GET /admin/roles` answers each configured role with its scopes
  and the claims each provider reads roles from; and
  `GET /admin/clients/{client_id}/consent?role=` answers the scopes the
  consent page offers a person with that role.
