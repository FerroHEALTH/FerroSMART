- The admin API lists what FerroSMART holds across every person, a page
  at a time: `GET /admin/people`, `/admin/grants`, `/admin/access-tokens`,
  `/admin/refresh-tokens` and `/admin/sessions`, never a token, a hash or
  the provider's own subject for a person.
