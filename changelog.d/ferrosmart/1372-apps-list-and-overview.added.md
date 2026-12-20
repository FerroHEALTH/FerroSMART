- `GET /admin/clients` lists each client with `live_grants`, how many of
  its grants still hold a live token, and `registered_at` and `changed_at`.
  The console's Apps page lists the registered apps with their kind, who
  registered them, their live grants and their status, and an app's page
  shows its registration and scope ceiling. An operator disables or enables
  an app there, and issues an app that authenticates with a client secret
  a new one, shown once (#1372).
