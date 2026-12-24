- A release alone leads to a first sign-in. `compose.keycloak.yaml` is a file
  of the release and holds its realm and its example app, and
  `docker compose run --rm setup` makes every secret and the console's client
  document in a container, so the quickstart is the same on Linux, macOS and
  Windows and needs neither `openssl` nor the release binary. CI starts the
  quickstart from an empty folder with the files the release attaches.
