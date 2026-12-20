- The quickstart (`compose.yaml`) runs the console image beside FerroSMART as
  its interaction UI on port 8081, with the console's `private_key_jwt` client
  applied from a client document that carries the public half of its key.
  The Keycloak and ZITADEL overlays run it in their shared network namespace.
