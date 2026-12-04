- With an external UI, `{issuer}/manage` logs the person in and hands the
  UI a `manage` challenge bound to them: their apps and recent patients,
  `POST .../disconnect` and `POST .../forget` with the records of the
  built-in page, and `POST .../done` to end the visit. An app that holds
  nothing of the person's is `403 access_denied`. With this, every screen
  of an authorization, logout and the management page can run in the
  integrator's own UI.
