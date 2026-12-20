- The Keycloak example and the quickstart's Keycloak overlay sign an operator
  in to the console: Keycloak's role `ferrosmart-operator`, held by the user
  `operator`, maps to `user/admin`, and the console's client document
  carries the `authorization_code` grant, its redirect URIs and `user/admin`
  in its ceiling. The Keycloak lane and the quickstart lane sign the operator
  in and read the overview, and the lane checks that the clinician gets the
  forbidden page.
