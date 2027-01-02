- A look-up that the openEHR server refuses with `403` is shown as a refusal: the picker says that the person
  has no access to this patient, the interaction API answers `403 access_denied`, and a recent choice
  the server refuses is left out of the list. A UI of your own shows `access_denied` on a search too (#1568).
