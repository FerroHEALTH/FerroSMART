- The launch picker asks a professional why they open a patient's record when the openEHR server wants a
  reason (`"refusal": "refused-reason-missing"`), and looks the patient up again with the answer. It goes to
  the server in the header that the new `reason_header` of an openEHR `[[ferrosmart.resource]]` names,
  `x-access-reason` by default, and FerroSMART keeps none of it. In the interaction API such a search or
  accept is `403 reason_required`; a UI of your own sends the reason in the header `x-access-reason` of the
  search and in `reason` of the accept (#1571).
