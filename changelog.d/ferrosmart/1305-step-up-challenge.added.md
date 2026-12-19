- A login short of the level of assurance its request needs is offered a
  stronger provider before the request is refused: with an external UI,
  FerroSMART hands it a `login` challenge whose `step_up` names the level
  reached and the level needed, listing only the providers that reach it.
  A reject of that challenge sends the app the refusal of the check
  (`access_denied` or `unmet_authentication_requirements`).
