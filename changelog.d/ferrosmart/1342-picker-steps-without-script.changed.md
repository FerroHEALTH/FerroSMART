- The console's patient and encounter steps are server state: the search,
  the chosen patient and the chosen encounter are each a form posted to
  the consent page's own address, answered with the next step, so a
  browser that runs no script walks the whole launch picker. The chosen
  patient travels sealed to the challenge, the patient's id never reaches
  the browser, and no patient detail reaches a URL.
