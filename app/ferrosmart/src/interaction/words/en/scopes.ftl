# The plain words of each scope a request offers, as the interaction API
# hands them to a UI (docs/architecture.md 13.34).
scope-openid = Who you are, by OpenID Connect
scope-admin = Administer this authorization server: its apps, keys and the access people hold
scope-profile = Your profile: your name, picture and the like
scope-email = Your email address
scope-fhir-user = Who you are as a FHIR resource
scope-launch = The context of the EHR that launched the app
scope-launch-context = The { $what } in context at launch
scope-launch-role = The { $what } in context at launch, as { $label }
scope-online-access = A refresh token while you stay signed in
scope-offline-access = A refresh token that outlasts your session
scope-patient = Patient
scope-user = User
scope-system = System
scope-create = Create
scope-read = Read
scope-update = Update
scope-delete = Delete
scope-search = Search
scope-limited = { $words }, only where { $limits }
scope-limit = { $name } is { $value }
scope-expected-compartment = Expected patient, user or system, then a slash.
scope-expected-resource = Expected a resource or * between the slash and the last dot.
scope-expected-permissions = Expected the permissions after the last dot: some of c, r, u, d and s in that order, or read, write or *.
scope-extension = Access this server defines for its own use: { $scopes }

# The openEHR resources a scope names (SMART on openEHR, Scopes, Resource
# Scopes) and the wildcard over every resource.
every-resource = Every kind of data this server holds, now or later
openehr-composition = Clinical documents made with the template { $name }
openehr-compositions = Every clinical document
openehr-template = The template { $name }
openehr-templates = Every template
openehr-query = The stored query { $name }
openehr-queries = Every query, stored or written by the app

# Plain words for the FHIR resource types a scope names, shown before the
# type (SMART App Launch 2.2.0, Best Practices, Considerations for Scope
# Consent). A type without a message is shown as itself.
resource-allergyintolerance = Allergies and intolerances
resource-appointment = Appointments
resource-careplan = Care plans
resource-careteam = Care teams
resource-condition = Health problems and diagnoses
resource-coverage = Insurance
resource-device = Medical devices
resource-diagnosticreport = Test and imaging reports
resource-documentreference = Documents and letters
resource-encounter = Visits and hospital stays
resource-goal = Care goals
resource-immunization = Vaccinations
resource-location = Places of care
resource-medication = Medicines
resource-medicationadministration = Medicines given
resource-medicationdispense = Medicines dispensed
resource-medicationrequest = Prescriptions
resource-medicationstatement = Medicines taken
resource-observation = Measurements and test results
resource-organization = Organizations
resource-patient = Personal details
resource-practitioner = Care providers
resource-practitionerrole = Care providers' roles
resource-procedure = Procedures and operations
resource-relatedperson = Family and other contacts
resource-servicerequest = Referrals and orders
