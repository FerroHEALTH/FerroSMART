# The plain words of each scope a request offers, as the interaction API
# hands them to a UI (docs/architecture.md 13.34).
scope-openid = Wie u bent, via OpenID Connect
scope-admin = Deze autorisatieserver beheren: de apps, de sleutels en de toegang van mensen
scope-profile = Uw profiel: uw naam, foto en dergelijke
scope-email = Uw e-mailadres
scope-fhir-user = Wie u bent als FHIR-resource
scope-launch = De context van het EPD dat de app startte
scope-launch-context = De { $what } in context bij de start
scope-launch-role = De { $what } in context bij de start, als { $label }
scope-online-access = Een verversingstoken zolang u bent ingelogd
scope-offline-access = Een verversingstoken dat na uw sessie blijft werken
scope-patient = Patiënt
scope-user = Gebruiker
scope-system = Systeem
scope-create = Aanmaken
scope-read = Lezen
scope-update = Wijzigen
scope-delete = Verwijderen
scope-search = Zoeken
scope-limited = { $words }, alleen waar { $limits }
scope-limit = { $name } gelijk is aan { $value }
scope-expected-compartment = Verwacht: patient, user of system, en dan een schuine streep.
scope-expected-resource = Verwacht: een resource of * tussen de schuine streep en de laatste punt.
scope-expected-permissions = Verwacht: de rechten na de laatste punt, een deel van c, r, u, d en s in die volgorde, of read, write of *.
scope-extension = Toegang die deze server voor eigen gebruik bepaalt: { $scopes }

# The openEHR resources a scope names (SMART on openEHR, Scopes, Resource
# Scopes) and the wildcard over every resource.
every-resource = Alle soorten gegevens op deze server, nu of later
openehr-composition = Klinische documenten gemaakt met het template { $name }
openehr-compositions = Alle klinische documenten
openehr-template = Het template { $name }
openehr-templates = Alle templates
openehr-query = De opgeslagen zoekvraag { $name }
openehr-queries = Alle zoekvragen, opgeslagen of door de app geschreven

# Plain words for the FHIR resource types a scope names, shown before the
# type (SMART App Launch 2.2.0, Best Practices, Considerations for Scope
# Consent). A type without a message is shown as itself.
resource-allergyintolerance = Allergieën en intoleranties
resource-appointment = Afspraken
resource-careplan = Zorgplannen
resource-careteam = Zorgteams
resource-condition = Gezondheidsproblemen en diagnoses
resource-coverage = Verzekering
resource-device = Medische hulpmiddelen
resource-diagnosticreport = Verslagen van testen en beeldvorming
resource-documentreference = Documenten en brieven
resource-encounter = Bezoeken en opnames
resource-goal = Zorgdoelen
resource-immunization = Vaccinaties
resource-location = Zorglocaties
resource-medication = Geneesmiddelen
resource-medicationadministration = Toegediende geneesmiddelen
resource-medicationdispense = Verstrekte geneesmiddelen
resource-medicationrequest = Recepten
resource-medicationstatement = Gebruikte geneesmiddelen
resource-observation = Metingen en testuitslagen
resource-organization = Organisaties
resource-patient = Persoonsgegevens
resource-practitioner = Zorgverleners
resource-practitionerrole = Functies van zorgverleners
resource-procedure = Ingrepen en operaties
resource-relatedperson = Familie en andere contacten
resource-servicerequest = Verwijzingen en aanvragen
