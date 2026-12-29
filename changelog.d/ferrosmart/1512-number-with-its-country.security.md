- The number in an EUDI Wallet's PID is searched only in the identifier system
  of the country that issued it, and a country with none refuses the launch
  (GHSA-cqcm-vq3w-hxxj). A `fhir_user_lookup` for a wallet names a `system` that the
  wallet's `identifier_systems` gives a country, or FerroSMART does not start.
  Affected: 0.4.0 to 0.25.0, with a wallet login and a `fhir_user_lookup`.
