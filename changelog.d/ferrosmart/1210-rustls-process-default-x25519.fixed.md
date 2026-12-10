- A client FerroSMART builds over the rustls defaults, reqwest's default
  client included, falls back to X25519 again with a peer that lacks
  X25519MLKEM768, where rustls 0.23.48 made it agree on P-384. FerroSMART
  takes `ferrohealth-server` 0.16.5, whose `run::Run` installs the family
  provider as the rustls process default, and `ferrohealth-telemetry` 0.6.4.
