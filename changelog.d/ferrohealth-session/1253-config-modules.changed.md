- Breaking: `config` is split by section. A console names
  `config::oidc::OidcSection`, `config::client::OidcSettings` and
  `config::session::{SessionSection, SessionSettings, StoreKind}` where it
  named `config::OidcSection` and the others; `config::ConfigError` keeps
  its path and gains `TwoClientAuthentications`, `Key`,
  `PrivateKeyJwtNotOffered` and `NoSigningAlgorithm`.
