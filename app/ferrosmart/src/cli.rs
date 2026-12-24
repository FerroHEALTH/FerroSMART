// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The command line: one binary, one subcommand per job.
//!
//! `serve` runs the server, `config check` reads and resolves the
//! configuration the way `serve` would and exits, `healthcheck` asks the
//! server on this host for its readiness, `client apply` writes client
//! documents to the registry, `client secret` issues a confidential
//! symmetric client a new secret, `client assertion` signs a system's client
//! assertion, `subject` prints a person's pairwise
//! subject,
//! and `upstream registration` prints what a provider must be configured
//! with. No specification governs the command line: our own design, the
//! family's.

use clap::{Parser, Subcommand};
use ferrohealth_server::cli::{Common, ConfigArgs};

use crate::assertion::LONGEST_SECONDS;

/// The `ferrosmart` command line.
#[derive(Debug, Parser, PartialEq, Eq)]
#[command(
    name = "ferrosmart",
    version,
    about = "FerroSMART, the SMART App Launch authorization server"
)]
pub struct Cli {
    /// `--config`, the file to read in place of the one `FERROSMART_CONFIG`
    /// names, and the `--set key=value` pairs applied last.
    #[command(flatten)]
    pub config: ConfigArgs,
    /// The job to run.
    #[command(subcommand)]
    pub command: Command,
}

/// What the binary does.
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum Command {
    /// `serve`, `config check` and `healthcheck`.
    #[command(flatten)]
    Common(Common),
    /// Works on the registered clients.
    Client {
        /// The job to run.
        #[command(subcommand)]
        command: ClientCommand,
    },
    /// Prints the FerroSMART `sub` of the person `--sub` names at the
    /// provider `--upstream` names, which a resource server binds them by.
    Subject {
        /// The `[[ferrosmart.upstream]]` entry's name.
        #[arg(long)]
        upstream: String,
        /// The person's subject at that provider.
        #[arg(long)]
        sub: String,
    },
    /// Works on the upstream providers.
    Upstream {
        /// The job to run.
        #[command(subcommand)]
        command: UpstreamCommand,
    },
    /// Works on the audit records.
    Audit {
        /// The job to run.
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Works on key files.
    Key {
        /// The job to run.
        #[command(subcommand)]
        command: KeyCommand,
    },
}

/// The `audit` jobs.
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum AuditCommand {
    /// Writes every audit record to a new file, readable by its owner alone,
    /// one FHIR `AuditEvent` a line, oldest first.
    Export {
        /// The file to create.
        #[arg(long)]
        out: std::path::PathBuf,
    },
}

/// The `key` jobs.
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum KeyCommand {
    /// Writes a fresh ML-DSA private key as PKCS#8 PEM to a new file,
    /// readable by its owner alone.
    Generate {
        /// `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`.
        #[arg(long, default_value = "ML-DSA-65")]
        algorithm: String,
        /// The file to create.
        #[arg(long)]
        out: std::path::PathBuf,
    },
}

/// The `upstream` jobs.
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum UpstreamCommand {
    /// Prints what the provider `name` must be configured with.
    Registration {
        /// The `[[ferrosmart.upstream]]` entry's name.
        name: String,
    },
}

/// The `client` jobs.
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum ClientCommand {
    /// Writes each file's client document to the registry, creating the
    /// client or replacing the one with its `client_id`.
    Apply {
        /// The files, each one JSON client document.
        #[arg(required = true)]
        files: Vec<std::path::PathBuf>,
    },
    /// Issues the confidential symmetric client `client_id` a new secret and
    /// prints it once (RFC 7591 §3.2.1).
    Secret {
        /// The client.
        client_id: String,
    },
    /// Signs one client assertion with a private key file and prints it: the
    /// `client_assertion` of one request to the token endpoint. It reads no
    /// configuration and asks no server.
    Assertion {
        /// The client, whose `client_id` is the assertion's `iss` and `sub`.
        #[arg(long)]
        client_id: String,
        /// The private key, a PEM file: RSA, EC (P-256 or P-384), Ed25519 or
        /// ML-DSA.
        #[arg(long)]
        key: std::path::PathBuf,
        /// The `kid` the client registered the key under; its RFC 7638
        /// thumbprint when not given.
        #[arg(long)]
        kid: Option<String>,
        /// The server the assertion is for: its token endpoint, or its issuer.
        #[arg(long)]
        aud: String,
        /// How many seconds it lives, at most 300.
        #[arg(long, default_value_t = LONGEST_SECONDS,
              value_parser = clap::value_parser!(u16).range(1..=i64::from(LONGEST_SECONDS)))]
        seconds: u16,
    },
}

#[cfg(test)]
mod tests {
    use super::{AuditCommand, Cli, ClientCommand, Command, KeyCommand, UpstreamCommand};
    use clap::{CommandFactory, Parser};
    use ferrohealth_server::cli::{Common, ConfigCommand};

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn an_assertion_lives_five_minutes_at_most() {
        let parsed = |seconds: &str| {
            Cli::try_parse_from([
                "ferrosmart",
                "client",
                "assertion",
                "--client-id",
                "first-system",
                "--key",
                "key.pem",
                "--aud",
                "https://smart.example.org/token",
                "--seconds",
                seconds,
            ])
        };
        assert!(parsed("300").is_ok(), "five minutes");
        for refused in ["301", "0"] {
            assert!(parsed(refused).is_err(), "{refused} seconds");
        }
    }

    #[test]
    fn every_job_parses() {
        for (args, command) in [
            (vec!["ferrosmart", "serve"], Command::Common(Common::Serve)),
            (
                vec!["ferrosmart", "config", "check"],
                Command::Common(Common::Config {
                    command: ConfigCommand::Check,
                }),
            ),
            (
                vec!["ferrosmart", "healthcheck"],
                Command::Common(Common::Healthcheck),
            ),
            (
                vec!["ferrosmart", "client", "apply", "admin.json", "app.json"],
                Command::Client {
                    command: ClientCommand::Apply {
                        files: vec!["admin.json".into(), "app.json".into()],
                    },
                },
            ),
            (
                vec!["ferrosmart", "key", "generate", "--out", "backend.pem"],
                Command::Key {
                    command: KeyCommand::Generate {
                        algorithm: String::from("ML-DSA-65"),
                        out: "backend.pem".into(),
                    },
                },
            ),
            (
                vec!["ferrosmart", "audit", "export", "--out", "log.ndjson"],
                Command::Audit {
                    command: AuditCommand::Export {
                        out: "log.ndjson".into(),
                    },
                },
            ),
            (
                vec!["ferrosmart", "client", "secret", "portal"],
                Command::Client {
                    command: ClientCommand::Secret {
                        client_id: String::from("portal"),
                    },
                },
            ),
            (
                vec![
                    "ferrosmart",
                    "subject",
                    "--upstream",
                    "idp",
                    "--sub",
                    "248289761001",
                ],
                Command::Subject {
                    upstream: String::from("idp"),
                    sub: String::from("248289761001"),
                },
            ),
            (
                vec!["ferrosmart", "upstream", "registration", "idp"],
                Command::Upstream {
                    command: UpstreamCommand::Registration {
                        name: String::from("idp"),
                    },
                },
            ),
        ] {
            let parsed = Cli::try_parse_from(&args).expect("the job parses");
            assert_eq!(command, parsed.command, "{args:?}");
        }
        let parsed = Cli::try_parse_from(["ferrosmart", "serve", "--config", "smart.toml"])
            .expect("the job parses");
        assert_eq!(Some("smart.toml".into()), parsed.config.config);
    }
}
