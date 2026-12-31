// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The run path of the `ferrosmart` binary: the command line parsed, the
//! configuration read, and each job run to its exit code.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use ferrohealth_config::loader::Loaded;
use ferrohealth_config::provenance::Provenance;
use ferrohealth_server::cli::{Common, ConfigArgs, ConfigCommand};
use ferrohealth_server::run::{Failure, Run, chain};
use ferrohealth_telemetry::section::TelemetrySection;
use ferrohealth_telemetry::telemetry::{Console, InitError, Service, Telemetry};
use ihe_atna::atna::forwarder::Forwarder;

use crate::cli::{AuditCommand, Cli, ClientCommand, Command, KeyCommand, UpstreamCommand};
use crate::config::Config;
use crate::config::settings::Settings;
use crate::server::AppState;
use crate::store::Store;
use crate::upstream::Providers;

/// How long `healthcheck` waits for the readiness answer, shorter than the
/// five seconds a container `HEALTHCHECK` commonly allows.
pub const HEALTHCHECK_TIMEOUT: Duration = Duration::from_secs(3);

/// The run path of the `ferrosmart` binary, which names it in every line it
/// writes.
pub const RUN: Run = Run::new("ferrosmart");

/// Runs the job `cli` names and returns its exit code.
///
/// # Errors
///
/// Returns the [`Failure`] of a configuration that does not resolve and of
/// a job that fails.
pub async fn dispatch(cli: Cli) -> Result<ExitCode, Failure> {
    let command = match cli.command {
        Command::Common(command) => command,
        Command::Client {
            command: ClientCommand::Apply { files },
        } => return Box::pin(apply_clients(&cli.config, &files)).await,
        Command::Client {
            command: ClientCommand::Secret { client_id },
        } => return Box::pin(rotate_secret(&cli.config, &client_id)).await,
        Command::Client {
            command:
                ClientCommand::Assertion {
                    client_id,
                    key,
                    kid,
                    aud,
                    seconds,
                },
        } => {
            let statement = crate::assertion::Statement {
                client_id: &client_id,
                audience: &aud,
                seconds,
            };
            return client_assertion(&key, kid, &statement);
        }
        Command::Subject { upstream, sub } => return subject(&cli.config, &upstream, &sub),
        Command::Upstream {
            command: UpstreamCommand::Registration { name },
        } => return registration(&cli.config, &name),
        Command::Audit {
            command: AuditCommand::Export { out },
        } => return Box::pin(export_audit(&cli.config, &out)).await,
        Command::Key {
            command: KeyCommand::Generate { algorithm, out },
        } => {
            crate::keygen::write(&algorithm, &out).map_err(|error| {
                Failure::from(error).with_context(format!("no key written to {}", out.display()))
            })?;
            return Ok(ExitCode::SUCCESS);
        }
    };
    let loaded = Config::load(&cli.config).and_then(|loaded| {
        loaded
            .settings()
            .resolve()
            .map(|settings| (loaded, settings))
    });
    let (loaded, settings) = loaded.map_err(|error| command.refused(error))?;
    match command {
        Common::Healthcheck => healthcheck(&settings).await,
        Common::Config {
            command: ConfigCommand::Check,
        } => config_check(&loaded),
        Common::Serve => {
            let telemetry = loaded.settings().telemetry.clone();
            let provenance = loaded.provenance().clone();
            Box::pin(serve(settings, provenance, telemetry)).await
        }
    }
}

/// Runs `client apply`: each file's client document written to the
/// registry by [`crate::admin::apply`], in the order given, one line per
/// client. The first file that cannot be read or is refused stops the job;
/// the clients before it stay written.
#[expect(
    clippy::print_stdout,
    reason = "the job's answer, a line per client, goes to standard output"
)]
async fn apply_clients(
    args: &ConfigArgs,
    files: &[std::path::PathBuf],
) -> Result<ExitCode, Failure> {
    let state = registry(args).await?;
    for file in files {
        let named = |context: &str| format!("{context} {}", file.display());
        let bytes = tokio::fs::read(file)
            .await
            .map_err(|error| Failure::from(error).with_context(named("cannot read")))?;
        let document: crate::admin::document::ClientDocument = serde_json::from_slice(&bytes)
            .map_err(|error| Failure::from(error).with_context(named("no client document in")))?;
        let applied = crate::admin::apply(&state, document)
            .await
            .map_err(|error| Failure::from(error).with_context(named("cannot apply")))?;
        let client = &applied.registered.client;
        let done = if applied.created {
            "created"
        } else {
            "replaced"
        };
        println!("ferrosmart: client {:?} {done}", client.client_id);
        if let Some(secret) = &applied.secret {
            println!(
                "ferrosmart: client {:?} client_secret {}",
                client.client_id,
                secrecy::ExposeSecret::expose_secret(secret)
            );
        }
        if let Some(warning) = crate::clients::unassured_public(client) {
            println!("ferrosmart: warning: {warning}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Returns the state the `client` jobs write the registry through: the
/// settings `args` name and the store, migrated.
async fn registry(args: &ConfigArgs) -> Result<AppState, Failure> {
    let settings = Config::load(args)
        .and_then(|loaded| loaded.settings().resolve())
        .map_err(Failure::refused_configuration)?;
    let store = migrated(&settings, 1).await?;
    let audit = crate::audit::Audit::new(settings.audit.observer.clone());
    Ok(AppState::new(settings, store, audit))
}

/// Runs `audit export`: every audit record of the database the configuration
/// names, as it is and with no migration run, to the new file `out`.
#[expect(
    clippy::print_stdout,
    reason = "the job's one answer goes to standard output"
)]
async fn export_audit(args: &ConfigArgs, out: &std::path::Path) -> Result<ExitCode, Failure> {
    let settings = Config::load(args)
        .and_then(|loaded| loaded.settings().resolve())
        .map_err(Failure::refused_configuration)?;
    let store = Store::connect(&settings.database_url, 1)
        .await
        .map_err(|error| Failure::not_up(error).with_context("cannot reach the database"))?;
    let audit = crate::audit::Audit::new(settings.audit.observer.clone());
    let state = AppState::new(settings, store, audit);
    let page = crate::audit_export::PAGE;
    let exported = crate::audit_export::export(&state, out, page)
        .await
        .map_err(|error| {
            Failure::from(error).with_context(format!("no complete export in {}", out.display()))
        })?;
    println!("ferrosmart: {exported} written to {}", out.display());
    Ok(ExitCode::SUCCESS)
}

/// Runs `client secret`: a new secret for the confidential symmetric client
/// `client_id`, its hash stored and the change recorded, the secret printed
/// once (RFC 7591 §3.2.1).
#[expect(
    clippy::print_stdout,
    reason = "the job's one answer goes to standard output"
)]
async fn rotate_secret(args: &ConfigArgs, client_id: &str) -> Result<ExitCode, Failure> {
    let state = registry(args).await?;
    let secret = crate::admin::issue_secret(&state, client_id)
        .await
        .map_err(|error| Failure::from(error).with_context("cannot issue the secret"))?;
    println!("{}", secrecy::ExposeSecret::expose_secret(&secret));
    Ok(ExitCode::SUCCESS)
}

/// Runs `client assertion`: the assertion `statement` makes, signed by the
/// key file `key`, on one line and nothing else.
#[expect(
    clippy::print_stdout,
    reason = "the job's one answer goes to standard output"
)]
fn client_assertion(
    key: &std::path::Path,
    kid: Option<String>,
    statement: &crate::assertion::Statement<'_>,
) -> Result<ExitCode, Failure> {
    let signed = crate::assertion::sign_with_file(key, kid, statement).map_err(|error| {
        Failure::from(error).with_context(format!("no assertion signed with {}", key.display()))
    })?;
    println!("{signed}");
    Ok(ExitCode::SUCCESS)
}

/// Reads the configuration tree `args` names, unresolved: the jobs that
/// read one upstream entry need no key, secret or database.
fn tree(args: &ConfigArgs) -> Result<crate::config::FerroSmartSection, Failure> {
    let loaded = Config::load(args).map_err(Failure::refused_configuration)?;
    Ok(loaded.settings().ferrosmart.clone())
}

/// Runs `subject`: the pairwise `sub` of the person `sub` at the provider
/// `upstream`, on one line (`docs/architecture.md` §13.6 item 9).
#[expect(
    clippy::print_stdout,
    reason = "the job's one answer goes to standard output"
)]
fn subject(args: &ConfigArgs, upstream: &str, sub: &str) -> Result<ExitCode, Failure> {
    if sub.is_empty() {
        return Err(Failure::boxed("the subject is empty"));
    }
    let section = tree(args)?;
    let subject = crate::upstream::registration::subject(&section, upstream, sub)
        .map_err(Failure::refused_configuration)?;
    println!("{subject}");
    Ok(ExitCode::SUCCESS)
}

/// Runs `upstream registration`: what the provider `name` must be
/// configured with.
#[expect(
    clippy::print_stdout,
    reason = "the job's one answer goes to standard output"
)]
fn registration(args: &ConfigArgs, name: &str) -> Result<ExitCode, Failure> {
    let section = tree(args)?;
    let registration = crate::upstream::registration::Registration::of(&section, name)
        .map_err(Failure::refused_configuration)?;
    print!("{registration}");
    Ok(ExitCode::SUCCESS)
}

/// Runs `config check`: every key printed with where it came from and every
/// secret masked, after the settings resolved, keys read included, and a
/// warning for a setting that resolves but works against the person.
#[expect(
    clippy::print_stdout,
    reason = "the job's one answer goes to standard output"
)]
fn config_check(loaded: &Loaded<Config>) -> Result<ExitCode, Failure> {
    let code = ferrohealth_server::run::config_check(loaded)?;
    println!("ferrosmart: the configuration is valid");
    Ok(code)
}

/// Runs `healthcheck` against the server this configuration describes.
#[expect(
    clippy::print_stdout,
    reason = "the job's one-line answer goes to standard output"
)]
async fn healthcheck(settings: &Settings) -> Result<ExitCode, Failure> {
    let target = ferrohealth_server::healthcheck::target(settings.server.listen);
    let base = settings.server.base_path.as_str();
    let outcome = match &settings.server.tls {
        Some(tls) => {
            let pinned = ferrohealth_server::tls::HealthcheckTls::read_of(
                tls,
                ferrohealth_server::tls::TlsKeys::SERVER,
            )
            .map_err(Failure::refused_configuration)?;
            ferrohealth_server::healthcheck::check_tls(target, base, HEALTHCHECK_TIMEOUT, &pinned)
                .await
        }
        None => ferrohealth_server::healthcheck::check(target, base, HEALTHCHECK_TIMEOUT).await,
    };
    if outcome.exit_code() == 0 {
        println!("ferrosmart: {outcome}");
        Ok(ExitCode::SUCCESS)
    } else {
        Err(Failure::boxed(outcome.to_string()))
    }
}

/// Runs `serve`: the subscriber, the state, and the server until `SIGTERM`
/// or `SIGINT`.
async fn serve(
    settings: Settings,
    provenance: Provenance,
    section: TelemetrySection,
) -> Result<ExitCode, Failure> {
    let service = Service::new("ferrosmart", env!("CARGO_PKG_VERSION")).export_crate("ferrosmart");
    let log = |error: InitError| Failure::from(error).with_context("cannot start the log");
    let telemetry = Telemetry::new(&section, service).map_err(log)?;
    telemetry
        .install(&section, &Console::detect())
        .map_err(log)?;
    ferrohealth_telemetry::panic::install_hook();
    let served = listen_and_serve(settings, provenance).await;
    if let Err(error) = telemetry.shutdown() {
        tracing::warn!(error = %chain(&error), "the telemetry did not flush");
    }
    served
}

/// Returns the store `settings` name, over at most `connections`
/// connections, with its migrations run.
async fn migrated(settings: &Settings, connections: u32) -> Result<Store, Failure> {
    let store = Store::connect(&settings.database_url, connections)
        .await
        .map_err(|error| Failure::not_up(error).with_context("cannot reach the database"))?;
    store
        .migrate()
        .await
        .map_err(|error| Failure::not_up(error).with_context("cannot migrate the database"))?;
    Ok(store)
}

/// Logs each client `[ferrosmart.token_exchange]` lets exchange a person's
/// token for more than the reads, and warns of one that does not exist or
/// whose registration does not allow what its entry does.
async fn announce_exchangers(store: &Store, settings: &Settings) -> Result<(), Failure> {
    for client_id in &settings.consent_writers {
        let known = store
            .client(client_id)
            .await
            .map_err(|error| Failure::not_up(error).with_context("cannot read a client"))?;
        if known.is_some() {
            tracing::info!(
                target: "ferrosmart::audit",
                client_id = %client_id,
                "a client may exchange a person's token for one that writes compositions"
            );
        } else {
            tracing::warn!(
                client_id = %client_id,
                "`ferrosmart.token_exchange.consent_writers` lists a client that does not exist or is disabled"
            );
        }
    }
    for ((client_id, resource), exchange) in &settings.onward_exchanges {
        let known = store
            .client(client_id)
            .await
            .map_err(|error| Failure::not_up(error).with_context("cannot read a client"))?;
        let Some(client) = known else {
            tracing::warn!(
                client_id = %client_id,
                "`ferrosmart.token_exchange.onward` lists a client that does not exist or is disabled"
            );
            continue;
        };
        if let Some(reason) = exchange.unusable_by(&client, resource, &settings.onward_resources) {
            tracing::warn!(
                client_id = %client_id,
                resource = %resource,
                reason,
                "a client cannot use its whole `ferrosmart.token_exchange.onward` entry"
            );
        }
        tracing::info!(
            target: "ferrosmart::audit",
            client_id = %client_id,
            resource = %resource,
            scopes = ?exchange.scopes,
            roles = ?exchange.roles,
            roles_left_out = ?exchange.roles_left_out,
            "a client may act for a professional at an onward resource"
        );
    }
    Ok(())
}

/// Serves the state `settings` describe until `SIGTERM` or `SIGINT`.
async fn listen_and_serve(settings: Settings, provenance: Provenance) -> Result<ExitCode, Failure> {
    settings.database_transport.warn();
    let listen = settings.server.listen;
    let section = settings.server.clone();
    let store = migrated(&settings, settings.max_connections).await?;
    let audit = crate::audit::Audit::new(settings.audit.observer.clone());
    let forwarder = settings.audit.feed.clone().map(|feed| {
        let forwarder = Forwarder::fhir_feed_from(audit.outbox(store.clone(), FEED_IDLE), feed);
        let running = tokio::spawn(Arc::clone(&forwarder).run());
        (forwarder, running)
    });
    settings
        .keys
        .refresh(&store, jiff::Timestamp::now().as_second())
        .await
        .map_err(|error| Failure::not_up(error).with_context("cannot read the signing keys"))?;
    let rotation = tokio::spawn(Arc::clone(&settings.keys).run(store.clone()));
    let sweeper = tokio::spawn(sweep(store.clone(), settings.recent_retention));
    let providers = Providers::connect(
        &settings.upstreams,
        &settings.endpoint_url(crate::authorize::CALLBACK_ROUTE),
        &settings.endpoint_url(crate::logout::end_session::END_SESSION_RETURN_ROUTE),
        settings.saml.as_ref(),
    )
    .await
    .map_err(|error| Failure::not_up(error).with_context("cannot reach an upstream provider"))?;
    let brands =
        match &settings.brand {
            Some(brands) => Some(crate::brands::publish(brands, &store).await.map_err(
                |error| {
                    Failure::not_up(error).with_context("cannot record the brands' last change")
                },
            )?),
            None => None,
        };
    for issuer in settings.assertion_issuers.values() {
        tracing::info!(
            target: "ferrosmart::audit",
            client_id = %issuer.client_id,
            audiences = ?issuer.audiences,
            scopes = ?issuer.scopes,
            subjects = ?issuer.subjects,
            "a trusted assertion issuer may exchange assertions of professionals"
        );
    }
    announce_exchangers(&store, &settings).await?;
    let mut state = AppState::new(settings, store, audit).with_provenance(provenance);
    if let Some(brands) = brands {
        state = state.with_brands(brands);
    }
    let state = Arc::new(state.with_login(providers));
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|error| Failure::from(error).with_context("cannot bind the listen address"))?;
    tracing::info!(%listen, "ferrosmart is listening");
    let lifecycle = state.lifecycle().clone();
    let app = crate::server::router(state);
    let stop = ferrohealth_server::serve::shutdown_signal();
    let served = ferrohealth_server::serve::run(listener, app, &section, lifecycle, stop).await;
    sweeper.abort();
    rotation.abort();
    // NOTE: ITI TF-2 §3.20.4.1.1, a record not yet delivered stays in the store
    // and the next start sends it.
    if let Some((forwarder, running)) = forwarder {
        forwarder.stop();
        if let Err(error) = running.await {
            tracing::warn!(error = %chain(&error), "the audit forwarder did not end cleanly");
        }
    }
    match served {
        Ok(_drained) => Ok(ExitCode::SUCCESS),
        Err(error) => {
            tracing::error!(error = %chain(&error), "the listener failed");
            Ok(ExitCode::FAILURE)
        }
    }
}

/// How long the audit forwarder waits for a record before it reads the
/// store again, which catches a record another replica stored. No
/// specification governs the value: our own design.
pub const FEED_IDLE: Duration = Duration::from_secs(5);

/// How often a replica deletes the expired assertion ids and token records.
/// No specification governs the value: our own design.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Deletes the expired rows, and the recent patients older than
/// `retention`, every [`SWEEP_INTERVAL`]; a failed sweep is logged and the
/// next one tries again.
#[expect(
    clippy::infinite_loop,
    reason = "the task runs until it is dropped, and an async fn cannot return `!`"
)]
async fn sweep(store: Store, retention: Duration) {
    let mut interval = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        interval.tick().await;
        if let Err(error) = store.sweep().await {
            tracing::warn!(error = %chain(&error), "the expired rows were not swept");
        }
        if let Err(error) = store.sweep_recent(retention).await {
            tracing::warn!(error = %chain(&error), "the lapsed recent patients were not swept");
        }
        if let Err(error) = store.sweep_lookups().await {
            tracing::warn!(error = %chain(&error), "the lapsed record lookups were not swept");
        }
    }
}
