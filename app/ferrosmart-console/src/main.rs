// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The `ferrosmart-console` binary: it reads the console's file and runs
//! the Laravel for Rust app. Two jobs run before any of that:
//! `healthcheck`, the image's probe, and `config check`, which checks the
//! file and exits without reaching FerroSMART.

use std::process::ExitCode;

fn main() -> ExitCode {
    let job: Vec<String> = std::env::args().skip(1).take(2).collect();
    match job
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["healthcheck"] => app::healthcheck::probe(),
        ["config", "check"] => {
            match app::config::Config::load().and_then(|config| config.resolve()) {
                Ok(_) => ExitCode::SUCCESS,
                Err(error) => report(&error),
            }
        }
        _ => match app::console::boot().and_then(app::console::run) {
            Ok(code) => code,
            Err(error) => report(&error),
        },
    }
}

#[expect(
    clippy::print_stderr,
    reason = "a binary that cannot start says why on its standard error before any log runs"
)]
fn report(error: &app::config::error::Error) -> ExitCode {
    eprintln!("ferrosmart-console: {error}");
    for cause in std::iter::successors(std::error::Error::source(error), |cause| cause.source()) {
        eprintln!("  {cause}");
    }
    ExitCode::FAILURE
}
