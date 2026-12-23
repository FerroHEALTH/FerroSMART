// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1
//! Writes the release notes Help shows, from FerroSMART's own changelog.
//!
//! A changelog this script cannot read stops the build: the generated
//! source then carries a `compile_error!` with the reason.

use std::fs;
use std::path::Path;

/// FerroSMART's changelog, beside the console it is released with.
const CHANGELOG: &str = "../ferrosmart/CHANGELOG.md";

#[expect(
    clippy::disallowed_methods,
    reason = "a build script reads what Cargo sets in its environment"
)]
fn main() {
    println!("cargo::rerun-if-changed={CHANGELOG}");
    let (Some(out), Ok(release)) = (
        std::env::var_os("OUT_DIR"),
        std::env::var("CARGO_PKG_VERSION"),
    ) else {
        println!("cargo::error=cargo set no OUT_DIR or no CARGO_PKG_VERSION");
        return;
    };
    let source = match fs::read_to_string(CHANGELOG) {
        Ok(changelog) => {
            let notes = changes(&changelog, &release);
            format!("/// The changes of this release.\npub const NOTES: &[&str] = &{notes:?};\n")
        }
        Err(error) => format!(
            "compile_error!({:?});\n/// The changes the build could not read.\npub const NOTES: &[&str] = &[];\n",
            format!("{CHANGELOG} cannot be read: {error}")
        ),
    };
    if let Err(error) = fs::write(Path::new(&out).join("notes.rs"), source) {
        println!("cargo::error=the release notes cannot be written: {error}");
    }
}

/// The changes the changelog lists for `release`, each as the first sentence
/// of its entry, or none when the changelog has no such heading yet.
fn changes(changelog: &str, release: &str) -> Vec<String> {
    let heading = format!("## [{release}]");
    let section = changelog
        .lines()
        .skip_while(|line| !line.starts_with(&heading))
        .skip(1)
        .take_while(|line| !line.starts_with("## "));
    let mut entries: Vec<String> = Vec::new();
    // Whether the lines read belong to the entry above them, which a nested
    // list, a heading and an empty line end.
    let mut open = false;
    for line in section {
        if let Some(entry) = line.strip_prefix("- ") {
            entries.push(entry.trim().to_owned());
            open = true;
        } else if let Some(rest) = line
            .strip_prefix("  ")
            .filter(|rest| open && !rest.trim_start().starts_with("- "))
            && let Some(entry) = entries.last_mut()
        {
            entry.push(' ');
            entry.push_str(rest.trim());
        } else {
            open = false;
        }
    }
    entries.iter().map(|entry| first_sentence(entry)).collect()
}

/// The text of `entry` up to its first full stop before a capital or a code
/// span, or all of it.
fn first_sentence(entry: &str) -> String {
    let end = entry.match_indices(". ").find_map(|(at, stop)| {
        let after = at.checked_add(stop.len())?;
        entry
            .get(after..)?
            .starts_with(|next: char| next.is_uppercase() || next == '`')
            .then_some(at)
    });
    match end.and_then(|at| entry.get(..=at)) {
        Some(sentence) => sentence.to_owned(),
        None => entry.to_owned(),
    }
}
