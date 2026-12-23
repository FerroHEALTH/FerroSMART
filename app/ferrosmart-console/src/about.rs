// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! What Help states of this build: the changes of its release, as
//! `build.rs` read them from FerroSMART's changelog.

// The generated source binds `NOTES`, or refuses to compile with the reason
// the changelog could not be read.
include!(concat!(env!("OUT_DIR"), "/notes.rs"));

#[cfg(test)]
mod tests {
    use super::NOTES;

    #[test]
    fn the_build_lists_each_change_of_its_release() {
        let changelog = include_str!("../../ferrosmart/CHANGELOG.md");
        let heading = format!("## [{}]", env!("CARGO_PKG_VERSION"));
        let entries = changelog
            .lines()
            .skip_while(|line| !line.starts_with(&heading))
            .skip(1)
            .take_while(|line| !line.starts_with("## "))
            .filter(|line| line.starts_with("- "))
            .count();
        assert_eq!(entries, NOTES.len(), "one note for each entry");
        assert!(NOTES.iter().all(|note| !note.trim().is_empty()));
    }
}
