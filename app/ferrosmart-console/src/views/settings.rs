// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The settings the Settings page shows, read from `GET /admin/settings`
//! (`docs/architecture.md` 13.27).
//!
//! FerroSMART answers no secret, so each value passes to the page as read.
//! No specification governs the page: our own design.

use serde::{Deserialize, Serialize};

/// A setting's value: text, a number of seconds, a switch or a list.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum SettingValue {
    /// A switch.
    Switch(bool),
    /// A duration in seconds.
    Seconds(u64),
    /// Text.
    Text(String),
    /// A list of scopes.
    List(Vec<String>),
}

/// Where a setting's value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SettingSource {
    /// The default.
    Default,
    /// The configuration file.
    File,
    /// An environment variable.
    Environment,
    /// A `--set` argument.
    Set,
}

/// One setting.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Setting {
    /// The dotted configuration key.
    pub key: String,
    /// Its value; none when it is unset.
    pub value: Option<SettingValue>,
    /// Where the value came from.
    pub source: SettingSource,
}

/// `GET /admin/settings`.
#[derive(Debug, Clone, Deserialize)]
pub struct Settings {
    /// Each setting, in FerroSMART's order.
    pub settings: Vec<Setting>,
}

#[cfg(test)]
mod tests {
    use super::{SettingSource, SettingValue, Settings};

    #[test]
    fn each_value_reads_as_its_own_kind() {
        let read: Settings = serde_json::from_str(
            r#"{"settings": [
                {"key": "a", "value": 300, "source": "default"},
                {"key": "b", "value": true, "source": "file"},
                {"key": "c", "value": "x", "source": "environment"},
                {"key": "d", "value": ["s"], "source": "set"},
                {"key": "e", "value": null, "source": "default"}
            ]}"#,
        )
        .expect("the settings read");
        let values: Vec<_> = read.settings.iter().map(|row| row.value.clone()).collect();
        assert_eq!(
            vec![
                Some(SettingValue::Seconds(300)),
                Some(SettingValue::Switch(true)),
                Some(SettingValue::Text(String::from("x"))),
                Some(SettingValue::List(vec![String::from("s")])),
                None,
            ],
            values
        );
        assert_eq!(SettingSource::Set, read.settings[3].source);
    }
}
