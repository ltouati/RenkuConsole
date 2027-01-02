// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use renku_kit::{
    detect_system_locale, format_localized_single_pass, read_bounded_file_nofollow, user_home_dir,
};
use std::collections::HashMap;
use std::path::PathBuf;

pub const APP_SIGNATURE: &str = "application/x-vnd.RenkuOS-Console";
const MAX_CATALOG_BYTES: usize = 256 * 1024;

const EN_CATKEYS: &str = include_str!("../data/catalogs/en.catkeys");
const FR_CATKEYS: &str = include_str!("../data/catalogs/fr.catkeys");
const DE_CATKEYS: &str = include_str!("../data/catalogs/de.catkeys");
const ES_CATKEYS: &str = include_str!("../data/catalogs/es.catkeys");
const JA_CATKEYS: &str = include_str!("../data/catalogs/ja.catkeys");

fn embedded_catkeys_for(lang: &str) -> &'static str {
    match lang {
        "fr" => FR_CATKEYS,
        "de" => DE_CATKEYS,
        "es" => ES_CATKEYS,
        "ja" => JA_CATKEYS,
        _ => EN_CATKEYS,
    }
}

#[derive(Debug, Clone, Default)]
pub struct Catalog {
    entries: HashMap<String, String>,
}

impl Catalog {
    /// Load the embedded `.catkeys` catalog for `lang` (`en`/`fr`/`de`/`es`/`ja`),
    /// falling back to English for unsupported language codes.
    pub fn embedded_for(lang: &str) -> Self {
        Self::parse(embedded_catkeys_for(lang))
    }

    /// Resolve active UI locale via `renku_kit::detect_system_locale` (explicit override
    /// → `LC_ALL`/`LC_MESSAGES`/`LANG` → Haiku `HMF1` `Locale settings` → `"en"`),
    /// load the embedded catalog, and overlay any system/user disk `.catkeys` overrides.
    pub fn load_for_locale(locale: Option<&str>) -> Self {
        let detected = detect_system_locale(locale);
        let lang = match detected.as_str() {
            "fr" | "de" | "es" | "ja" | "en" => detected.as_str(),
            _ => "en",
        };

        let mut catalog = Self::embedded_for(lang);
        let candidates = [
            PathBuf::from(format!(
                "/boot/system/data/locale/catalogs/{APP_SIGNATURE}/{lang}.catkeys"
            )),
            user_home_dir("/boot/home").join(format!(
                "config/data/locale/catalogs/{APP_SIGNATURE}/{lang}.catkeys"
            )),
        ];
        for path in &candidates {
            if let Ok(raw) = read_bounded_file_nofollow(path, MAX_CATALOG_BYTES) {
                catalog.merge_from(&raw);
            }
        }
        catalog
    }

    pub fn parse(content: &str) -> Self {
        let mut catalog = Self::default();
        catalog.merge_from(content);
        catalog
    }

    /// Overlay non-empty entries from a `.catkeys` payload onto this catalog,
    /// preserving any existing embedded keys that are absent from the overlay.
    pub fn merge_from(&mut self, content: &str) {
        for line in content.lines().skip(1) {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() == 4 && !parts[3].is_empty() {
                self.entries
                    .insert(parts[0].to_string(), parts[3].to_string());
            }
        }
    }

    pub fn tr<'a>(&'a self, key: &'a str) -> &'a str {
        self.entries.get(key).map(String::as_str).unwrap_or(key)
    }

    /// Translate `key` and substitute placeholders in a single pass via
    /// `renku_kit::format_localized_single_pass` (preventing placeholder injection).
    pub fn tr_fmt(&self, key: &str, pairs: &[(&str, &str)]) -> String {
        format_localized_single_pass(self.tr(key), pairs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn parse_keys(content: &str) -> BTreeSet<String> {
        content
            .lines()
            .skip(1)
            .filter_map(|line| {
                let parts: Vec<&str> = line.split('\t').collect();
                if parts.len() == 4 && !parts[3].is_empty() {
                    Some(parts[0].to_string())
                } else {
                    None
                }
            })
            .collect()
    }

    #[test]
    fn parses_catkeys_and_falls_back_on_missing_or_empty() {
        let cat = Catalog::parse(
            "1\tfr\tapplication/x-vnd.RenkuOS-Console\t0\n\
             Streaming\tConsole\t\tEn direct\n\
             EmptyKey\tConsole\t\t\n",
        );
        assert_eq!(cat.tr("Streaming"), "En direct");
        assert_eq!(cat.tr("EmptyKey"), "EmptyKey");
        assert_eq!(cat.tr("Missing"), "Missing");
    }

    #[test]
    fn all_five_embedded_catalogs_are_complete_and_jargon_free() {
        let en_keys = parse_keys(EN_CATKEYS);
        assert!(en_keys.len() >= 70, "en.catkeys must contain all app strings");
        assert!(en_keys.contains("Console"));
        assert!(en_keys.contains("Export Structured Log…"));
        assert!(en_keys.contains("Previous System Log"));
        assert!(en_keys.contains("Showing {shown} of {total} entries • {size} in memory"));
        assert!(en_keys.contains("{team} (PID {pid})"));
        assert!(en_keys.contains("File dialog is unavailable"));
        assert!(!en_keys.contains("Export as JSONL…"));
        assert!(!en_keys.contains("Previous Syslog"));

        for (lang, raw) in [
            ("fr", FR_CATKEYS),
            ("de", DE_CATKEYS),
            ("es", ES_CATKEYS),
            ("ja", JA_CATKEYS),
        ] {
            let keys = parse_keys(raw);
            assert_eq!(
                keys, en_keys,
                "{lang}.catkeys key set diverged from en.catkeys"
            );
            assert!(
                !raw.contains("JSONL"),
                "{lang}.catkeys must not contain raw JSONL jargon"
            );
        }
    }

    #[test]
    fn load_for_locale_uses_detect_system_locale_and_embedded_catalogs() {
        let fr = Catalog::load_for_locale(Some("fr-FR.UTF-8"));
        assert_eq!(fr.tr("Console"), "Console");
        assert_eq!(fr.tr("Streaming"), "En direct");
        assert_eq!(fr.tr("Export Structured Log…"), "Exporter le journal structuré…");
        assert_eq!(fr.tr("Previous System Log"), "Journal système précédent");
        assert_eq!(
            fr.tr("File dialog is unavailable"),
            "Boîte de dialogue de fichiers indisponible"
        );

        let de = Catalog::load_for_locale(Some("de_DE"));
        assert_eq!(de.tr("Console"), "Konsole");
        assert_eq!(de.tr("Warning"), "Warnung");

        let es = Catalog::load_for_locale(Some("es_ES"));
        assert_eq!(es.tr("Console"), "Consola");
        assert_eq!(es.tr("Fault"), "Fallo");

        let ja = Catalog::load_for_locale(Some("ja_JP.UTF-8"));
        assert_eq!(ja.tr("Console"), "コンソール");
        assert_eq!(ja.tr("Error"), "エラー");
        let status = ja.tr_fmt(
            "Showing {shown} of {total} entries • {size} in memory",
            &[("{shown}", "5"), ("{total}", "13"), ("{size}", "4 KB")],
        );
        assert_eq!(status, "13件中5件を表示 • メモリ 4 KB");

        // Unknown / path-traversal locale falls back safely to embedded English
        let fallback = Catalog::load_for_locale(Some("../../etc/passwd"));
        assert_eq!(fallback.tr("Console"), "Console");
        assert_eq!(fallback.tr("Previous System Log"), "Previous System Log");
    }

    #[test]
    fn merge_overlay_preserves_embedded_keys_and_tr_fmt_is_single_pass() {
        let mut cat = Catalog::embedded_for("en");
        cat.merge_from(
            "1\ten\tapplication/x-vnd.RenkuOS-Console\t0\n\
             Streaming\tConsole\t\tLive Tail\n",
        );
        assert_eq!(cat.tr("Streaming"), "Live Tail");
        assert_eq!(cat.tr("Previous System Log"), "Previous System Log");

        // Single-pass prevents a team name containing "{pid}" from being re-expanded
        let pid_line = cat.tr_fmt(
            "{team} (PID {pid})",
            &[("{team}", "evil_{pid}_proc"), ("{pid}", "42")],
        );
        assert_eq!(pid_line, "evil_{pid}_proc (PID 42)");
    }
}
