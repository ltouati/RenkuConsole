// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::source::open_regular_nofollow;
use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;

pub const APP_SIGNATURE: &str = "application/x-vnd.RenkuOS-Console";
const MAX_CATALOG_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Default)]
pub struct Catalog {
    entries: HashMap<String, String>,
}

impl Catalog {
    pub fn load_for_locale(locale: Option<&str>) -> Self {
        let lang = locale
            .map(normalize_lang)
            .or_else(|| std::env::var("LC_ALL").ok().map(|s| normalize_lang(&s)))
            .or_else(|| std::env::var("LANG").ok().map(|s| normalize_lang(&s)))
            .unwrap_or_else(|| "en".to_string());

        let path = PathBuf::from(format!(
            "/boot/system/data/locale/catalogs/{APP_SIGNATURE}/{lang}.catkeys"
        ));
        if let Ok(file) = open_regular_nofollow(&path) {
            let mut raw = Vec::new();
            if file.take(MAX_CATALOG_BYTES + 1).read_to_end(&mut raw).is_ok()
                && raw.len() <= MAX_CATALOG_BYTES as usize
            {
                return Self::parse(&String::from_utf8_lossy(&raw));
            }
        }
        Self::default()
    }

    pub fn parse(content: &str) -> Self {
        let mut entries = HashMap::new();
        for line in content.lines().skip(1) {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() == 4 {
                entries.insert(parts[0].to_string(), parts[3].to_string());
            }
        }
        Self { entries }
    }

    pub fn tr<'a>(&'a self, key: &'a str) -> &'a str {
        self.entries.get(key).map(String::as_str).unwrap_or(key)
    }
}

fn normalize_lang(raw: &str) -> String {
    let base = raw.split(['.', '@', '_']).next().unwrap_or("en");
    match base.to_ascii_lowercase().as_str() {
        "fr" | "de" | "es" | "ja" | "en" => base.to_ascii_lowercase(),
        _ => "en".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_catkeys_and_falls_back() {
        let cat = Catalog::parse("1\tfr\tapplication/x-vnd.RenkuOS-Console\t0\nStreaming\tConsole\t\tEn direct\n");
        assert_eq!(cat.tr("Streaming"), "En direct");
        assert_eq!(cat.tr("Missing"), "Missing");
    }
}
