//! The built-in hosted-page dictionaries — §6.1 sign-in experience, §6.2.
//!
//! The page ships one dictionary per language it can render without a tenant configuring anything.
//! These live in `spec/i18n/` rather than in this crate because they are also the source the
//! TypeScript page reads, and two hand-maintained copies of 303 strings would drift within a week.
//!
//! A tenant's overrides are layered on top of the built-in table rather than replacing it: a tenant
//! that translated three phrases should see those three translated and the rest in the built-in
//! language, not a page where 300 strings vanished.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde_json::Value;

/// The dictionary for a language the page can render without any tenant configuration.
///
/// Keys are lowercased BCP 47 tags, the same normalisation `normalise_language` produces, so a
/// lookup never has to guess a casing.
pub(crate) fn builtin(language: &str) -> Option<&'static BTreeMap<String, String>> {
    match language {
        "en" => Some(&EN),
        "zh-cn" => Some(&ZH_CN),
        _ => None,
    }
}

/// Every language the page can render out of the box, lowercased.
pub(crate) fn builtin_languages() -> &'static [&'static str] {
    &["en", "zh-cn"]
}

/// `en` — the language the page is written in.
static EN: LazyLock<BTreeMap<String, String>> =
    LazyLock::new(|| parse(include_str!("../../../spec/i18n/en.json")));

/// `zh-cn` — Simplified Chinese.
static ZH_CN: LazyLock<BTreeMap<String, String>> =
    LazyLock::new(|| parse(include_str!("../../../spec/i18n/zh-CN.json")));

/// Parse an embedded dictionary.
///
/// The value is a compile-time constant, so a malformed table is a build-time mistake rather than a
/// runtime one: the panic fires in the first test that touches the table, not in a user's browser.
/// A flat `{key: value}` map is used rather than the page's nested object because the wire format
/// and the override table are both flat dotted keys — nesting exists only for the TypeScript
/// author's convenience and is reconstructed there.
fn parse(raw: &str) -> BTreeMap<String, String> {
    let value: Value =
        serde_json::from_str(raw).expect("the built-in dictionary is valid JSON at build time");
    let object = value
        .as_object()
        .expect("the built-in dictionary is a flat object");
    object
        .iter()
        .filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_owned())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_builtin_languages_load_and_are_non_empty() {
        for language in builtin_languages() {
            let table = builtin(language).expect(language);
            assert!(!table.is_empty(), "{language} must not be empty");
        }
        assert!(builtin("de").is_none());
    }

    #[test]
    fn every_builtin_language_covers_exactly_the_same_keys() {
        // A key present in `en` and missing in `zh-cn` would render as the English string inside a
        // Chinese page, which looks like a bug rather than a fallback. The two tables must agree.
        let en: Vec<&String> = EN.keys().collect();
        let zh: Vec<&String> = ZH_CN.keys().collect();
        assert_eq!(
            en, zh,
            "the built-in dictionaries must cover the same keys; \
             run `bun scripts/i18n-check.ts` to see the difference"
        );
    }

    #[test]
    fn no_value_is_empty_or_just_its_own_key() {
        for language in builtin_languages() {
            let table = builtin(language).expect(language);
            for (key, value) in table {
                assert!(!value.trim().is_empty(), "{language}/{key} is empty");
                assert_ne!(
                    value, key,
                    "{language}/{key} leaks its raw key as the value"
                );
                assert!(
                    !value.contains("{{"),
                    "{language}/{key} leaks a template placeholder"
                );
            }
        }
    }

    #[test]
    fn the_chinese_table_is_actually_chinese() {
        // A copy-paste of the English table would pass every check above and still be untranslated.
        let translated = ZH_CN
            .values()
            .filter(|value| {
                value
                    .chars()
                    .any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))
            })
            .count();
        let total = ZH_CN.len();
        assert!(
            translated * 10 >= total * 7,
            "expected at least 70% of the zh-cn table to contain Han characters, got \
             {translated}/{total}"
        );
    }

    #[test]
    fn placeholders_survive_translation() {
        // A translation that drops `{name}` renders a sentence with a hole in it. Only the
        // placeholders present in the English string may appear, and all of them must.
        fn placeholders(text: &str) -> Vec<String> {
            let mut out = Vec::new();
            let mut rest = text;
            while let Some(start) = rest.find('{') {
                let Some(end) = rest[start..].find('}') else {
                    break;
                };
                out.push(rest[start..start + end + 1].to_owned());
                rest = &rest[start + end + 1..];
            }
            out.sort();
            out
        }
        for (key, english) in EN.iter() {
            let chinese = ZH_CN.get(key).expect(key);
            assert_eq!(
                placeholders(english),
                placeholders(chinese),
                "{key}: the placeholders must match between languages"
            );
        }
    }
}
