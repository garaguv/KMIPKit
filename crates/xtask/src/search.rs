//! The search of the pages in a language that is not English.
//!
//! mdBook's index is made for English: it cuts a text at its spaces, takes
//! from each word what is not an English letter at its ends, and its endings.
//! That loses every word in Cyrillic, nearly every sentence in Chinese and in
//! Japanese, which have no spaces, and a Spanish word written without its
//! accent. [`rebuild`] makes the same index again, for the same script of
//! mdBook, with the words that [`words`] cuts; `docs/website/languages.js`
//! cuts what a reader looks for in the same way.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde_json::{Value, json};

const BEGINS: &str = "window.search = Object.assign(window.search, JSON.parse('";
const ENDS: &str = "'));";

/// The words of a text, in small letters and without accents. Chinese and
/// Japanese have no spaces: each two characters that follow one another are a
/// word, so what is looked for is found by its pairs. The function of the same
/// name in `docs/website/languages.js` has to give the same.
fn words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut signs: Vec<char> = Vec::new();
    for c in text.to_lowercase().chars().chain([' ']) {
        let sign = matches!(c, '\u{3005}' | '\u{3040}'..='\u{30ff}' | '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}');
        let letter = !sign && (c.is_alphanumeric() || c == '_');
        if !letter && !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
        if !sign && !signs.is_empty() {
            if signs.len() == 1 {
                words.push(signs[0].to_string());
            }
            words.extend(signs.windows(2).map(|pair| pair.iter().collect()));
            signs.clear();
        }
        if sign {
            signs.push(c);
        } else if letter {
            word.push(plain(c));
        }
    }
    words
}

/// A letter without its accent: those of the languages there are.
fn plain(c: char) -> char {
    match c {
        'à'..='å' => 'a',
        'ç' => 'c',
        'è'..='ë' => 'e',
        'ì'..='ï' => 'i',
        'ñ' => 'n',
        'ò'..='ö' => 'o',
        'ù'..='ü' => 'u',
        'й' => 'и',
        'ё' => 'е',
        c => c,
    }
}

/// A letter of the index: the texts that have the word that ends in it, each
/// with how many times it has it, and the letters that go on.
#[derive(Default)]
struct Letter {
    texts: BTreeMap<usize, usize>,
    next: BTreeMap<char, Letter>,
}

impl Letter {
    fn add(&mut self, word: &str, text: usize) {
        let last = word
            .chars()
            .fold(self, |letter, c| letter.next.entry(c).or_default());
        *last.texts.entry(text).or_default() += 1;
    }

    /// As elasticlunr.js reads it. The weight of a word in a text is the
    /// square root of its times, and two decimals of it are enough.
    fn print(&self, out: &mut String) {
        out.push_str("{\"docs\":{");
        for (n, (text, times)) in self.texts.iter().enumerate() {
            let comma = if n == 0 { "" } else { "," };
            #[allow(clippy::cast_precision_loss)]
            let weight = ((*times as f64).sqrt() * 100.0).round() / 100.0;
            let _ = write!(out, "{comma}\"{text}\":{{\"tf\":{weight}}}");
        }
        let _ = write!(out, "}},\"df\":{}", self.texts.len());
        for (c, letter) in &self.next {
            let _ = write!(out, ",\"{c}\":");
            letter.print(out);
        }
        out.push('}');
    }
}

/// Makes the index of the search in `book`, the pages in `language`, again.
pub(crate) fn rebuild(book: &Path, language: &str) -> Result<(), String> {
    let path = fs::read_dir(book)
        .map_err(|e| format!("{}: {e}", book.display()))?
        .filter_map(|entry| Some(entry.ok()?.path()))
        .find(|path| {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            name.starts_with("searchindex-")
        })
        .ok_or("mdBook made no searchindex-*.js")?;
    let error = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let script = fs::read_to_string(&path).map_err(|e| error(&e))?;
    let quoted = script
        .strip_prefix(BEGINS)
        .and_then(|rest| rest.strip_suffix(ENDS))
        .ok_or_else(|| error(&"not the index that mdBook 0.5.4 writes"))?;
    let index = reindexed(&unquoted(quoted), language).map_err(|e| error(&e))?;
    let quoted = index.replace('\\', "\\\\").replace('\'', "\\'");
    fs::write(&path, format!("{BEGINS}{quoted}{ENDS}")).map_err(|e| error(&e))
}

/// What a string of JavaScript between `'` says; mdBook puts a `\` before each
/// `\` and each `'`, and before nothing else.
fn unquoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        out.extend(if c == '\\' { chars.next() } else { Some(c) });
    }
    out
}

fn reindexed(index: &str, language: &str) -> Result<String, String> {
    let mut index: Value = serde_json::from_str(index).map_err(|e| e.to_string())?;
    if matches!(language, "zh-Hans" | "ja") {
        // How much of a text a result shows, in words between spaces.
        index["results_options"]["teaser_word_count"] = json!(3);
    }
    let texts = index["index"]["documentStore"]["docs"]
        .as_object()
        .ok_or("it has no texts")?
        .clone();
    index["index"]["pipeline"] = json!([]);
    let mut lengths = json!({});
    let mut fields = String::new();
    for field in ["title", "body", "breadcrumbs"] {
        let mut root = Letter::default();
        for (text, says) in &texts {
            let words = words(says[field].as_str().ok_or("a text without a field")?);
            lengths[text][field] = json!(words.len());
            let text = text.parse().map_err(|_| "a text without a number")?;
            for word in words {
                root.add(&word, text);
            }
        }
        let comma = if fields.is_empty() { "" } else { "," };
        let _ = write!(fields, "{comma}\"{field}\":{{\"root\":");
        root.print(&mut fields);
        fields.push('}');
    }
    index["index"]["documentStore"]["docInfo"] = lengths;
    // The letters are printed apart: as values they would take gigabytes.
    index["index"]["index"] = json!("the letters");
    let index = index.to_string();
    Ok(index.replacen("\"the letters\"", &format!("{{{fields}}}"), 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_words_of_each_script() {
        for (text, expected) in [
            (
                "Conexión, `Client::connect`: ¿índice?",
                "conexion client connect indice",
            ),
            (
                "clé privée à Zürich; ação, più",
                "cle privee a zurich acao piu",
            ),
            ("Ключ сервера: свой, объём", "ключ сервера свои объем"),
            ("使用KMIP密钥。锁", "使用 kmip 密钥 锁"),
            ("鍵を作る", "鍵を を作 作る"),
            ("키를 만들다", "키를 만들다"),
            ("ML-KEM-768 kmip_create", "ml kem 768 kmip_create"),
        ] {
            assert_eq!(words(text).join(" "), expected, "{text}");
        }
    }

    #[test]
    fn an_index_is_made_again_with_those_words() {
        let index = r#"{"results_options":{"teaser_word_count":30},"doc_urls":["a.html"],
            "index":{"pipeline":["trimmer","stemmer"],"index":{"body":{"root":{}}},
            "documentStore":{"docInfo":{},"docs":{"0":{"id":"0","title":"Sí",
            "body":"Sí, no, sí","breadcrumbs":""}}}}}"#;
        let made: Value = serde_json::from_str(&reindexed(index, "es").unwrap()).unwrap();
        assert_eq!(made["doc_urls"][0], "a.html");
        assert_eq!(made["index"]["pipeline"], json!([]));
        assert_eq!(made["index"]["documentStore"]["docInfo"]["0"]["body"], 3);
        let body = &made["index"]["index"]["body"]["root"];
        assert_eq!(
            body["s"]["i"],
            json!({"docs": {"0": {"tf": 1.41}}, "df": 1})
        );
        assert_eq!(body["n"]["o"]["docs"]["0"]["tf"], 1.0);
        assert!(reindexed("{}", "es").is_err());
        assert_eq!(unquoted(r"a\\nb\'c"), r"a\nb'c");
    }
}
