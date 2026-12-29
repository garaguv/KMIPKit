//! What editors are given (`docs/editors.md`, decision 0046), written by
//! `cargo xtask codegen` and checked by its `--check`:
//!
//! - `docs/schemas/kmip-policy.schema.json`, the JSON Schema of a policy of
//!   crypto-agility, whose names (fields, operations, object types, the
//!   values of each enumeration and mask) come from the same tables of the
//!   specification as the library's. `kmip-clients.schema.json` and
//!   `kmipkit-cli.schema.json` are written by hand; the profile's is
//!   written by `profiles.rs`, and that of a vendor's file by
//!   `vendor_format.rs`. The policy's reader is what decides; a test
//!   of `kmipkit-agility` (`src/schemas.rs`) keeps the two together.
//! - A copy of the five in each plugin (`ides/vscode/schemas/`,
//!   `ides/jetbrains/src/main/resources/schemas/`).
//! - The snippets of VS Code and the live templates of JetBrains, from one
//!   file, `ides/snippets.txt` (its first lines say the format). Every word
//!   of a snippet must be in the compiled example it names.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::codegen::{PKCS11_TABLES, Spec, TAG_VALUE_OVERRIDES};
use crate::profiles::json;

pub const POLICY_SCHEMA: &str = "docs/schemas/kmip-policy.schema.json";
const HAND_WRITTEN: [&str; 2] = [
    "docs/schemas/kmip-clients.schema.json",
    "docs/schemas/kmipkit-cli.schema.json",
];
const COPIES: [&str; 2] = [
    "ides/vscode/schemas",
    "ides/jetbrains/src/main/resources/schemas",
];
const SNIPPETS: &str = "ides/snippets.txt";
const VSCODE_SNIPPETS: &str = "ides/vscode/snippets";
const LIVE_TEMPLATES: &str = "ides/jetbrains/src/main/resources/liveTemplates";

/// The languages of the snippets, with the context of a JetBrains live
/// template (`None`: no template). Rider's C# templates are ReSharper's, not
/// the platform's, so C# has none there; nor does TypeScript, whose context
/// was not checked.
// shortcut: the context ids are those the plugins of each language register,
// not checked against them here; a wrong one only hides the template.
pub const LANGUAGES: [(&str, Option<&str>); 9] = [
    ("rust", Some("RUST_FILE")),
    ("c", Some("OC_SOURCE")),
    ("cpp", Some("OC_SOURCE")),
    ("java", Some("JAVA_CODE")),
    ("csharp", None),
    ("python", Some("Python")),
    ("go", Some("GO")),
    ("typescript", None),
    ("yaml", Some("OTHER")),
];

/// The files to write: path and text. `generated` are the schemas that others
/// write.
pub fn generate(
    root: &Path,
    spec: &Spec,
    generated: &[(String, String)],
) -> Result<Vec<(String, String)>, String> {
    let policy = policy_schema(spec);
    let mut schemas = vec![(POLICY_SCHEMA.to_string(), policy.clone())];
    schemas.extend_from_slice(generated);
    for file in HAND_WRITTEN {
        let text = fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"))?;
        schemas.push((file.to_string(), text));
    }
    let mut out = vec![(POLICY_SCHEMA.to_string(), policy)];
    for dir in COPIES {
        for (file, text) in &schemas {
            let name = file.rsplit('/').next().unwrap_or(file);
            out.push((format!("{dir}/{name}"), text.clone()));
        }
    }
    let source = fs::read_to_string(root.join(SNIPPETS)).map_err(|e| format!("{SNIPPETS}: {e}"))?;
    let snippets = parse(&source)?;
    for snippet in &snippets {
        snippet.check(root)?;
    }
    for (language, context) in LANGUAGES {
        let mine: Vec<&Snippet> = snippets.iter().filter(|s| s.language == language).collect();
        if mine.is_empty() {
            return Err(format!("{SNIPPETS}: no snippet for {language}"));
        }
        out.push((format!("{VSCODE_SNIPPETS}/{language}.json"), vscode(&mine)));
        if let Some(context) = context {
            out.push((
                format!("{LIVE_TEMPLATES}/KMIPKit-{language}.xml"),
                jetbrains(language, context, &mine),
            ));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// The schema of a policy
// ---------------------------------------------------------------------------

/// How the values of a field are named: by the table of an enumeration or
/// a mask (one name or a list of them), or not.
fn named_values(spec: &Spec) -> Vec<(String, Vec<String>)> {
    let tag_names: Vec<String> = spec.tags.entries.values().map(|e| e.name.clone()).collect();
    let mut out = Vec::new();
    for tag in spec.tags.entries.values() {
        let table = TAG_VALUE_OVERRIDES
            .iter()
            .find(|(t, _)| *t == tag.name)
            .map_or(tag.name.as_str(), |(_, table)| *table);
        // The identifier of an object is a text, or a value of Unique
        // Identifier (names::is_identifier): not only names.
        // KMIP has no names for the values of PKCS#11 (codegen.rs).
        if table == "Unique Identifier" || PKCS11_TABLES.iter().any(|(name, _)| *name == table) {
            continue;
        }
        let names: Vec<String> = if table == "Tag" {
            tag_names.clone()
        } else if let Some(t) = spec
            .enumerations
            .get(table)
            .or_else(|| spec.masks.get(table))
        {
            t.entries.values().map(|e| e.name.clone()).collect()
        } else {
            continue;
        };
        let unique: BTreeSet<String> = names.into_iter().collect();
        out.push((tag.name.clone(), unique.into_iter().collect()));
    }
    out
}

fn list(items: &[String]) -> String {
    let items: Vec<String> = items.iter().map(|item| json(item)).collect();
    format!("[{}]", items.join(", "))
}

fn policy_schema(spec: &Spec) -> String {
    let tags: BTreeSet<String> = spec.tags.entries.values().map(|e| e.name.clone()).collect();
    let tags: Vec<String> = tags.into_iter().collect();
    let enumeration = |name: &str| -> Vec<String> {
        let names: BTreeSet<String> = spec
            .enumerations
            .get(name)
            .map(|t| t.entries.values().map(|e| e.name.clone()).collect())
            .unwrap_or_default();
        names.into_iter().collect()
    };
    let named = named_values(spec);
    // Each list once, as `v<n>` of `$defs`: a field's name has spaces, which
    // a `$ref` would have to escape.
    let mut lists = String::new();
    let mut by_field = String::new();
    let mut rules = String::new();
    for (index, (field, names)) in named.iter().enumerate() {
        let comma = if index + 1 < named.len() { "," } else { "" };
        let names = list(names);
        let _ = writeln!(
            lists,
            "    \"v{index}\": {{ \"anyOf\": [{{ \"enum\": {names} }}, {{ \"type\": \"array\", \"minItems\": 1, \"items\": {{ \"enum\": {names} }} }}] }},"
        );
        let values = format!("{{ \"$ref\": \"#/$defs/v{index}\" }}");
        let _ = writeln!(by_field, "        {}: {values}{comma}", json(field));
        let _ = writeln!(
            rules,
            "        {{ \"if\": {{ \"required\": [\"field\"], \"properties\": {{ \"field\": {{ \"const\": {} }} }} }}, \"then\": {{ \"properties\": {{ \"allow\": {values}, \"deny\": {values}, \"warn\": {values}, \"fill\": {values} }} }} }}{comma}",
            json(field)
        );
    }
    format!(
        r##"{{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://garaguv.github.io/KMIPKit/docs/schemas/kmip-policy.schema.json",
  "$comment": "@generated by `cargo xtask codegen` from the tables of spec/ (crates/xtask/src/editors.rs). Do not edit. The format is docs/agility/policy-format.md; the reader of kmipkit-agility is what decides.",
  "title": "KMIPKit crypto-agility policy, format 1",
  "description": "A policy: recipes, how each kind of key is made, and rules, what is refused, warned of, required or filled in. docs/agility/policy-format.md",
  "type": "object",
  "additionalProperties": false,
  "required": ["format", "name"],
  "properties": {{
    "format": {{ "description": "1: the version of this format. A library reads only the formats it knows.", "enum": [1, "1"] }},
    "serial": {{ "description": "A whole number, 0 if not given, raised with every new version. A store that asks for signed policies takes a new version only if its serial is higher.", "type": "integer", "minimum": 0 }},
    "name": {{ "description": "The policy's name: what refusals, warnings and logs say, and how a store finds it. At most 1024 bytes; never a path.", "type": "string", "minLength": 1, "maxLength": 1024 }},
    "deprecated": {{ "description": "true takes the policy out of a store's set: its rules no longer apply and its recipes are gone. Raise serial with it.", "type": "boolean" }},
    "recipes": {{
      "description": "How each kind of key is made: a mapping from a recipe's name to the recipe.",
      "type": "object",
      "additionalProperties": {{ "$ref": "#/$defs/recipe" }}
    }},
    "rules": {{
      "description": "What is refused, warned of, required or filled in, applied in order.",
      "type": "array",
      "items": {{ "$ref": "#/$defs/rule" }}
    }}
  }},
  "$defs": {{
{lists}    "field": {{ "description": "A field, by the name the KMIP specification gives it in its tables (Cryptographic Algorithm).", "enum": {tags} }},
    "scalar": {{ "type": ["string", "number", "boolean"] }},
    "plain": {{ "anyOf": [{{ "$ref": "#/$defs/scalar" }}, {{ "type": "array", "minItems": 1, "items": {{ "$ref": "#/$defs/scalar" }} }}] }},
    "range": {{
      "description": "A range of numbers: at_least, at_most or both.",
      "type": "object",
      "additionalProperties": false,
      "minProperties": 1,
      "properties": {{ "at_least": {{ "type": "number" }}, "at_most": {{ "type": "number" }} }}
    }},
    "values": {{ "anyOf": [{{ "$ref": "#/$defs/plain" }}, {{ "$ref": "#/$defs/range" }}] }},
    "texts": {{ "anyOf": [{{ "type": "string" }}, {{ "type": "array", "minItems": 1, "items": {{ "type": "string" }} }}] }},
    "operations": {{ "anyOf": [{{ "enum": {operations} }}, {{ "type": "array", "minItems": 1, "items": {{ "enum": {operations} }} }}] }},
    "object_types": {{ "anyOf": [{{ "enum": {object_types} }}, {{ "type": "array", "minItems": 1, "items": {{ "enum": {object_types} }} }}] }},
    "by_field": {{
      "description": "Fields by name, each with its values: a name of its enumeration or mask, a list of them, or (for other fields) a value or a list.",
      "type": "object",
      "propertyNames": {{ "$ref": "#/$defs/field" }},
      "additionalProperties": {{ "$ref": "#/$defs/plain" }},
      "properties": {{
{by_field}      }}
    }},
    "recipe": {{
      "type": "object",
      "additionalProperties": false,
      "required": ["object_type"],
      "properties": {{
        "object_type": {{ "description": "Symmetric Key or Secret Data, made with Create, or Key Pair, made with Create Key Pair.", "enum": ["Symmetric Key", "Secret Data", "Key Pair"] }},
        "attributes": {{ "description": "The attributes of the object; for a key pair, of both keys. Not Name, nor what the server sets.", "$ref": "#/$defs/by_field" }},
        "private_key_attributes": {{ "description": "For a Key Pair only: the attributes of the private key.", "$ref": "#/$defs/by_field" }},
        "public_key_attributes": {{ "description": "For a Key Pair only: the attributes of the public key.", "$ref": "#/$defs/by_field" }},
        "rotate_every": {{ "description": "How old a key may be before rotate_if_due rotates it: 90 days, 12 hours.", "type": "string", "pattern": "^[1-9][0-9]* (day|days|hour|hours)$" }}
      }}
    }},
    "rule": {{
      "type": "object",
      "additionalProperties": false,
      "required": ["rule", "field"],
      "properties": {{
        "rule": {{ "description": "Its name, unique in the policy: what refusals, warnings and logs say.", "type": "string", "minLength": 1 }},
        "field": {{ "$ref": "#/$defs/field" }},
        "operations": {{ "description": "The operations it applies to: one, or a list. Without it, every operation, Locate included.", "$ref": "#/$defs/operations" }},
        "object_types": {{ "description": "The object types it applies to: one, or a list.", "$ref": "#/$defs/object_types" }},
        "names": {{ "description": "The names of the keys it applies to: one pattern or a list; * is any text.", "$ref": "#/$defs/texts" }},
        "when": {{ "description": "Other fields, each with the values one of theirs must have, for the rule to apply.", "$ref": "#/$defs/by_field" }},
        "reason": {{ "description": "Why: added to what a refusal or a warning says.", "type": "string" }},
        "allow": {{ "description": "Every value must be one of these.", "$ref": "#/$defs/values" }},
        "deny": {{ "description": "No value may be one of these.", "$ref": "#/$defs/values" }},
        "warn": {{ "description": "A value that is one of these is reported, and sent.", "$ref": "#/$defs/values" }},
        "require": {{ "description": "true: the field must be in the request.", "const": true }},
        "fill": {{ "description": "If the request does not have the field, it is added with this value.", "$ref": "#/$defs/plain" }}
      }},
      "oneOf": [
        {{ "required": ["allow"] }},
        {{ "required": ["deny"] }},
        {{ "required": ["warn"] }},
        {{ "required": ["require"] }},
        {{ "required": ["fill"] }}
      ],
      "allOf": [
{rules}      ]
    }}
  }}
}}
"##,
        tags = list(&tags),
        operations = list(&enumeration("Operation")),
        object_types = list(&enumeration("Object Type")),
    )
}

// ---------------------------------------------------------------------------
// The snippets
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq)]
pub struct Snippet {
    pub language: String,
    pub prefix: String,
    pub description: String,
    pub from: Vec<String>,
    pub body: Vec<String>,
}

pub fn parse(text: &str) -> Result<Vec<Snippet>, String> {
    let mut out: Vec<Snippet> = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let at = |what: &str| format!("{SNIPPETS}:{}: {what}", number + 1);
        if let Some(head) = line.strip_prefix("=== ") {
            let (names, description) = head
                .split_once(" | ")
                .ok_or_else(|| at("`=== <language> <prefix> | <description>`"))?;
            let (language, prefix) = names
                .split_once(' ')
                .ok_or_else(|| at("a language and a prefix"))?;
            if !LANGUAGES.iter().any(|(name, _)| *name == language) {
                return Err(at(&format!("unknown language {language}")));
            }
            if out
                .iter()
                .any(|s| s.language == language && s.prefix == prefix)
            {
                return Err(at(&format!("{language} {prefix} twice")));
            }
            out.push(Snippet {
                language: language.to_string(),
                prefix: prefix.to_string(),
                description: description.to_string(),
                from: Vec::new(),
                body: Vec::new(),
            });
        } else if let Some(snippet) = out.last_mut() {
            if snippet.from.is_empty() {
                let files = line
                    .strip_prefix("from: ")
                    .ok_or_else(|| at("`from: <file>` after the head"))?;
                snippet.from = files.split(", ").map(String::from).collect();
            } else {
                snippet.body.push(line.to_string());
            }
        } else if !(line.is_empty() || line.starts_with('#')) {
            return Err(at("text before the first snippet"));
        }
    }
    for snippet in &mut out {
        while snippet
            .body
            .last()
            .is_some_and(|line| line.trim().is_empty())
        {
            snippet.body.pop();
        }
    }
    Ok(out)
}

/// A piece of a body: text, or a place (`${1:text}`, `$0`).
#[derive(Debug, PartialEq)]
enum Piece<'a> {
    Text(&'a str),
    Place(u32, &'a str),
}

fn pieces(line: &str) -> Vec<Piece<'_>> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(start) = rest.find('$') {
        let after = &rest[start + 1..];
        let place = if let Some(inner) = after.strip_prefix('{') {
            inner.split_once('}').and_then(|(inside, _)| {
                let (number, text) = inside.split_once(':')?;
                Some((number.parse().ok()?, text, inside.len() + 3))
            })
        } else if after.starts_with('0') {
            Some((0, "", 2))
        } else {
            None
        };
        match place {
            Some((number, text, length)) => {
                out.push(Piece::Text(&rest[..start]));
                out.push(Piece::Place(number, text));
                rest = &rest[start + length..];
            }
            None => {
                out.push(Piece::Text(&rest[..=start]));
                rest = after;
            }
        }
    }
    out.push(Piece::Text(rest));
    out.retain(|piece| *piece != Piece::Text(""));
    out
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| !word.is_empty())
}

impl Snippet {
    /// Every word of the body is in one of its examples.
    fn check(&self, root: &Path) -> Result<(), String> {
        let mut known = BTreeSet::new();
        let mut texts = Vec::new();
        for file in &self.from {
            texts.push(
                fs::read_to_string(root.join(file))
                    .map_err(|e| format!("{SNIPPETS}: {file}: {e}"))?,
            );
        }
        for text in &texts {
            known.extend(words(text));
        }
        for line in &self.body {
            let plain: String = pieces(line)
                .iter()
                .map(|piece| match piece {
                    Piece::Text(text) | Piece::Place(_, text) => *text,
                })
                .collect();
            if let Some(word) = words(&plain).find(|word| !known.contains(word)) {
                return Err(format!(
                    "{SNIPPETS}: {} {}: `{word}` is not in {}: the example changed; change the snippet",
                    self.language,
                    self.prefix,
                    self.from.join(", ")
                ));
            }
        }
        Ok(())
    }
}

/// The body as VS Code writes it: a `$` that is not a place is `\$`.
fn vscode_line(line: &str) -> String {
    pieces(line)
        .iter()
        .map(|piece| match piece {
            Piece::Text(text) => text.replace('$', "\\$"),
            Piece::Place(0, _) => "$0".to_string(),
            Piece::Place(number, text) => format!("${{{number}:{text}}}"),
        })
        .collect()
}

fn vscode(snippets: &[&Snippet]) -> String {
    let mut out = String::from("{\n");
    for (index, snippet) in snippets.iter().enumerate() {
        let body: Vec<String> = snippet
            .body
            .iter()
            .map(|line| json(&vscode_line(line)))
            .collect();
        let _ = write!(
            out,
            "  {}: {{\n    \"prefix\": {},\n    \"description\": {},\n    \"body\": [\n      {}\n    ]\n  }}{}\n",
            json(&snippet.description),
            json(&snippet.prefix),
            json(&snippet.description),
            body.join(",\n      "),
            if index + 1 < snippets.len() { "," } else { "" }
        );
    }
    out.push_str("}\n");
    out
}

fn xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\n', "&#10;")
        .replace('\t', "&#9;")
}

/// The live templates of one language: a `$` is `$$`, a place `$V1$`, the
/// end `$END$`.
fn jetbrains(language: &str, context: &str, snippets: &[&Snippet]) -> String {
    let mut out = format!(
        "<!-- @generated by `cargo xtask codegen` from {SNIPPETS}. Do not edit. -->\n<templateSet group=\"KMIPKit {language}\">\n"
    );
    for snippet in snippets {
        let mut value = String::new();
        let mut variables: Vec<(u32, String)> = Vec::new();
        for (index, line) in snippet.body.iter().enumerate() {
            if index > 0 {
                value.push('\n');
            }
            for piece in pieces(line) {
                match piece {
                    Piece::Text(text) => value.push_str(&text.replace('$', "$$")),
                    Piece::Place(0, _) => value.push_str("$END$"),
                    Piece::Place(number, text) => {
                        let _ = write!(value, "$V{number}$");
                        if !variables.iter().any(|(n, _)| *n == number) {
                            variables.push((number, text.to_string()));
                        }
                    }
                }
            }
        }
        let _ = writeln!(
            out,
            "  <template name=\"{}\" value=\"{}\" description=\"{}\" toReformat=\"false\" toShortenFQNames=\"false\">",
            xml(&snippet.prefix),
            xml(&value),
            xml(&snippet.description)
        );
        for (number, text) in variables {
            // The default is an expression: a quoted text.
            let default = format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""));
            let _ = writeln!(
                out,
                "    <variable name=\"V{number}\" expression=\"\" defaultValue=\"{}\" alwaysStopAt=\"true\" />",
                xml(&default)
            );
        }
        let _ = writeln!(
            out,
            "    <context>\n      <option name=\"{context}\" value=\"true\" />\n    </context>\n  </template>"
        );
    }
    out.push_str("</templateSet>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_is_split_into_text_and_places() {
        assert_eq!(
            pieces("a ${1:b c} $x $0"),
            vec![
                Piece::Text("a "),
                Piece::Place(1, "b c"),
                Piece::Text(" $"),
                Piece::Text("x "),
                Piece::Place(0, ""),
            ]
        );
        assert_eq!(vscode_line("$schema=${1:x}"), "\\$schema=${1:x}");
    }

    #[test]
    fn the_snippets_of_the_repository_are_read_and_true() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let snippets = parse(&fs::read_to_string(root.join(SNIPPETS)).unwrap()).unwrap();
        for (language, _) in LANGUAGES {
            assert!(
                snippets.iter().any(|s| s.language == language),
                "{language}"
            );
        }
        for snippet in &snippets {
            snippet.check(&root).unwrap();
        }
        let wrong = Snippet {
            language: "rust".into(),
            prefix: "x".into(),
            description: String::new(),
            from: vec!["crates/kmipkit/examples/envelope.rs".into()],
            body: vec!["envelope.sael(client)".into()],
        };
        assert!(wrong.check(&root).unwrap_err().contains("`sael`"));
    }
}
