//! The JSON Schemas of `docs/schemas/` (for editors, docs/editors.md) say
//! what the readers read: every sample of the repository is valid for both,
//! a set of wrong files is refused by both, and the names of the policy's
//! schema are the ones this crate knows. The validator below knows only the
//! part of JSON Schema those files use, and fails on any other keyword.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use kmipkit::spec::{Enumeration, Tag};
use serde_json::{Map, Value};

use crate::clients::Clients;
use crate::names::{self, Kind};
use crate::policy::Policy;
use crate::yaml::{self, Node};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn schema(name: &str) -> Value {
    let text = fs::read_to_string(root().join("docs/schemas").join(name)).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// A YAML document as JSON, typed as an editor types it: a whole number,
/// `true` and `false`; any other scalar is a text.
fn json(node: Node) -> Value {
    match node {
        Node::Text(text, _) => match text.as_str() {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => text.parse::<i64>().map_or(Value::String(text), Value::from),
        },
        Node::List(items, _) => Value::Array(items.into_iter().map(json).collect()),
        Node::Map(entries, _) => Value::Object(
            entries
                .into_iter()
                .map(|(key, _, value)| (key, json(value)))
                .collect::<Map<_, _>>(),
        ),
    }
}

fn yaml_json(text: &str) -> Value {
    json(yaml::document(text).unwrap())
}

/// Whether `value` is valid for `schema` (`root` resolves `$ref`).
fn valid(root: &Value, schema: &Value, value: &Value) -> bool {
    let Some(keywords) = schema.as_object() else {
        return schema.as_bool().unwrap_or(false);
    };
    keywords
        .iter()
        .all(|(keyword, arg)| match keyword.as_str() {
            // Annotations, and what this validator does not check: the
            // schemas are looser than the readers here, never stricter.
            "$schema" | "$id" | "$comment" | "$defs" | "title" | "description" | "pattern"
            | "uniqueItems" => true,
            "$ref" => {
                let pointer = arg.as_str().unwrap().strip_prefix('#').unwrap();
                valid(root, root.pointer(pointer).expect(pointer), value)
            }
            "type" => {
                let one = |name: &str| match name {
                    "object" => value.is_object(),
                    "array" => value.is_array(),
                    "string" => value.is_string(),
                    "boolean" => value.is_boolean(),
                    "number" => value.is_number(),
                    "integer" => value.is_i64() || value.is_u64(),
                    other => panic!("type {other}"),
                };
                match arg {
                    Value::String(name) => one(name),
                    Value::Array(names) => names.iter().any(|name| one(name.as_str().unwrap())),
                    _ => panic!("type {arg}"),
                }
            }
            "enum" => arg.as_array().unwrap().contains(value),
            "const" => arg == value,
            "minLength" => value
                .as_str()
                .is_none_or(|t| t.chars().count() as u64 >= arg.as_u64().unwrap()),
            "maxLength" => value
                .as_str()
                .is_none_or(|t| t.len() as u64 <= arg.as_u64().unwrap()),
            "minimum" => value.as_f64().is_none_or(|n| n >= arg.as_f64().unwrap()),
            "minItems" => value
                .as_array()
                .is_none_or(|a| a.len() as u64 >= arg.as_u64().unwrap()),
            "maxItems" => value
                .as_array()
                .is_none_or(|a| a.len() as u64 <= arg.as_u64().unwrap()),
            "items" => value
                .as_array()
                .is_none_or(|a| a.iter().all(|item| valid(root, arg, item))),
            "minProperties" => value
                .as_object()
                .is_none_or(|o| o.len() as u64 >= arg.as_u64().unwrap()),
            "required" => value.as_object().is_none_or(|o| {
                arg.as_array()
                    .unwrap()
                    .iter()
                    .all(|key| o.contains_key(key.as_str().unwrap()))
            }),
            "properties" => value.as_object().is_none_or(|o| {
                o.iter()
                    .all(|(key, item)| arg.get(key).is_none_or(|s| valid(root, s, item)))
            }),
            "additionalProperties" => value.as_object().is_none_or(|o| {
                let declared = keywords.get("properties");
                o.iter()
                    .filter(|(key, _)| declared.and_then(|d| d.get(key.as_str())).is_none())
                    .all(|(_, item)| valid(root, arg, item))
            }),
            "propertyNames" => value.as_object().is_none_or(|o| {
                o.keys()
                    .all(|key| valid(root, arg, &Value::String(key.clone())))
            }),
            "anyOf" => arg
                .as_array()
                .unwrap()
                .iter()
                .any(|s| valid(root, s, value)),
            "oneOf" => {
                arg.as_array()
                    .unwrap()
                    .iter()
                    .filter(|s| valid(root, s, value))
                    .count()
                    == 1
            }
            "allOf" => arg
                .as_array()
                .unwrap()
                .iter()
                .all(|s| valid(root, s, value)),
            "if" => {
                let then = keywords.get("then").unwrap_or(&Value::Bool(true));
                !valid(root, arg, value) || valid(root, then, value)
            }
            "then" => true,
            other => panic!("the validator does not know the keyword {other}"),
        })
}

fn yaml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            yaml_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "yaml") {
            out.push(path);
        }
    }
}

#[test]
fn every_sample_is_valid_for_its_schema() {
    let root = root();
    let policy = schema("kmip-policy.schema.json");
    let clients = schema("kmip-clients.schema.json");
    let profile = schema("kmip-profile.schema.json");
    let mut files = Vec::new();
    yaml_files(&root.join("docs/agility/samples"), &mut files);
    yaml_files(&root.join("docs/agility/packs"), &mut files);
    yaml_files(
        &root.join("crates/kmipkit-agility/tests/fixtures"),
        &mut files,
    );
    let mut seen = (0, 0);
    for file in &files {
        let text = fs::read_to_string(file).unwrap();
        let value = yaml_json(&text);
        if file.ends_with("clients.yaml") {
            Clients::from_yaml(&text).unwrap();
            assert!(valid(&clients, &clients, &value), "{}", file.display());
            seen.1 += 1;
        } else if value.get("format").is_some() {
            Policy::from_yaml(&text).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
            assert!(valid(&policy, &policy, &value), "{}", file.display());
            seen.0 += 1;
        }
    }
    assert!(seen.0 >= 22 && seen.1 >= 1, "{seen:?}");
    let mut profiles = Vec::new();
    yaml_files(&root.join("profiles"), &mut profiles);
    yaml_files(
        &root.join("crates/kmipkit/tests/profile-files"),
        &mut profiles,
    );
    assert!(profiles.len() >= 3);
    for file in &profiles {
        let value = yaml_json(&fs::read_to_string(file).unwrap());
        assert!(valid(&profile, &profile, &value), "{}", file.display());
    }
    // The example of the configuration file of docs/cli.md.
    let cli = schema("kmipkit-cli.schema.json");
    let page = fs::read_to_string(root.join("docs/cli.md"))
        .unwrap()
        .replace("\r\n", "\n");
    let example = page
        .split("```yaml\n# ~/.config/kmipkit/config.yaml\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .unwrap();
    assert!(valid(&cli, &cli, &yaml_json(example)));
}

const POLICY: &str = "format: 1\nname: p\n";

#[test]
fn a_wrong_policy_is_refused_by_both() {
    let schema = schema("kmip-policy.schema.json");
    let rule = |body: &str| format!("{POLICY}rules:\n  - rule: r\n{body}");
    let recipe = |body: &str| format!("{POLICY}recipes:\n  k:\n{body}");
    let wrong = [
        format!("{POLICY}rulez: []\n"),
        "format: 2\nname: p\n".to_string(),
        "format: 1\n".to_string(),
        rule("    field: Block Cipher Mode\n    deny: [ECB, ECD]\n"),
        rule("    field: Cryptographic Algorythm\n    deny: DES\n"),
        rule("    field: Cryptographic Algorithm\n"),
        rule("    field: Cryptographic Algorithm\n    deny: DES\n    warn: RC4\n"),
        rule("    field: Cryptographic Algorithm\n    deny: DES\n    reson: typo\n"),
        rule("    field: Name\n    require: false\n"),
        rule("    operations: [Craete]\n    field: Name\n    require: true\n"),
        rule("    field: Cryptographic Length\n    allow: {at_least: 256, more: 1}\n"),
        recipe("    object_type: Private Key\n"),
        recipe(
            "    object_type: Symmetric Key\n    attributes:\n      Cryptographic Algorithm: AEZ\n",
        ),
        recipe("    object_type: Symmetric Key\n    rotate: 90 days\n"),
        recipe(
            "    object_type: Symmetric Key\n    attributes:\n      Cryptographic Usage Mask: [Encrypt, Decrypts]\n",
        ),
    ];
    for text in &wrong {
        assert!(
            Policy::from_yaml(text).is_err(),
            "the reader takes:\n{text}"
        );
        assert!(
            !valid(&schema, &schema, &yaml_json(text)),
            "the schema takes:\n{text}"
        );
    }
}

#[test]
fn a_wrong_clients_file_is_refused_by_both() {
    let schema = schema("kmip-clients.schema.json");
    let wrong = [
        "format: 1\nclients:\n  - cn: a\n",
        "format: 1\nclients:\n  - cn: a\n    policies: [p]\n    note: x\n",
        "format: 1\nclient: []\n",
        "format: 1\nclients:\n  - cn: []\n    policies: [p]\n",
    ];
    for text in wrong {
        assert!(
            Clients::from_yaml(text).is_err(),
            "the reader takes:\n{text}"
        );
        assert!(
            !valid(&schema, &schema, &yaml_json(text)),
            "the schema takes:\n{text}"
        );
    }
}

#[test]
fn a_wrong_profile_is_refused_by_both() {
    let schema = schema("kmip-profile.schema.json");
    let good =
        fs::read_to_string(root().join("crates/kmipkit/tests/profile-files/example-kms.yaml"))
            .unwrap();
    let wrong = [
        good.replacen("source:", "sorce:", 1),
        good.replacen("format: 1", "format: 2", 1),
        good.replacen("product:", "produkt:", 1),
        format!("{good}\nextra: 1\n"),
    ];
    for text in &wrong {
        assert_ne!(*text, good);
        assert!(
            kmipkit::profiles::load_str(text).is_err(),
            "the loader takes:\n{text}"
        );
        assert!(
            !valid(&schema, &schema, &yaml_json(text)),
            "the schema takes:\n{text}"
        );
    }
}

/// A `vendor.yaml` as JSON, whose numbers go between quotes: every scalar is a text.
fn vendor_json(text: &str) -> Value {
    fn texts(node: Node) -> Value {
        match node {
            Node::Text(text, _) => Value::String(text),
            Node::List(items, _) => Value::Array(items.into_iter().map(texts).collect()),
            Node::Map(entries, _) => Value::Object(
                entries
                    .into_iter()
                    .map(|(key, _, value)| (key, texts(value)))
                    .collect(),
            ),
        }
    }
    texts(yaml::document(text).unwrap())
}

#[test]
fn the_files_of_the_vendors_are_valid_and_the_wrong_ones_are_not() {
    let schema = schema("kmip-vendor.schema.json");
    let mut files = Vec::new();
    yaml_files(&root().join("vendors"), &mut files);
    assert!(files.len() >= 2, "{files:?}");
    for file in &files {
        let text = fs::read_to_string(file).unwrap();
        let taken = kmipkit::vendors::check(&text);
        assert!(taken.is_ok(), "{}: {}", file.display(), taken.unwrap_err());
        assert!(
            valid(&schema, &schema, &vendor_json(&text)),
            "{}",
            file.display()
        );
    }
    // Those whose fault the validator above can see: it knows no patterns, and a schema
    // does not see two rows with one number, a name of KMIP...
    for name in [
        "attributes-of-nobody",
        "fields",
        "format-of-later",
        "nothing-said",
        "of-1-5-0",
        "rows",
        "shape",
        "tables",
        "types",
        "unknown-keys",
    ] {
        let file = root().join(format!("tests/vendors/wrong/{name}.yaml"));
        let text = fs::read_to_string(&file).unwrap();
        assert!(kmipkit::vendors::check(&text).is_err(), "{name}");
        assert!(!valid(&schema, &schema, &vendor_json(&text)), "{name}");
    }
}

/// The names of the policy's schema are the names this crate knows.
#[test]
fn the_names_of_the_schema_are_those_of_the_crate() {
    let schema = schema("kmip-policy.schema.json");
    let strings = |value: &Value| -> BTreeSet<String> {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    };
    let fields = strings(&schema["$defs"]["field"]["enum"]);
    let tags: BTreeSet<String> = Tag::ENTRIES.iter().map(|e| e.name.to_string()).collect();
    assert_eq!(fields, tags);
    let by_field = schema["$defs"]["by_field"]["properties"]
        .as_object()
        .unwrap();
    for entry in Tag::ENTRIES {
        let tag = Tag::from_name(entry.name).unwrap();
        let given = by_field.get(entry.name);
        match names::kind(tag) {
            Kind::Other => assert!(given.is_none(), "{}", entry.name),
            Kind::Enumeration | Kind::Mask => {
                let given = given.unwrap_or_else(|| panic!("{} is not in the schema", entry.name));
                let pointer = given["$ref"].as_str().unwrap().strip_prefix('#').unwrap();
                let given = schema.pointer(pointer).unwrap();
                let expected: BTreeSet<String> = names::value_names(tag)
                    .into_iter()
                    .map(String::from)
                    .collect();
                assert_eq!(
                    strings(&given["anyOf"][0]["enum"]),
                    expected,
                    "{}",
                    entry.name
                );
            }
        }
    }
}
