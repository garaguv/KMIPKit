//! `kmipkit vendor list` and `show`; `vendor check` is tested in `main.rs`.

use super::*;
use serde_json::json;

const VENDOR: &str = r#"format: 1
product: Example KMS
tags:
  rows:
    - { value: "54A001", name: Example Tier, type: Text String }
"#;

#[test]
fn what_a_product_adds_to_kmip() {
    let lab = Lab::new("vendor-show");
    let file = lab.path("vendor.yaml");
    std::fs::write(&file, VENDOR).unwrap();
    let all = lab.bare(&["vendor", "list", "--vendor-file", &file, "--json"], &[]);
    let all = all.json();
    let all = all["vendors"].as_array().unwrap();
    let mine = json!({"name": "example", "product": "Example KMS", "tags": 1, "values": 0});
    assert!(all.contains(&mine), "{all:?}");
    assert!(all.iter().any(|one| one["name"] == "cosmian"));
    let text = lab.bare(&["vendor", "list"], &[]).out;
    assert!(
        text.contains("cosmian  Cosmian KMS  ") && !text.contains("example"),
        "{text}"
    );

    let shown = lab.bare(
        &[
            "vendor",
            "show",
            "example",
            "--vendor-file",
            &file,
            "--json",
        ],
        &[],
    );
    let shown = shown.json();
    let tag = &shown["tags"][0];
    assert_eq!(
        (&tag["number"], &tag["name"]),
        (&json!("0x54a001"), &json!("Example Tier"))
    );
    assert_eq!(
        (&tag["type"], &tag["until"]),
        (&json!("Text String"), &json!(null))
    );
    assert_eq!(tag.as_object().unwrap().len(), 6, "{tag}");
    assert_eq!(shown["values"], json!([]));

    let cosmian = lab
        .bare(&["vendor", "show", "Cosmian KMS", "--json"], &[])
        .json();
    assert_eq!(
        (&cosmian["name"], &cosmian["product"]),
        (&json!("cosmian"), &json!("Cosmian KMS"))
    );
    let value = &cosmian["values"][0];
    for key in [
        "of",
        "mask",
        "number",
        "name",
        "wire_name",
        "since",
        "until",
    ] {
        assert!(value.get(key).is_some(), "{key}: {value}");
    }
    let text = lab.bare(&["vendor", "show", "cosmian"], &[]).out;
    assert!(text.starts_with("Cosmian KMS\ntags:\n  0x54"), "{text}");
    let none = lab.bare(&["vendor", "show", "nobody"], &[]);
    assert_eq!(none.code, 1);
    assert!(none.err.contains("cosmian"), "{}", none.err);
}
