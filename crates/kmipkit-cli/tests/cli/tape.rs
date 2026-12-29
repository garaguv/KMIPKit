//! `kmipkit tape`: the keys of tapes.

use super::objects::{sent, text};
use super::*;
use kmipkit::protocol::operations::{CreateRequest, LocateRequest};
use serde_json::json;

const TAPE: [&str; 6] = [
    "--format",
    "lto6",
    "--unauthenticated-kad",
    "000fa0ff",
    "--authenticated-kad",
    "0A0b",
];
const BARCODE: [&str; 2] = ["--barcode", "XXA012L6"];

fn tape(command: &str, more: &[&str]) -> Vec<String> {
    let all = [&["tape", command], &TAPE[..], more].concat();
    all.into_iter().map(String::from).collect()
}

fn run(lab: &Lab, args: &[String]) -> Ran {
    lab.run(&args.iter().map(String::as_str).collect::<Vec<_>>())
}

fn asked_to_locate(lab: &Lab) -> Vec<Tag> {
    let asked: LocateRequest = sent(lab, Operation::Locate);
    let tags = asked.attributes.iter().map(|its| its.tag().known());
    tags.map(|tag| tag.expect("one of KMIP")).collect()
}

#[test]
fn the_attributes_of_a_tape_are_shown_without_a_server() {
    let lab = Lab::new("tape-attributes");
    let bare = |more: &[&str]| {
        let all = tape("attributes", more);
        lab.bare(&all.iter().map(String::as_str).collect::<Vec<_>>(), &[])
    };
    let ran = bare(&[&BARCODE[..], &["--json"]].concat());
    assert_eq!(
        ran.json(),
        json!({"namespace": "LIBRARY-LTO6", "key_identifier": "000FA0FF0A0B", "barcode": "XXA012L6"})
    );
    assert_eq!(bare(&["--json"]).json()["barcode"], Value::Null);

    // As it is printed, another command takes it: here, for a key that was made elsewhere.
    let shown = bare(&BARCODE);
    assert_eq!(shown.code, 0, "{}", shown.err);
    let raw = lab.secret("raw.key", "0123456789abcdef0123456789abcdef");
    for version in [Version::V2_1, Version::V3_0] {
        lab.server.state.lock().unwrap().versions = vec![version];
        let ran = lab.run_with(
            &["key", "import", &raw, "--attribute", "@-", "--json"],
            shown.out.as_bytes(),
        );
        assert_eq!(ran.code, 0, "{version}: {}", ran.err);
        let id = text(&ran.json()["id"]).to_string();
        let found = run(&lab, &tape("find", &[]));
        assert_eq!((found.code, found.out), (0, format!("{id}\n")), "{version}");
        lab.ok(&["key", "destroy", &id, "--yes", "--json"]);
    }
}

#[test]
fn the_key_of_a_tape_is_made_once_and_found_by_its_kad() {
    let lab = Lab::new("tape-key");
    let none = run(&lab, &tape("find", &["--json"]));
    assert_eq!(none.code, 3, "{}", none.err);
    assert_eq!(
        none.json(),
        json!({"namespace": "LIBRARY-LTO6", "key_identifier": "000FA0FF0A0B", "ids": []})
    );
    assert!(none.err.contains("no key has"), "{}", none.err);

    let dry = run(
        &lab,
        &tape("create-key", &[&BARCODE[..], &["--dry-run"]].concat()),
    );
    assert_eq!(dry.code, 0, "{}", dry.err);
    assert!(
        dry.out
            .starts_with("not sent, as this is a dry run: Create\n"),
        "{}",
        dry.out
    );
    assert_eq!(run(&lab, &tape("find", &[])).out, "");

    let more = ["--name", "backup-42", "--activate", "--json"];
    let create = tape("create-key", &[&BARCODE[..], &more].concat());
    let made = run(&lab, &create);
    assert_eq!(made.code, 0, "{}", made.err);
    let made = made.json();
    let id = text(&made["id"]);
    assert_eq!(
        made,
        json!({"id": id, "activated": true, "namespace": "LIBRARY-LTO6",
            "key_identifier": "000FA0FF0A0B"})
    );
    let asked: CreateRequest = sent(&lab, Operation::Create);
    let barcode = asked.attributes.iter().find_map(|its| match its {
        Attribute::AlternativeName(name) => Some(name.value.as_str()),
        _ => None,
    });
    assert_eq!(barcode, Some("XXA012L6"));
    let shown = lab.ok(&["key", "show", id, "--json"]);
    assert_eq!(
        (&shown["algorithm"], &shown["length"], &shown["names"]),
        (&json!("AES"), &json!(256), &json!(["backup-42"]))
    );
    assert_eq!(shown["usage"], json!(["Encrypt", "Decrypt"]));

    // The barcode is never looked for, not even before a key is made.
    let by_kad = [Tag::ObjectType, Tag::ApplicationSpecificInformation];
    assert_eq!(asked_to_locate(&lab), by_kad);
    let found = run(&lab, &tape("find", &[]));
    assert_eq!((found.code, found.out), (0, format!("{id}\n")));
    assert_eq!(asked_to_locate(&lab), by_kad);
    assert_eq!(run(&lab, &tape("find", &BARCODE)).code, 2);

    // The same KAD again makes no key.
    let again = run(&lab, &tape("create-key", &BARCODE));
    assert_eq!((again.code, again.out.as_str()), (1, ""));
    assert!(again.err.contains(id), "{}", again.err);
    assert_eq!(run(&lab, &tape("find", &[])).code, 0);
}

/// Another program may have repeated it: nothing says which key is of the tape.
#[test]
fn two_keys_of_a_tape_are_not_one() {
    let lab = Lab::new("tape-two");
    let attributes = tape("attributes", &BARCODE);
    let shown = lab.bare(
        &attributes.iter().map(String::as_str).collect::<Vec<_>>(),
        &[],
    );
    let ids = [(); 2].map(|()| {
        let create = ["key", "create", "--attribute", "@-", "--json"];
        let ran = lab.run_with(&create, shown.out.as_bytes());
        assert_eq!(ran.code, 0, "{}", ran.err);
        text(&ran.json()["id"]).to_string()
    });
    // A server that gives them one by one, too.
    for longest in [usize::MAX, 1] {
        lab.server.state.lock().unwrap().longest_page = longest;
        let ran = run(&lab, &tape("find", &[]));
        assert_eq!(ran.code, 3, "{}", ran.err);
        assert_eq!(ran.out, format!("{}\n{}\n", ids[0], ids[1]));
        assert!(ran.err.contains("more than one key"), "{}", ran.err);
    }
    lab.server.state.lock().unwrap().longest_page = usize::MAX;
    lab.ok(&["key", "destroy", &ids[0], "--yes", "--json"]);
    // The same key twice is one.
    lab.server.state.lock().unwrap().locates_twice = true;
    assert_eq!(run(&lab, &tape("find", &[])).code, 0);
}

#[test]
fn what_is_wrong_of_a_tape_is_wrong_usage() {
    let lab = Lab::new("tape-wrong");
    let long = "00".repeat(13);
    for (args, why) in [
        (&["--unauthenticated-kad", "00"][..], "--format"),
        (
            &["--format", "dlt", "--unauthenticated-kad", "00"],
            "--format dlt",
        ),
        (&["--format", "lto6"], "both KADs"),
        (
            &["--format", "lto6", "--unauthenticated-kad", "0"],
            "two digits",
        ),
        (
            &["--format", "lto4", "--authenticated-kad", &long],
            "at most 12 bytes",
        ),
        (
            &[
                "--format",
                "LTO7",
                "--authenticated-kad",
                &long,
                "--barcode",
                "",
            ],
            "barcode",
        ),
    ] {
        let ran = lab.bare(&[&["tape", "attributes"], args].concat(), &[]);
        assert_eq!((ran.code, ran.out.as_str()), (2, ""), "{args:?}");
        assert!(ran.err.contains(why), "{args:?}: {}", ran.err);
    }
    let without = run(&lab, &tape("create-key", &[]));
    assert_eq!(without.code, 2, "{}", without.err);
    assert!(without.err.contains("--barcode"), "{}", without.err);
}

/// One that may not be the only one is not said to be the key of the tape.
#[test]
fn a_key_of_a_tape_is_the_only_one_or_it_is_an_error() {
    let lab = Lab::new("tape-incomplete");
    let create = tape("create-key", &BARCODE);
    assert_eq!(run(&lab, &create).code, 0);
    assert_eq!(run(&lab, &tape("find", &[])).code, 0);
    lab.server.state.lock().unwrap().ignores_offset_items = true;
    let ran = run(&lab, &tape("find", &[]));
    assert_eq!((ran.code, ran.out.as_str()), (1, ""), "{}", ran.err);
    assert!(ran.err.contains("may have more"), "{}", ran.err);
}
