//! `kmipkit attribute`: the attributes of an object, one by one.

use super::*;
use serde_json::json;

fn make(lab: &Lab) -> String {
    let made = lab.ok(&["key", "create", "--json"]);
    made["id"].as_str().unwrap().to_string()
}

/// The values of one attribute.
fn values(lab: &Lab, id: &str, name: &str) -> Vec<Value> {
    let read = lab.ok(&["attribute", "get", id, name, "--json"]);
    let vendor = name.contains(':');
    let of = |one: &&Value| {
        vendor && one["name"] == name || !vendor && one["name"] != "Cryptographic Length"
    };
    let all = read["attributes"].as_array().unwrap();
    all.iter()
        .filter(of)
        .map(|one| one["value"].clone())
        .collect()
}

#[test]
fn an_attribute_is_added_changed_and_deleted() {
    let lab = Lab::new("attribute-life");
    for version in [Version::V2_1, Version::V3_0] {
        lab.server.state.lock().unwrap().versions = vec![version];
        let id = make(&lab);
        let (one, two) = (format!("one-{version}"), format!("two-{version}"));
        for name in [&one, &two] {
            let added = lab.ok(&["attribute", "add", &id, &format!("name={name}"), "--json"]);
            assert_eq!(added, json!({"id": id, "name": "Name", "value": name}));
        }
        assert_eq!(values(&lab, &id, "name"), [json!(one), json!(two)]);

        let (old, new) = (format!("name={two}"), format!("name=three-{version}"));
        let modify = [
            "attribute",
            "modify",
            &id,
            &new,
            "--current",
            &old,
            "--json",
        ];
        let modified = lab.ok(&modify);
        assert_eq!(
            modified,
            json!({"id": id, "name": "Name", "value": new[5..]})
        );
        assert_eq!(values(&lab, &id, "name"), [json!(one), json!(new[5..])]);

        let gone = lab.ok(&["attribute", "delete", &id, &new, "--yes", "--json"]);
        assert_eq!(gone, json!({"id": id, "name": "Name", "value": new[5..]}));
        assert_eq!(values(&lab, &id, "name"), [json!(one)]);
        let gone = lab.ok(&["attribute", "delete", &id, "name", "--yes", "--json"]);
        assert_eq!(gone, json!({"id": id, "name": "Name", "value": null}));
        assert_eq!(values(&lab, &id, "name"), Vec::<Value>::new());
        // What is not there is not deleted.
        let again = lab.run(&["attribute", "delete", &id, "name", "--yes"]);
        assert_eq!(again.code, 1);
    }
}

/// What it takes away cannot be read again: it asks, and can be tried.
#[test]
fn a_deletion_asks_first() {
    let lab = Lab::new("attribute-asks");
    let id = make(&lab);
    for name in ["name=one", "name=two"] {
        lab.ok(&["attribute", "add", &id, name, "--json"]);
    }
    let both = [json!("one"), json!("two")];
    for (what, says) in [
        ("name", "the attribute Name, with all its values"),
        ("name=two", "the value two of the attribute Name"),
    ] {
        let delete = ["attribute", "delete", &id, what];
        let asked = lab.run(&delete);
        assert_eq!(asked.code, 2, "{}", asked.out);
        let says = format!("This deletes {says}, of the object {id}");
        assert!(asked.err.contains(&says), "{}", asked.err);
        assert!(asked.err.contains("--yes is required"), "{}", asked.err);
        assert_eq!(values(&lab, &id, "name"), both);

        let dry = lab.run(&[&delete[..], &["--dry-run"]].concat());
        assert_eq!((dry.code, &*dry.err), (0, ""));
        assert!(dry.out.contains("Delete Attribute"), "{}", dry.out);
        assert_eq!(values(&lab, &id, "name"), both);
    }
    let done = lab.run(&["attribute", "delete", &id, "name", "--yes"]);
    assert_eq!(done.code, 0, "{}", done.err);
    assert_eq!(values(&lab, &id, "name"), Vec::<Value>::new());
}

#[test]
fn one_of_a_vendor_and_one_of_a_file() {
    let lab = Lab::new("attribute-vendor");
    let id = make(&lab);
    let set = lab.run(&["attribute", "set", &id, "example:tier=gold"]);
    assert_eq!(
        (set.code, set.out),
        (0, format!("{id}  example:tier: gold\n"))
    );
    assert_eq!(values(&lab, &id, "example:tier"), [json!("gold")]);
    let gone = lab.run(&["attribute", "delete", &id, "example:tier", "--yes"]);
    assert_eq!(gone.out, format!("{id}  example:tier: deleted\n"));

    let limits = lab.path("limits.json");
    let text = r#"{"tag": "UsageLimits", "value": [
        {"tag": "UsageLimitsTotal", "type": "LongInteger", "value": 1000},
        {"tag": "UsageLimitsCount", "type": "LongInteger", "value": 1000},
        {"tag": "UsageLimitsUnit", "type": "Enumeration", "value": "Byte"}]}"#;
    std::fs::write(&limits, text).unwrap();
    let set = lab.ok(&["attribute", "set", &id, &format!("@{limits}"), "--json"]);
    let value = json!({"Usage Limits Total": 1000, "Usage Limits Count": 1000,
        "Usage Limits Unit": "Byte"});
    assert_eq!(
        set,
        json!({"id": id, "name": "Usage Limits", "value": value})
    );
    assert_eq!(
        values(&lab, &id, "usage limits"),
        std::slice::from_ref(&value)
    );
    let text = lab
        .run(&["attribute", "set", &id, &format!("@{limits}")])
        .out;
    // Read, not compared as a text: the order of the fields depends on the
    // features of serde_json that the rest of the build turns on.
    let fields = text.strip_prefix(&format!("{id}  Usage Limits: ")).unwrap();
    assert_eq!(serde_json::from_str::<Value>(fields).unwrap(), value);

    // One at a time: with several, some could be done and others not.
    let several = lab.path("several.xml");
    let text = r#"<Attributes><Comment type="TextString" value="a"/><Description type="TextString" value="b"/></Attributes>"#;
    std::fs::write(&several, text).unwrap();
    let ran = lab.run(&["attribute", "set", &id, &format!("@{several}")]);
    assert_eq!(ran.code, 2, "{}", ran.out);
    assert!(ran.err.contains("only one"), "{}", ran.err);
}

#[test]
fn all_the_attributes_and_those_that_cannot_be_read() {
    let lab = Lab::new("attribute-get");
    let id = make(&lab);
    let read = lab.ok(&[
        "attribute",
        "get",
        &id,
        "state",
        "State",
        "object-type",
        "--json",
    ]);
    assert_eq!(read["id"], id.as_str());
    let all = read["attributes"].as_array().unwrap();
    for has in [
        json!({"name": "State", "value": "Pre-Active"}),
        json!({"name": "Object Type", "value": "Symmetric Key"}),
    ] {
        assert_eq!(all.iter().filter(|one| **one == has).count(), 1, "{read}");
    }
    assert!(read["unreadable"].is_array() && read.as_object().unwrap().len() == 3);

    // A State that is a number of another type.
    lab.server.state.lock().unwrap().garbles = vec![Tag::State];
    let read = lab.ok(&["attribute", "get", &id, "state", "--json"]);
    let unread = json!({"name": "State", "value": 0});
    assert!(
        read["unreadable"].as_array().unwrap().contains(&unread),
        "{read}"
    );
    let text = lab.run(&["attribute", "get", &id, "state"]).out;
    assert!(
        text.contains("  State: 0  (not as KMIP defines it)\n"),
        "{text}"
    );

    assert_eq!(lab.run(&["attribute", "get", &id, "colour"]).code, 2);
    assert_eq!(lab.run(&["attribute", "get"]).code, 2);
    // For each identifier of the standard input.
    let each = lab.run_with(
        &["attribute", "get", "-", "object type"],
        format!("{id}\n").as_bytes(),
    );
    let line = format!("{id}  Object Type: Symmetric Key\n");
    assert!(
        each.code == 0 && each.out.contains(&line),
        "{}{}",
        each.out,
        each.err
    );
}

#[test]
fn the_names_of_the_attributes_alone() {
    let lab = Lab::new("attribute-list");
    let id = make(&lab);
    lab.ok(&[
        "attribute",
        "add",
        &id,
        "example:tier=gold\nid  State",
        "--json",
    ]);
    assert_eq!(lab.run(&["attribute", "list", &id]).code, 1);
    lab.server.state.lock().unwrap().units = Some(0);
    let listed = lab.ok(&["attribute", "list", &id, "--json"]);
    let names = listed["attributes"].as_array().unwrap();
    for name in ["State", "Cryptographic Algorithm", "example:tier"] {
        assert!(names.iter().any(|one| one == name), "{listed}");
    }
    assert_eq!(
        (listed["id"].as_str(), listed.as_object().unwrap().len()),
        (Some(id.as_str()), 2)
    );
    let text = lab.run(&["attribute", "list", &id]).out;
    assert!(
        text.starts_with(&format!("{id}  ")) && text.lines().count() == 1,
        "{text}"
    );
    // What a value has does not make a line of its own.
    let text = lab.run(&["attribute", "get", &id, "example:tier"]).out;
    assert!(text.contains("example:tier: gold\\nid  State\n"), "{text}");
}

#[test]
fn a_number_is_adjusted_in_the_server() {
    let lab = Lab::new("attribute-adjust");
    lab.server.state.lock().unwrap().units = Some(0);
    let id = make(&lab);
    lab.ok(&["attribute", "set", &id, "rotate interval=100", "--json"]);
    lab.ok(&["attribute", "set", &id, "extractable=false", "--json"]);
    let adjust = |more: &[&str]| lab.run(&[&["attribute", "adjust", &id], more].concat());
    let shape = |by: Value, negated: bool, name: &str| json!({"id": id, "name": name, "by": by, "negated": negated});
    let interval = "Rotate Interval";
    let more = adjust(&["rotate interval", "--by", "50", "--json"]);
    assert_eq!(
        more.json(),
        shape(json!(50), false, interval),
        "{}",
        more.err
    );
    let less = adjust(&["rotate interval", "--by", "-30", "--json"]);
    assert_eq!(
        less.json(),
        shape(json!(-30), false, interval),
        "{}",
        less.err
    );
    let one = adjust(&["rotate interval", "--json"]);
    assert_eq!(one.json(), shape(json!(1), false, interval), "{}", one.err);
    assert_eq!(values(&lab, &id, "rotate interval"), [json!(121)]);
    let negated = adjust(&["extractable", "--negate", "--json"]);
    assert_eq!(
        negated.json(),
        shape(Value::Null, true, "Extractable"),
        "{}",
        negated.err
    );
    assert_eq!(values(&lab, &id, "extractable"), [json!(true)]);
    let date = "activation date=2027-01-31T12:00:00Z";
    lab.ok(&["attribute", "set", &id, date, "--json"]);
    let later = adjust(&["activation date", "--by", "86400", "--json"]);
    assert_eq!(
        later.json(),
        shape(json!(86400), false, "Activation Date"),
        "{}",
        later.err
    );
    assert_eq!(
        values(&lab, &id, "activation date"),
        [json!("2027-02-01T12:00:00+00:00")]
    );

    // The type of one of a vendor, which its name does not say: the request shows it.
    for (kind, by, written) in [
        ("integer", "8", "8\n"),
        ("long-integer", "8", "8\n"),
        ("big-integer", "18446744073709551616", "(16 bytes, hidden)"),
        ("interval", "8", "8\n"),
        ("date-time", "8", "1970-01-01T00:00:08"),
        ("date-time-extended", "8", "8\n"),
    ] {
        let tried = adjust(&["example:tier", "--by", by, "--as", kind, "--dry-run"]);
        assert_eq!(tried.code, 0, "{kind}: {}", tried.err);
        let written = format!("AdjustmentValue: {written}");
        assert!(tried.out.contains(&written), "{kind}: {}", tried.out);
    }

    for wrong in [
        &["example:tier", "--by", "1", "--as", "text"][..],
        &["example:tier", "--by", "3000000000", "--as", "integer"],
        &["example:tier", "--as", "integer"],
        &["rotate interval", "--by", "0"],
        &["rotate interval", "--by", "1", "--negate"],
        &["name", "--by", "1"],
        &["colour"],
        &[],
    ] {
        let ran = adjust(wrong);
        assert_eq!(ran.code, 2, "{wrong:?}: {}", ran.err);
    }
}

#[test]
fn what_changes_an_attribute_can_be_tried_first() {
    let lab = Lab::new("attribute-dry-run");
    let id = make(&lab);
    for (words, operation) in [
        (&["add", &id, "name=never"][..], "Add Attribute"),
        (&["set", &id, "name=never"], "Set Attribute"),
        (&["modify", &id, "name=never"], "Modify Attribute"),
        (&["delete", &id, "name"], "Delete Attribute"),
        (&["adjust", &id, "rotate interval"], "Adjust Attribute"),
    ] {
        let ran = lab.run(&[&["attribute"], words, &["--dry-run"]].concat());
        assert_eq!(ran.code, 0, "{}", ran.err);
        assert!(
            ran.out.contains(&format!("dry run: {operation}\n")),
            "{}",
            ran.out
        );
        assert!(ran.out.contains(&id), "{}", ran.out);
    }
    for wrong in [
        &["add", &id][..],
        &["set", &id, "colour=red"],
        &["modify", &id, "state"],
    ] {
        assert_eq!(
            lab.run(&[&["attribute"], wrong].concat()).code,
            2,
            "{wrong:?}"
        );
    }
}
