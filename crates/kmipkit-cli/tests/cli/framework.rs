//! What every command has: identifiers from the standard input, `--dry-run` and
//! `--trace`.

use super::*;

fn make(lab: &Lab, name: &str) -> String {
    let made = lab.ok(&["key", "create", "--name", name, "--json"]);
    made["id"].as_str().unwrap().to_string()
}

#[test]
fn a_command_is_done_for_each_identifier_of_the_standard_input() {
    let lab = Lab::new("each");
    let (one, two) = (make(&lab, "one"), make(&lab, "two"));
    let ids = format!("{one}\n\nno-such-key\n  {two}  \n");
    let ran = lab.run_with(&["key", "activate", "-", "--json"], ids.as_bytes());
    // One that fails does not stop the next, and the exit status says it.
    assert_eq!(ran.code, 1, "{}{}", ran.out, ran.err);
    let results = &ran.json()["results"];
    assert_eq!(results[0]["id"], one.as_str());
    assert_eq!(results[0]["state"], "Active");
    assert_eq!(results[1]["id"], "no-such-key");
    assert_eq!(results[1]["error"]["kind"], "SERVER");
    assert_eq!(results[2]["state"], "Active");
    assert_eq!(results.as_array().unwrap().len(), 3);
    let shown = lab.run_with(&["key", "show", "-"], format!("{one}\n{two}\n").as_bytes());
    assert_eq!(
        (shown.code, shown.out.lines().count()),
        (0, 2),
        "{}",
        shown.out
    );
}

#[test]
fn what_asks_does_not_ask_for_identifiers_of_the_standard_input() {
    let lab = Lab::new("each-asks");
    let id = make(&lab, "kept");
    let ran = lab.run_with(&["key", "destroy", "-"], id.as_bytes());
    assert_eq!(ran.code, 2);
    assert!(ran.err.contains("--yes is required"), "{}", ran.err);
    assert_eq!(
        lab.ok(&["key", "show", &id, "--json"])["state"],
        "Pre-Active"
    );
    // The command line is wrong for all of them: it is said once.
    let ran = lab.run_with(&["key", "revoke", "-", "--yes"], id.as_bytes());
    assert_eq!((ran.code, ran.out.as_str()), (2, ""), "{}", ran.err);
    let ran = lab.run_with(&["key", "destroy", "-", "--yes"], id.as_bytes());
    assert_eq!(ran.code, 0, "{}{}", ran.out, ran.err);
    assert_eq!(ran.out, format!("{id}: Destroyed\n"));
}

#[test]
fn a_dry_run_shows_the_first_change_and_does_not_send_it() {
    let lab = Lab::new("dry-run");
    let id = make(&lab, "kept");
    let ran = lab.run(&["key", "destroy", &id, "--dry-run"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(
        ran.out
            .starts_with("not sent, as this is a dry run: Destroy\n")
    );
    assert!(ran.out.contains(&id), "{}", ran.out);
    assert_eq!(
        lab.ok(&["key", "show", &id, "--json"])["state"],
        "Pre-Active"
    );

    let shape = lab.ok(&["key", "create", "--name", "never", "--dry-run", "--json"]);
    assert_eq!(shape["dry_run"], true);
    assert_eq!(shape["requests"][0]["operations"][0], "Create");
    let message = shape["requests"][0]["message"].as_str().unwrap();
    assert!(message.contains("never"), "{message}");
    let listed = lab.ok(&["key", "list", "--name", "never", "--json"]);
    assert_eq!(listed["keys"], serde_json::json!([]));

    // Of a key to register, what is shown does not have the key.
    let file = lab.secret("raw.key", "0123456789abcdef");
    let ran = lab.run(&["key", "import", &file, "--dry-run"]);
    assert!(ran.out.contains("(16 bytes, hidden)"), "{}", ran.out);
    assert!(!ran.out.contains("0123456789abcdef"));
    assert!(!ran.out.contains("30313233"));
}

/// The policies come first: what they refuse is an error in a dry run too.
#[test]
fn a_dry_run_says_what_the_policies_refuse() {
    let lab = Lab::new("dry-run-policies");
    let policy = lab.path("policy.yaml");
    std::fs::write(&policy, POLICY).unwrap();
    let create = |length| {
        lab.run(&[
            "key",
            "create",
            "--length",
            length,
            "--policy",
            &policy,
            "--dry-run",
        ])
    };
    let short = create("128");
    assert_eq!(short.code, 1, "{}{}", short.out, short.err);
    assert!(short.err.contains("REFUSED"), "{}", short.err);
    assert_eq!(create("256").code, 0);
}

#[test]
fn the_trace_has_the_messages_and_not_their_secrets() {
    let lab = Lab::new("trace");
    let file = lab.secret("raw.key", "0123456789abcdef");
    let ran = lab.run(&[
        "key", "import", &file, "--name", "traced", "--trace", "--json",
    ]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    // What the command says is still alone on the standard output.
    let id = ran.json()["id"].as_str().unwrap().to_string();
    assert!(ran.err.contains("kmip: request\n") && ran.err.contains("traced"));
    assert!(ran.err.contains("kmip: response after") && ran.err.contains(&id));
    let export = lab.run(&[
        "key",
        "export",
        &id,
        "--trace",
        "--out",
        &lab.path("again.key"),
    ]);
    assert_eq!(export.code, 0, "{}", export.err);
    for text in [&ran.err, &export.err] {
        assert!(text.contains("hidden)"), "{text}");
        assert!(!text.contains("0123456789abcdef") && !text.contains("30313233"));
    }
}

#[test]
fn the_help_of_a_group_has_its_commands() {
    let lab = Lab::new("group-help");
    let help = lab.bare(&["key", "--help"], &[]);
    assert_eq!(help.code, 0);
    assert!(help.out.contains("key destroy") && !help.out.contains("policy rotate"));
}
