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

/// What is wrong in a file may quote it, and is still a line for each problem.
#[test]
fn a_problem_of_a_file_has_one_line() {
    let lab = Lab::new("problem-lines");
    let (policy, vendor) = (lab.path("policy.yaml"), lab.path("vendor.yaml"));
    std::fs::write(&policy, format!("{POLICY}\"a\\nb: valid\": 1\n")).unwrap();
    std::fs::write(&vendor, "\"a\\nb: valid\": 1\n").unwrap();
    for args in [
        ["policy", "validate", &policy],
        ["vendor", "check", &vendor],
    ] {
        let ran = lab.bare(&args, &[]);
        assert_eq!(ran.code, 3, "{}{}", ran.out, ran.err);
        assert!(ran.out.contains("a\\nb"), "{}", ran.out);
        let own = |line: &str| line.starts_with(args[2]);
        assert!(ran.out.lines().all(own), "{}", ran.out);
    }
}

/// The host of a server of the file, its password and the signature of a policy
/// are looked at before any command does anything, a dry run too.
#[test]
fn what_is_refused_is_refused_in_every_command_and_in_a_dry_run() {
    let lab = Lab::new("refused");
    let id = make(&lab, "kept");
    let payload = lab.path("destroy.json");
    let object = format!(
        r#"{{"tag":"RequestPayload","value":[{{"tag":"UniqueIdentifier","type":"TextString","value":"{id}"}}]}}"#
    );
    std::fs::write(&payload, object).unwrap();
    let password = lab.secret("password", "of the file");
    let config = lab.path("config.yaml");
    let server = format!(
        "    host: localhost\n    ca: {}\n    cert: {}\n    key: {}\n",
        lab.path("ca.pem"),
        lab.path("client.pem"),
        lab.path("client.key")
    );
    let port = lab.server.port;
    std::fs::write(
        &config,
        format!(
            "servers:\n  lab:\n{server}    port: {port}\n    username: ana\n    password-file: {password}\n  \
             plain:\n{server}    port: {port}\n  \
             off:\n{server}    port: 1\n    username: ana\n    password-file: {password}\n"
        ),
    )
    .unwrap();
    let unsigned = lab.path("policy.yaml");
    std::fs::write(&unsigned, POLICY).unwrap();
    let key = lab.path("trusted.pem");
    let pair = openssl::pkey::PKey::generate_ed25519().unwrap();
    std::fs::write(&key, pair.public_key_to_pem().unwrap()).unwrap();

    let received = || lab.server.state.lock().unwrap().received.len();
    let before = received();
    let run = |args: &[&str], more: &[&str], env: &[(&str, &str)]| {
        let named = ["--config", &config, "--server", "lab"];
        lab.given(&[args, &named[..], more].concat(), env, Some(id.as_bytes()))
    };
    let other = ["--host", "127.0.0.1"];
    let policy = ["--policy", &unsigned, "--trusted", &key];
    let variable = ("KMIP_PASSWORD", "of the variable");
    for command in [
        &["send", &payload, "--operation", "Destroy", "--yes"][..],
        &["send", &payload, "--operation", "Destroy", "--dry-run"],
        &["key", "destroy", "-", "--yes"],
        &["key", "destroy", "-", "--dry-run"],
        &["key", "create", "--dry-run"],
    ] {
        for (more, env, code, why) in [
            (&other[..], &[][..], 2, "server lab is localhost"),
            (&[], &[("KMIP_HOST", "127.0.0.1")], 2, "says 127.0.0.1"),
            (&[], &[variable], 2, "KMIP_PASSWORD is set"),
            (&policy, &[], 1, "sign"),
        ] {
            let ran = run(command, more, env);
            assert_eq!(ran.code, code, "{command:?} {more:?}: {}", ran.err);
            assert!(ran.err.contains(why), "{command:?}: {}", ran.err);
            assert_eq!(ran.out, "", "{command:?}");
        }
    }
    assert_eq!(received(), before);

    // What sends nothing has no password to refuse.
    let shown = run(&["message", "show", &payload], &[], &[variable]);
    assert_eq!(shown.code, 0, "{}", shown.err);
    // Nor has the other server of a transfer, which takes none from a variable.
    let journal = lab.path("journal");
    let moved = [
        "transfer",
        "old",
        "--config",
        &config,
        "--server",
        "plain",
        "--to-server",
        "off",
        "--journal",
        &journal,
    ];
    let ran = lab.bare(&moved, &[variable]);
    assert_eq!(ran.code, 1, "{}{}", ran.out, ran.err);
    assert!(ran.err.contains("could not connect"), "{}", ran.err);
}
