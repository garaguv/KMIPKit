//! `kmipkit key`: what is listed, and the life of a key after it is made.

use super::*;
use serde_json::json;

fn make(lab: &Lab, arguments: &[&str]) -> String {
    let made = lab.ok(&[&["key", "create", "--json"], arguments].concat());
    made["id"].as_str().unwrap().to_string()
}

/// The server answers also of the use of a key, which has 100 units left.
fn counting(name: &str) -> Lab {
    let lab = Lab::new(name);
    lab.server.state.lock().unwrap().units = Some(100);
    lab
}

fn ids(lab: &Lab, filters: &[&str]) -> Value {
    lab.ok(&[&["key", "list", "--ids", "--json"], filters].concat())["ids"].clone()
}

#[test]
fn a_list_of_what_is_asked_for() {
    let lab = Lab::new("key-list");
    let one = make(&lab, &["--name", "one"]);
    let two = make(&lab, &["--name", "two"]);
    let three = make(&lab, &["--name", "three"]);
    lab.ok(&["attribute", "set", &two, "example:tier=gold", "--json"]);

    assert_eq!(
        ids(&lab, &["--type", "symmetric-key"]),
        json!([one, two, three])
    );
    assert_eq!(ids(&lab, &["--type", "certificate"]), json!([]));
    assert_eq!(
        ids(&lab, &["--attribute", "example:tier=gold"]),
        json!([two])
    );
    let both = [
        "--attribute",
        "example:tier=gold",
        "--attribute",
        "name=one",
    ];
    assert_eq!(ids(&lab, &both), json!([]));

    // They were made today.
    assert_eq!(
        ids(&lab, &["--since", "2020-01-01"]),
        json!([one, two, three])
    );
    assert_eq!(ids(&lab, &["--until", "2020-01-01"]), json!([]));
    let years = ["--since", "2020-01-01", "--until", "2020-12-31T23:59:59Z"];
    assert_eq!(ids(&lab, &years), json!([]));

    // Those skipped are in the count of the server, and are not more to show.
    for says in [true, false] {
        lab.server.state.lock().unwrap().says_located_items = says;
        let rest = lab.ok(&["key", "list", "--ids", "--offset", "1", "--json"]);
        assert_eq!(rest, json!({"ids": [two, three], "more": false}), "{says}");
        let page = [
            "key", "list", "--ids", "--offset", "1", "--limit", "1", "--json",
        ];
        assert_eq!(lab.ok(&page), json!({"ids": [two], "more": true}), "{says}");
    }

    lab.server.state.lock().unwrap().archived = vec![one.clone()];
    assert_eq!(ids(&lab, &[]), json!([two, three]));
    assert_eq!(ids(&lab, &["--archived"]), json!([one]));

    for wrong in [
        &["--type", "sheet"][..],
        &["--since", "yesterday"],
        &["--since", "2027-01-02", "--until", "2027-01-01"],
        &["--attribute", "colour=red"],
        &["--offset", "-1"],
    ] {
        let ran = lab.run(&[&["key", "list"], wrong].concat());
        assert_eq!(ran.code, 2, "{wrong:?}: {}", ran.err);
    }
}

/// What it prints is what another command reads, and nothing if there is none.
#[test]
fn the_identifiers_alone_are_for_another_command() {
    let lab = Lab::new("key-ids");
    let (one, two) = (make(&lab, &[]), make(&lab, &[]));
    let listed = lab.run(&["key", "list", "--ids"]);
    assert_eq!(listed.out, format!("{one}\n{two}\n"));
    let ran = lab.run_with(&["key", "activate", "-"], listed.out.as_bytes());
    assert_eq!(ran.code, 0, "{}", ran.err);
    let none = lab.run(&["key", "list", "--ids", "--state", "pre-active"]);
    assert_eq!((none.code, none.out.as_str()), (0, ""));
    // It does not ask for what it does not show.
    let traced = lab.run(&["key", "list", "--ids", "--trace"]);
    assert!(!traced.err.contains("GetAttributes"), "{}", traced.err);
}

#[test]
fn a_compromise_says_when_it_was() {
    let lab = Lab::new("key-compromised");
    // It keeps what a revocation says.
    lab.server.state.lock().unwrap().moves = fake::moving::Moves::ExportAndImport;
    for version in [Version::V2_1, Version::V3_0] {
        lab.server.state.lock().unwrap().versions = vec![version];
        let id = make(&lab, &["--activate"]);
        let revoke = |reason| {
            let at = ["--compromised-at", "2026-12-01"];
            lab.run(
                &[
                    &["key", "revoke", &id, "--yes", "--reason", reason],
                    &at[..],
                ]
                .concat(),
            )
        };
        let wrong = revoke("superseded");
        assert_eq!(wrong.code, 2);
        assert!(wrong.err.contains("--compromised-at"), "{}", wrong.err);
        let done = revoke("compromise");
        assert_eq!(done.code, 0, "{}", done.err);
        assert!(done.out.ends_with("now Compromised\n"), "{}", done.out);
        let when = [
            "attribute",
            "get",
            &id,
            "compromise occurrence date",
            "--json",
        ];
        let when = lab.ok(&when);
        let all = when["attributes"].as_array().unwrap();
        let date =
            json!({"name": "Compromise Occurrence Date", "value": "2026-12-01T00:00:00+00:00"});
        assert!(all.contains(&date), "{when}");
    }
}

#[test]
fn a_key_is_retired_whatever_its_state_is() {
    let lab = Lab::new("key-retire");
    for version in [Version::V2_1, Version::V3_0] {
        lab.server.state.lock().unwrap().versions = vec![version];
        let (idle, active) = (make(&lab, &[]), make(&lab, &["--activate"]));
        let retire = ["key", "retire", &active, "--reason", "cessation"];
        assert_eq!(lab.run(&["key", "retire", &active, "--yes"]).code, 2);
        let asked = lab.run(&retire);
        assert_eq!(asked.code, 2);
        assert!(asked.err.contains("--yes is required"), "{}", asked.err);
        let dry = lab.run(&[&retire[..], &["--dry-run"]].concat());
        let first = if version < Version::V3_0 {
            "Revoke"
        } else {
            "Deactivate"
        };
        assert!(
            dry.out.contains(&format!("dry run: {first}\n")),
            "{}",
            dry.out
        );
        assert_eq!(
            lab.ok(&["key", "show", &active, "--json"])["state"],
            "Active"
        );

        let done = lab.ok(&[&retire[..], &["--yes", "--json"]].concat());
        assert_eq!(
            done,
            json!({"id": active, "retired": true, "state": "Destroyed"})
        );
        let done = lab.run(&["key", "retire", &idle, "--reason", "cessation", "--yes"]);
        assert_eq!(done.out, format!("{idle}: retired, now Destroyed\n"));
    }
}

#[test]
fn an_object_is_obliterated_in_3_0() {
    let lab = counting("key-obliterate");
    lab.server.state.lock().unwrap().versions = vec![Version::V3_0];
    let id = make(&lab, &[]);
    assert_eq!(lab.run(&["key", "obliterate", &id]).code, 2);
    let dry = lab.run(&["key", "obliterate", &id, "--dry-run"]);
    assert!(dry.out.contains("dry run: Obliterate\n"), "{}", dry.out);
    let done = lab.ok(&["key", "obliterate", &id, "--yes", "--json"]);
    assert_eq!(done, json!({"id": id, "obliterated": true}));
    assert_eq!(lab.run(&["key", "show", &id]).code, 1);

    // KMIP 2.1 does not have it, and the library says so.
    lab.server.state.lock().unwrap().versions = vec![Version::V2_1];
    let id = make(&lab, &[]);
    let ran = lab.run(&["key", "obliterate", &id, "--yes"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("2.1"), "{}", ran.err);
    assert_eq!(lab.run(&["key", "show", &id]).code, 0);
}

#[test]
fn an_object_is_archived_and_recovered() {
    let lab = Lab::new("key-archive");
    let id = make(&lab, &[]);
    // A server without the operation says it.
    let ran = lab.run(&["key", "archive", &id]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("not supported"), "{}", ran.err);

    lab.server.state.lock().unwrap().agrees = true;
    let dry = lab.run(&["key", "archive", &id, "--dry-run"]);
    assert!(dry.out.contains("dry run: Archive\n"), "{}", dry.out);
    let dry = lab.run(&["key", "recover", &id, "--dry-run"]);
    assert!(dry.out.contains("dry run: Recover\n"), "{}", dry.out);
    let archived = lab.ok(&["key", "archive", &id, "--json"]);
    assert_eq!(archived, json!({"id": id, "may_archive": true}));
    let recovered = lab.ok(&["key", "recover", &id, "--json"]);
    assert_eq!(recovered, json!({"id": id, "recovered": true}));
}

#[test]
fn the_server_says_whether_a_key_may_be_used_so() {
    let lab = counting("key-check");
    let id = make(&lab, &["--usage", "encrypt"]);
    let check = |wanted: &[&str]| lab.run(&[&["key", "check", &id], wanted].concat());
    let yes = check(&[
        "--usage", "encrypt", "--count", "100", "--lease", "60", "--json",
    ]);
    assert_eq!(yes.code, 0, "{}", yes.err);
    let shape = json!({"id": id, "allowed": true, "denied_usage": [], "denied_count": null,
        "denied_lease_seconds": null});
    assert_eq!(yes.json(), shape);

    let not = [
        "--usage",
        "encrypt,sign",
        "--count",
        "101",
        "--lease",
        "7200",
    ];
    let no = check(&[&not[..], &["--json"]].concat());
    assert_eq!(no.code, 3, "{}", no.err);
    let shape = json!({"id": id, "allowed": false, "denied_usage": ["Sign", "Encrypt"],
        "denied_count": 101, "denied_lease_seconds": 7200});
    assert_eq!(no.json(), shape);
    let text = "not allowed: Sign, Encrypt; a count of 101; a lease of 7200 seconds\n";
    assert_eq!(check(&not).out, format!("{id}: {text}"));

    assert_eq!(check(&[]).code, 2);
    assert_eq!(check(&["--usage", "fly"]).code, 2);
    assert_eq!(check(&["--count", "0"]).code, 2);
}

#[test]
fn a_key_is_leased() {
    let lab = counting("key-lease");
    let id = make(&lab, &[]);
    let dry = lab.run(&["key", "lease", &id, "--dry-run"]);
    assert!(dry.out.contains("dry run: Obtain Lease\n"), "{}", dry.out);
    let lease = lab.ok(&["key", "lease", &id, "--json"]);
    let shape =
        json!({"id": id, "lease_seconds": 3600, "last_change": "2027-01-15T08:00:00+00:00"});
    assert_eq!(lease, shape);
    assert_eq!(lab.run(&["key", "lease", "no-such-key"]).code, 1);
}

#[test]
fn units_of_a_key_are_allocated() {
    let lab = counting("key-allocate");
    let id = make(&lab, &[]);
    let allocate = |more: &[&str]| lab.run(&[&["key", "allocate", &id], more].concat());
    assert_eq!(allocate(&[]).code, 2);
    let dry = allocate(&["--count", "60", "--dry-run"]);
    assert!(
        dry.out.contains("dry run: Get Usage Allocation\n"),
        "{}",
        dry.out
    );
    // The input is not a terminal: it says what it would take, and does not.
    let asked = allocate(&["--count", "60"]);
    assert_eq!((asked.code, asked.out.as_str()), (2, ""), "{}", asked.err);
    for says in [
        "takes 60 units",
        &id,
        "do not come back",
        "--yes is required",
    ] {
        assert!(asked.err.contains(says), "{says}: {}", asked.err);
    }
    let left = || lab.server.state.lock().unwrap().units;
    assert_eq!(left(), Some(100));
    let done = allocate(&["--count", "60", "--yes", "--json"]);
    assert_eq!(done.json(), json!({"id": id, "allocated": 60}));
    assert_eq!(left(), Some(40));
    let refused = allocate(&["--count", "60", "--yes"]);
    assert_eq!(refused.code, 1);
    assert!(refused.err.contains("40 units"), "{}", refused.err);
}
