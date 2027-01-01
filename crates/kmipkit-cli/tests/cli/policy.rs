//! `kmipkit policy sign`, `verify`, `fetch`, `migrate`, `sign-dual` and
//! `verify-dual`. The older ones are in `main.rs`, and the central server in
//! `central.rs`.

use super::*;

use kmipkit::Client;
use kmipkit::protocol::objects::{ManagedObject, OpaqueObject};
use kmipkit::spec::State;
use openssl::pkey::PKey;

/// A key that signs policies, as `NAME.key` and `NAME.pub` of the lab, and the
/// text of its private key that no output may have.
pub fn signing(lab: &Lab, name: &str) -> (String, String, String) {
    let key = PKey::generate_ed25519().unwrap();
    let private = String::from_utf8(key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let public = lab.path(&format!("{name}.pub"));
    std::fs::write(&public, key.public_key_to_pem().unwrap()).unwrap();
    let hidden = private.lines().nth(1).unwrap().to_string();
    (lab.secret(&format!("{name}.key"), &private), public, hidden)
}

fn write(lab: &Lab, name: &str, text: &str) -> String {
    let path = lab.path(name);
    std::fs::write(&path, text).unwrap();
    path
}

/// The keys of an object of `--json`, in order.
pub fn names(json: &Value) -> Vec<&str> {
    let mut names: Vec<&str> = json.as_object().unwrap().keys().map(|k| &**k).collect();
    names.sort_unstable();
    names
}

#[test]
fn a_policy_is_signed_and_verified() {
    let lab = Lab::new("policy-sign");
    let (key, public, hidden) = signing(&lab, "one");
    let (_, other, _) = signing(&lab, "other");
    // With the line ends of Windows, which the signature covers too.
    let policy = write(&lab, "test.yaml", &POLICY.replace('\n', "\r\n"));
    let out = lab.path("signed.yaml");
    let sign = [
        "policy",
        "sign",
        &policy,
        "--sign-with",
        &key,
        "--out",
        &out,
        "--json",
    ];
    let ran = lab.bare(&sign, &[]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    let made = ran.json();
    assert_eq!(names(&made), ["file", "policy", "serial", "version"]);
    assert_eq!(
        (&made["policy"], &made["serial"]),
        (&"test".into(), &0.into())
    );
    assert_eq!(made["file"], out.as_str());
    assert!(!ran.out.contains(&hidden) && !ran.err.contains(&hidden));
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(text.starts_with(&POLICY.replace('\n', "\r\n")), "{text}");
    assert!(text.contains("# kmipkit-signature: "), "{text}");
    // It is still a policy, and no file is written over.
    assert_eq!(lab.bare(&["policy", "validate", &out], &[]).code, 0);
    assert_eq!(lab.bare(&sign, &[]).code, 1);

    let good = lab.bare(
        &[
            "policy",
            "verify",
            &out,
            "--trusted",
            &other,
            "--trusted",
            &public,
            "--json",
        ],
        &[],
    );
    assert_eq!(good.code, 0, "{}{}", good.out, good.err);
    let good = good.json();
    assert_eq!(names(&good), ["path", "policies", "verified"]);
    let one = &good["policies"][0];
    assert_eq!(
        names(one),
        ["file", "policy", "problem", "serial", "verified", "version"]
    );
    assert_eq!(
        (&one["verified"], &one["problem"]),
        (&true.into(), &Value::Null)
    );
    assert_eq!(one["version"], made["version"]);

    // Of another key, changed, or not signed: each is a finding.
    let changed = write(&lab, "changed.yaml", &text.replace("256}", "128}"));
    for (file, trusted) in [(&out, &other), (&changed, &public), (&policy, &public)] {
        let bad = ["policy", "verify", file, "--trusted", trusted, "--json"];
        let bad = lab.bare(&bad, &[]);
        assert_eq!(bad.code, 3, "{}{}", bad.out, bad.err);
        assert_eq!(bad.json()["verified"], false);
        assert_eq!(bad.json()["policies"][0]["policy"], Value::Null);
        assert!(bad.json()["policies"][0]["problem"].is_string());
    }

    // Of a folder, each one, but for who gets which.
    let folder = lab.path("folder");
    std::fs::create_dir(&folder).unwrap();
    let verify = || lab.bare(&["policy", "verify", &folder, "--trusted", &public], &[]);
    assert_eq!(verify().code, 1, "nothing is not a good policy");
    std::fs::copy(&out, lab.path("folder/a.yaml")).unwrap();
    write(&lab, "folder/clients.yaml", "format: 1\n");
    assert_eq!(verify().code, 0, "{}", verify().out);
    std::fs::copy(&policy, lab.path("folder/b.yaml")).unwrap();
    let ran = verify();
    assert_eq!(ran.code, 3);
    assert!(ran.out.contains("not signed"), "{}", ran.out);
}

#[test]
fn what_is_signed_is_a_policy_with_a_digest_of_its_own() {
    let lab = Lab::new("policy-sign-digest");
    let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let private = String::from_utf8(key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let public = lab.path("rsa.pub");
    std::fs::write(&public, key.public_key_to_pem().unwrap()).unwrap();
    let rsa = lab.secret("rsa.key", &private);
    let policy = write(&lab, "test.yaml", POLICY);
    let sign = |policy: &str, out: &str, more: &[&str]| {
        let args = ["policy", "sign", policy, "--sign-with", &rsa, "--out", out];
        lab.bare(&[&args[..], more].concat(), &[])
    };
    let out = lab.path("signed.yaml");
    assert_eq!(sign(&policy, &out, &["--digest", "sha384"]).code, 0);
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(text.contains("signature: sha384:"), "{text}");
    let verify = ["policy", "verify", &out, "--trusted", &public];
    assert_eq!(lab.bare(&verify, &[]).code, 0);

    let never = lab.path("never.yaml");
    assert_eq!(sign(&policy, &never, &["--digest", "md5"]).code, 1);
    let wrong = write(&lab, "wrong.yaml", "format: 1\nnombre: x\n");
    assert_eq!(sign(&wrong, &never, &[]).code, 1);
    assert!(!std::path::Path::new(&never).exists());

    // The command line: what is missing, and two things from one input.
    for wrong in [
        &["policy", "sign", &policy, "--out", &never][..],
        &["policy", "sign", &policy, "--sign-with", &rsa],
        &["policy", "sign", "-", "--sign-with", "-", "--out", &never],
        &["policy", "verify", &out],
    ] {
        assert_eq!(lab.bare(wrong, &[]).code, 2, "{wrong:?}");
    }
    // The key from the standard input, as a vault gives it.
    let args = [
        "policy",
        "sign",
        &policy,
        "--sign-with",
        "-",
        "--out",
        &never,
    ];
    let ran = lab.given(&args, &[], Some(private.as_bytes()));
    assert_eq!(ran.code, 0, "{}", ran.err);
}

/// Keeps `text` in the server as the *Opaque Object* `name`.
fn keep(lab: &Lab, name: &str, text: &str, kind: u32) {
    let object = ManagedObject::OpaqueObject(OpaqueObject::new(kind, text.as_bytes()));
    let mut client = Client::builder("localhost")
        .port(lab.server.port)
        .tls(lab.certificates.config())
        .connect()
        .unwrap();
    client.register(object).name(name).send().unwrap();
}

#[test]
fn policies_are_fetched_from_a_server() {
    const POLICY_TYPE: u32 = kmipkit_agility::POLICY_DATA_TYPE;
    let lab = Lab::new("policy-fetch");
    keep(&lab, "test", POLICY, POLICY_TYPE);
    // Two policies of one set do not have a recipe of the same name.
    let other = POLICY.replace("test", "other").replace("dek", "other-dek");
    keep(&lab, "other", &other, 0x8000_0007);
    keep(&lab, "note", "a secret: hunter2", 0x8000_0007);
    let out = lab.path("policies");
    let fetched = lab.ok(&["policy", "fetch", "test", "other", "--out", &out, "--json"]);
    assert_eq!(names(&fetched), ["folder", "others", "policies"]);
    assert_eq!(fetched["folder"], out.as_str());
    let one = &fetched["policies"][0];
    let keys = ["deprecated", "id", "policy", "problem", "serial", "version"];
    assert_eq!(names(one), keys);
    assert_eq!(
        (&one["policy"], &one["deprecated"]),
        (&"test".into(), &false.into())
    );
    assert_eq!(
        std::fs::read_to_string(lab.path("policies/test.yaml")).unwrap(),
        POLICY
    );
    // What it wrote is what --policy takes.
    let small = lab.run(&["key", "create", "--length", "128", "--policy", &out]);
    assert!(small.err.contains("aes-256"), "{}", small.err);
    assert_eq!(lab.run(&["policy", "fetch", "test", "--out", &out]).code, 1);

    // Without names, only what says that it is a policy is read, and nothing of
    // the rest is shown.
    let ran = lab.run(&["policy", "fetch"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.out.starts_with("test ") && ran.out.contains("2 opaque objects do not say"));
    assert!(!ran.out.contains("hunter2") && !ran.err.contains("hunter2"));

    // One that is not good: none is written.
    let (_, public, _) = signing(&lab, "one");
    let never = lab.path("never");
    let ran = lab.run(&[
        "policy",
        "fetch",
        "test",
        "--trusted",
        &public,
        "--out",
        &never,
        "--json",
    ]);
    assert_eq!(ran.code, 3, "{}{}", ran.out, ran.err);
    assert_eq!(ran.json()["folder"], Value::Null);
    assert!(
        ran.json()["policies"][0]["problem"]
            .as_str()
            .unwrap()
            .contains("not signed")
    );
    assert!(!std::path::Path::new(&never).exists());
    let none = lab.run(&["policy", "fetch", "nobody"]);
    assert_eq!(none.code, 1);
    assert!(none.err.contains("nobody"), "{}", none.err);
}

/// What a server gives as policies has an end, in number and in bytes.
#[test]
fn so_many_policies_are_fetched_and_no_more() {
    let lab = Lab::new("policy-fetch-most");
    keep(&lab, "test", POLICY, 0x8000_0007);
    let ran = lab.run(&[&["policy", "fetch"][..], &["test"; 1025]].concat());
    assert_eq!(ran.code, 1, "{}", ran.out);
    assert!(ran.err.contains("at most 1024"), "{}", ran.err);
    let large = "#".repeat(9 << 20);
    keep(&lab, "one", &large, 0x8000_0007);
    keep(&lab, "two", &large, 0x8000_0007);
    let ran = lab.run(&["policy", "fetch", "one", "two"]);
    assert_eq!(ran.code, 1, "{}", ran.out);
    assert!(ran.err.contains("over 16777216 bytes"), "{}", ran.err);
}

/// A file that has no end is not read whole.
#[cfg(unix)]
#[test]
fn a_policy_is_read_up_to_a_size() {
    let lab = Lab::new("policy-endless");
    let (key, public, _) = signing(&lab, "one");
    let out = lab.path("signed.yaml");
    for args in [
        &[
            "policy",
            "sign",
            "/dev/zero",
            "--sign-with",
            &key,
            "--out",
            &out,
        ][..],
        &["policy", "verify", "/dev/zero", "--trusted", &public],
    ] {
        let ran = lab.bare(args, &[]);
        assert!(
            [1, 3].contains(&ran.code),
            "{args:?}: {}{}",
            ran.out,
            ran.err
        );
        assert!(!std::path::Path::new(&out).exists());
    }
}

/// `POLICY` when its keys were of 128 bits.
fn before() -> String {
    POLICY.replace("256", "128")
}

/// What keeps a key in the server is compared too, as the library does.
#[test]
fn a_key_that_may_leave_the_server_is_not_what_a_recipe_that_says_no_says() {
    let lab = Lab::new("policy-migrate-extractable");
    let with = |name: &str, says: &str| {
        let policy = format!(
            "format: 1
name: kept
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: 256, {says}}}
"
        );
        write(&lab, name, &policy)
    };
    let may = with("may.yaml", "Extractable: true");
    lab.ok(&[
        "key",
        "create",
        "--policy",
        &may,
        "--recipe",
        "dek",
        "--name",
        "k",
        "--activate",
        "--json",
    ]);
    let found = |policy: &str| lab.ok(&["policy", "migrate", policy, "--dry-run", "--json"]);
    assert_eq!(found(&may)["to_migrate"], serde_json::json!([]));
    let kept = with("kept.yaml", "Extractable: false");
    let why = found(&kept)["to_migrate"][0]["why"].to_string();
    assert!(why.contains("Extractable"), "{why}");
    lab.ok(&["policy", "migrate", &kept, "--yes", "--json"]);
    assert_eq!(found(&kept)["to_migrate"], serde_json::json!([]));
}

#[test]
fn a_pair_with_a_usage_for_both_and_another_for_one_key_is_as_its_recipe() {
    let lab = Lab::new("policy-migrate-pair");
    let policy = "format: 1
name: pairs
recipes:
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 2048, Cryptographic Usage Mask: [Verify]}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
";
    let path = write(&lab, "pairs.yaml", policy);
    lab.ok(&[
        "key",
        "create",
        "--policy",
        &path,
        "--recipe",
        "signing",
        "--name",
        "k",
        "--activate",
        "--json",
    ]);
    let found = |policy: &str| lab.ok(&["policy", "migrate", policy, "--dry-run", "--json"]);
    assert_eq!(found(&path)["to_migrate"], serde_json::json!([]));
    let other = write(&lab, "other.yaml", &policy.replace("[Sign]", "[Decrypt]"));
    let to_migrate = &found(&other)["to_migrate"];
    assert_eq!(to_migrate.as_array().unwrap().len(), 1);
    // The plan says what the new keys will have.
    let plan = to_migrate[0]["plan"].as_str().unwrap();
    let made: Vec<&str> = plan
        .lines()
        .filter(|line| line.contains("to be made"))
        .collect();
    assert!(
        made.len() == 2 && made[0].contains("[Decrypt]") && made[1].contains("[Verify]"),
        "{plan}"
    );
}

#[test]
fn a_key_that_is_not_what_its_recipe_says_is_migrated() {
    let lab = Lab::new("policy-migrate");
    let (old, new) = (
        write(&lab, "old.yaml", &before()),
        write(&lab, "new.yaml", POLICY),
    );
    let create = |policy: &str, name: &str| {
        let made = lab.ok(&[
            "key",
            "create",
            "--policy",
            policy,
            "--recipe",
            "dek",
            "--name",
            name,
            "--activate",
            "--json",
        ]);
        made["id"].as_str().unwrap().to_string()
    };
    let (first, _) = (create(&old, "data"), create(&new, "right"));
    let nothing = lab.ok(&[
        "policy", "migrate", &old, "--name", "data", "--recipe", "dek", "--json",
    ]);
    assert_eq!(nothing["to_migrate"], serde_json::json!([]));

    let dry = lab.ok(&["policy", "migrate", &new, "--dry-run", "--json"]);
    assert_eq!(names(&dry), ["complete", "migrated", "to_migrate"]);
    let found = dry["to_migrate"].as_array().unwrap();
    assert_eq!(
        (found.len(), names(&found[0])),
        (1, vec!["error", "id", "name", "plan", "recipe", "why"])
    );
    let plan = found[0]["plan"].as_str().unwrap();
    assert!(
        plan.contains("replacement: to be made: algorithm AES, 256 bits"),
        "{plan}"
    );
    assert_eq!(
        (&found[0]["id"], &found[0]["name"]),
        (&first.as_str().into(), &"data".into())
    );
    assert_eq!(
        found[0]["why"],
        format!("the Cryptographic Length of {first} is 128, and the recipe \"dek\" says 256")
    );
    assert_eq!(dry["migrated"], serde_json::json!([]));

    // It asks, and says what it would touch.
    let asked = lab.run(&["policy", "migrate", &new]);
    assert_eq!(asked.code, 2, "{}", asked.out);
    assert!(
        asked.err.contains(&first) && asked.err.contains("--yes"),
        "{}",
        asked.err
    );
    assert_eq!(
        lab.ok(&["key", "show", &first, "--json"])["names"][0],
        "data"
    );

    let done = lab.ok(&["policy", "migrate", &new, "--no-trial", "--yes", "--json"]);
    let one = &done["migrated"][0];
    assert_eq!(names(one), ["error", "id", "name", "problems", "replaced"]);
    assert_eq!(one["replaced"], first.as_str());
    assert_eq!(
        (&one["error"], &one["problems"]),
        (&Value::Null, &serde_json::json!([]))
    );
    let key = lab.ok(&["key", "show", one["id"].as_str().unwrap(), "--json"]);
    assert_eq!(
        (&key["length"], &key["names"][0]),
        (&256.into(), &"data".into())
    );
    // The old one keeps its data.
    let kept = lab.ok(&["key", "show", &first, "--json"]);
    assert_eq!(
        (&kept["state"], &kept["names"]),
        (&"Active".into(), &serde_json::json!([]))
    );
    let again = lab.run(&["policy", "migrate", &new, "--yes"]);
    assert_eq!(
        (again.code, &*again.out),
        (0, "every key is what its recipe says\n")
    );

    // A key that no policy marked: with its name and its recipe.
    lab.ok(&[
        "key",
        "create",
        "--name",
        "bare",
        "--length",
        "128",
        "--activate",
        "--json",
    ]);
    let bare = ["policy", "migrate", &new, "--name", "bare", "--yes"];
    assert_eq!(lab.run(&bare).code, 2, "--recipe is missing");
    let of = |recipe| lab.run(&[&bare[..], &["--recipe", recipe]].concat());
    assert_eq!(of("no-such-recipe").code, 1);
    // One that the server refuses is said, and it is not a success.
    lab.server.state.lock().unwrap().refuses = vec![Operation::Create];
    let refused = of("dek");
    assert_eq!(refused.code, 1, "{}", refused.out);
    assert!(
        refused.out.contains("not migrated bare: "),
        "{}",
        refused.out
    );
    lab.server.state.lock().unwrap().refuses.clear();
    let ran = of("dek");
    assert_eq!(ran.code, 0, "{}{}", ran.out, ran.err);
    assert!(ran.out.contains("\nmigrated bare: "), "{}", ran.out);
    let gone = [
        "policy", "migrate", &new, "--name", "nobody", "--recipe", "dek",
    ];
    assert_eq!(lab.run(&gone).code, 1);
}

/// Two policies with a recipe of one name: each migrates the keys that its own recipe made,
/// also in a new version of it.
#[test]
fn a_policy_migrates_only_the_keys_that_it_marked() {
    let lab = Lab::new("policy-migrate-own");
    let named = |policy: &str| policy.replacen("name: test", "name: other", 1);
    let old = write(&lab, "old.yaml", &before());
    let other = write(&lab, "other.yaml", &named(POLICY));
    due_key(&lab, &old);
    let found = |policy: &str, more: &[&str]| {
        let args = ["policy", "migrate", policy, "--dry-run", "--json"];
        let listed = lab.ok(&[&args[..], more].concat())["to_migrate"].clone();
        listed.as_array().unwrap().len()
    };
    assert_eq!(found(&other, &[]), 0);
    // With its name and its recipe, it is the person who says it.
    assert_eq!(found(&other, &["--name", "data", "--recipe", "dek"]), 1);
    let new = write(&lab, "new.yaml", POLICY);
    assert_eq!(found(&new, &[]), 1);
}

/// What it would do with a pair that signs, with the trial and without, and with one that
/// the policies would refuse.
#[test]
fn a_dry_run_says_what_it_would_do_and_what_it_could_not() {
    let lab = Lab::new("policy-migrate-plan");
    let pair = |algorithm: &str, rules: &str| {
        format!(
            "format: 1
name: payments
recipes:
  signing:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: {algorithm}, Cryptographic Length: 256}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
{rules}"
        )
    };
    let refuses = "rules:
  - rule: none
    operations: [Create Key Pair]
    names: [docs]
    field: Cryptographic Algorithm
    deny: Ed25519
";
    let old = write(&lab, "old.yaml", &pair("ECDSA", ""));
    let new = write(&lab, "new.yaml", &pair("Ed25519", ""));
    let strict = write(&lab, "strict.yaml", &pair("Ed25519", refuses));
    lab.ok(&[
        "key",
        "create",
        "--policy",
        &old,
        "--recipe",
        "signing",
        "--name",
        "docs",
        "--activate",
        "--json",
    ]);
    let trial = "signs a trial";
    let dry = ["policy", "migrate", &new, "--dry-run"];
    let ran = lab.run(&dry);
    assert_eq!(ran.code, 0, "{}{}", ran.out, ran.err);
    assert!(ran.out.contains(trial), "{}", ran.out);
    let ran = lab.run(&[&dry[..], &["--no-trial"]].concat());
    assert_eq!(ran.code, 0, "{}{}", ran.out, ran.err);
    assert!(ran.out.contains("replacement: to be made"), "{}", ran.out);
    assert!(!ran.out.contains(trial), "{}", ran.out);

    let ran = lab.run(&["policy", "migrate", &strict, "--dry-run", "--json"]);
    assert_eq!(ran.code, 1, "{}{}", ran.out, ran.err);
    let said: Value = serde_json::from_str(&ran.out).unwrap();
    let key = &said["to_migrate"][0];
    assert_eq!(key["plan"], Value::Null);
    assert!(key["error"].as_str().unwrap().contains("none"), "{key}");
    assert_eq!(said["migrated"], serde_json::json!([]));
}

/// Its time is also for what it asks of each key after the list.
#[test]
fn a_key_that_takes_long_to_compare_is_given_up() {
    let lab = Lab::new("policy-migrate-time");
    let policy = write(&lab, "new.yaml", POLICY);
    lab.ok(&[
        "key",
        "create",
        "--policy",
        &policy,
        "--recipe",
        "dek",
        "--name",
        "data",
        "--activate",
        "--json",
    ]);
    // The list takes one of these, and leaves less than another.
    lab.server.state.lock().unwrap().attributes_take = std::time::Duration::from_millis(1200);
    let ran = lab.run(&[
        "policy",
        "migrate",
        &policy,
        "--dry-run",
        "--time-limit",
        "2",
    ]);
    assert_eq!(ran.code, 1, "{}{}", ran.out, ran.err);
}

/// One that stopped before the new key had the name is gone on with.
#[test]
fn a_migration_that_stopped_is_found() {
    for version in [Version::V2_1, Version::V3_0] {
        goes_on(version);
    }
}

fn goes_on(version: Version) {
    let lab = Lab::new("policy-migrate-stopped");
    lab.server.state.lock().unwrap().versions = vec![version];
    let (old, new) = (
        write(&lab, "old.yaml", &before()),
        write(&lab, "new.yaml", POLICY),
    );
    lab.ok(&[
        "key",
        "create",
        "--policy",
        &old,
        "--recipe",
        "dek",
        "--name",
        "data",
        "--activate",
        "--json",
    ]);
    lab.server.state.lock().unwrap().refuses =
        vec![Operation::DeleteAttribute, Operation::ModifyAttribute];
    let migrate = ["policy", "migrate", &new, "--yes", "--json"];
    let stopped = lab.run(&migrate);
    assert_eq!(stopped.code, 1, "{}{}", stopped.out, stopped.err);
    let stopped = stopped.json()["migrated"][0].clone();
    assert!(
        !stopped["problems"].as_array().unwrap().is_empty(),
        "{stopped}"
    );
    lab.server.state.lock().unwrap().refuses.clear();
    let done = lab.ok(&migrate);
    assert_eq!(done["to_migrate"][0]["name"], "data");
    assert_eq!(done["to_migrate"][0]["why"], "a migration of it stopped");
    // The same new key, not a third.
    assert_eq!(done["migrated"][0]["id"], stopped["id"]);
    assert_eq!(done["migrated"][0]["problems"], serde_json::json!([]));
}

const PAIRS: &str = "format: 1
name: pairs
recipes:
  rsa:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
  ed:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: Ed25519, Cryptographic Length: 256}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
";

#[test]
fn two_keys_sign_and_both_signatures_are_verified() {
    let lab = Lab::new("policy-dual");
    let policy = write(&lab, "pairs.yaml", PAIRS);
    let mut publics = Vec::new();
    for (recipe, name) in [("rsa", "one"), ("ed", "other")] {
        let made = lab.ok(&[
            "key",
            "create",
            "--policy",
            &policy,
            "--recipe",
            recipe,
            "--name",
            name,
            "--activate",
            "--json",
        ]);
        publics.push(made["public_key"].clone());
    }
    let data = write(&lab, "contract", "a contract");
    let out = lab.path("contract.sig");
    let sign = [
        "policy",
        "sign-dual",
        &policy,
        &data,
        "--with",
        "rsa=one",
        "--out",
    ];
    let made = lab.ok(&[&sign[..], &[&out, "--with", "ed=other", "--json"]].concat());
    assert_eq!(names(&made), ["file", "signatures"]);
    assert_eq!(made["file"], out.as_str());
    for (at, public) in publics.iter().enumerate() {
        let one = &made["signatures"][at];
        assert_eq!(names(one), ["name", "public_key", "recipe", "signature"]);
        assert_eq!(&one["public_key"], public);
    }

    let verify = |data: &str, more: &[&str]| {
        let args = ["policy", "verify-dual", &policy, data, &out, "--json"];
        lab.run(&[&args[..], more].concat())
    };
    // The file does not say by itself whose signatures count.
    let ids: Vec<&str> = (made["signatures"].as_array().unwrap().iter())
        .map(|one| one["public_key"].as_str().unwrap())
        .collect();
    let unsaid = verify(&data, &[]);
    assert_eq!(unsaid.code, 2, "{}", unsaid.out);
    assert!(unsaid.err.contains("--signed-by"), "{}", unsaid.err);
    let one = verify(&data, &["--signed-by", ids[0]]);
    assert_eq!(one.code, 3, "{}{}", one.out, one.err);
    assert_eq!(one.json()["verified"], false);
    assert!(one.json()["message"].as_str().unwrap().contains(ids[1]));
    let both = ["--signed-by", ids[0], "--signed-by", ids[1]];
    let good = verify(&data, &both);
    assert_eq!(good.code, 0, "{}{}", good.out, good.err);
    let good = good.json();
    assert_eq!(names(&good), ["message", "signatures", "verified"]);
    assert_eq!(
        (&good["verified"], &good["message"]),
        (&true.into(), &Value::Null)
    );
    assert_eq!(
        names(&good["signatures"][1]),
        ["check", "public_key", "why"]
    );
    assert_eq!(good["signatures"][1]["check"], "valid");

    let other = write(&lab, "other", "another contract");
    let bad = verify(
        &other,
        &["--any-key", "--one-is-enough", "--without-private-key"],
    );
    assert_eq!(bad.code, 3, "{}{}", bad.out, bad.err);
    assert_eq!(bad.json()["verified"], false);
    assert_eq!(bad.json()["signatures"][0]["check"], "invalid");
    // The policies are applied: a key they refuse now does not count.
    let strict = format!(
        "{}rules:\n  - rule: no-rsa\n    field: Cryptographic Algorithm\n    deny: [RSA]\n",
        PAIRS.replace("RSA", "ECDSA").replace("3072", "256")
    );
    let strict = write(&lab, "strict.yaml", &strict);
    let denied = lab.run(&[
        "policy",
        "verify-dual",
        &strict,
        &data,
        &out,
        "--any-key",
        "--json",
    ]);
    assert_eq!(denied.code, 3, "{}{}", denied.out, denied.err);
    assert_eq!(denied.json()["signatures"][0]["check"], "denied");
    assert!(denied.json()["signatures"][0]["why"].is_string());

    // One key, or none that is a pair: nothing is written.
    let never = lab.path("never.sig");
    let before = lab.server.state.lock().unwrap().received.len();
    let once = lab.run(&[&sign[..], &[&never]].concat());
    assert_eq!(once.code, 2, "{}", once.err);
    let sent = lab.server.state.lock().unwrap().received.split_off(before);
    let signed =
        |item: &kmipkit::protocol::message::RequestBatchItem| item.operation == Operation::Sign;
    assert!(
        !sent
            .iter()
            .flat_map(|message| &message.batch_items)
            .any(signed)
    );
    let gone = lab.run(&[&sign[..], &[&never, "--with", "ed=nobody"]].concat());
    assert_eq!(gone.code, 1);
    assert!(!std::path::Path::new(&never).exists());
    let not_one = lab.run(&["policy", "verify-dual", &policy, &data, &data, "--any-key"]);
    assert_eq!(not_one.code, 1);
    assert!(not_one.err.contains("not the file of"), "{}", not_one.err);
}

/// The same request, refused, and sent and told.
#[test]
fn what_a_policy_does_not_allow_is_refused_or_sent_and_told() {
    let lab = Lab::new("policy-mode");
    let policy = write(&lab, "test.yaml", POLICY);
    let create = |length: &str, more: &[&str]| {
        let args = [
            "key", "create", "--length", length, "--name", length, "--policy", &policy,
        ];
        lab.run(&[&args[..], more].concat())
    };
    let there = |name: &str| {
        let listed = lab.ok(&["key", "list", "--name", name, "--json"]);
        !listed["keys"].as_array().unwrap().is_empty()
    };
    for more in [&[][..], &["--policy-mode", "enforce"]] {
        let refused = create("128", more);
        assert_eq!(refused.code, 1, "{}{}", refused.out, refused.err);
        assert!(refused.err.contains("REFUSED"), "{}", refused.err);
    }
    assert!(!there("128"));

    let sent = create("128", &["--policy-mode", "warn", "--json"]);
    assert_eq!(sent.code, 3, "{}{}", sent.out, sent.err);
    assert!(there("128") && sent.json()["id"].is_string());
    let told: Vec<&str> = sent.err.lines().collect();
    assert_eq!(told.len(), 1, "{}", sent.err);
    let line =
        "kmipkit: warning: against the policies: policy \"test\", rule \"aes-256\": Create: ";
    assert!(told[0].starts_with(line), "{}", sent.err);
    let found = &sent.json()["findings"];
    assert_eq!(found.as_array().unwrap().len(), 1);
    assert_eq!(
        names(&found[0]),
        ["kind", "message", "operation", "policy", "rule"]
    );
    assert_eq!(
        (&found[0]["kind"], &found[0]["rule"]),
        (&"not-allowed".into(), &"aes-256".into())
    );
    assert!(told[0].ends_with(found[0]["message"].as_str().unwrap()));

    // What it allows is sent in both, and the list is there, with nothing.
    for mode in ["enforce", "warn"] {
        let name = format!("allowed-{mode}");
        let args = [
            "key", "create", "--length", "256", "--name", &name, "--policy", &policy,
        ];
        let ran = lab.run(&[&args[..], &["--policy-mode", mode, "--json"]].concat());
        assert_eq!((ran.code, &*ran.err), (0, ""), "{}", ran.out);
        assert_eq!(ran.json()["findings"], serde_json::json!([]));
        assert!(there(&name));
    }
    // One that fails has them in its error, and is a failure.
    lab.server.state.lock().unwrap().refuses = vec![Operation::Create];
    let failed = create("128", &["--policy-mode", "warn", "--json"]);
    lab.server.state.lock().unwrap().refuses.clear();
    assert_eq!(failed.code, 1, "{}", failed.err);
    let (_, error) = failed.err.split_once('\n').unwrap();
    let error: Value = serde_json::from_str(error).unwrap();
    assert_eq!(error["findings"][0]["rule"], "aes-256");

    // In a dry run it is told, and not sent.
    let args = [
        "key", "create", "--length", "128", "--name", "dry", "--policy", &policy,
    ];
    let dry = lab.run(&[&args[..], &["--policy-mode", "warn", "--dry-run"]].concat());
    assert_eq!(dry.code, 3, "{}{}", dry.out, dry.err);
    assert!(dry.err.contains("aes-256") && !there("dry"));

    // The command line.
    assert_eq!(create("256", &["--policy-mode", "off"]).code, 2);
    let none = lab.run(&["key", "list", "--policy-mode", "warn"]);
    assert_eq!(none.code, 2, "{}", none.err);
}

/// A field that a policy fills in is not, and that is told too.
#[test]
fn a_field_that_is_not_filled_in_is_told() {
    let lab = Lab::new("policy-mode-fill");
    let fill = "format: 1
name: fills
rules:
  - rule: contact
    operations: [Create]
    field: Contact Information
    fill: security@example.com
";
    let policy = write(&lab, "fills.yaml", fill);
    let create = |mode| {
        let args = [
            "key",
            "create",
            "--policy",
            &policy,
            "--json",
            "--policy-mode",
            mode,
        ];
        lab.run(&args)
    };
    let filled = create("enforce");
    assert_eq!(filled.code, 0, "{}{}", filled.out, filled.err);
    let left = create("warn");
    assert_eq!(left.code, 3, "{}{}", left.out, left.err);
    assert_eq!(left.json()["findings"][0]["kind"], "not-filled");
    let live = lab.server.state.lock().unwrap().live();
    let with = live
        .iter()
        .filter(|object| object.contains("security@example.com"));
    assert_eq!(with.count(), 1, "{live:#?}");
}

/// Both keys sign what the policies would not take, and it says so of each.
/// What verifies does not count them, whatever the mode.
#[test]
fn two_signatures_that_the_policies_refuse_are_made_and_told() {
    let lab = Lab::new("policy-mode-dual");
    let policy = write(&lab, "pairs.yaml", PAIRS);
    for (recipe, name) in [("rsa", "one"), ("ed", "other")] {
        lab.ok(&[
            "key",
            "create",
            "--policy",
            &policy,
            "--recipe",
            recipe,
            "--name",
            name,
            "--activate",
            "--json",
        ]);
    }
    let strict = format!(
        "{PAIRS}rules:\n  - rule: no-sign\n    operations: [Sign]\n    field: Cryptographic Algorithm\n    deny: [RSA, Ed25519]\n"
    );
    let strict = write(&lab, "strict.yaml", &strict);
    let data = write(&lab, "contract", "a contract");
    let out = lab.path("contract.sig");
    let sign = |mode| {
        lab.run(&[
            "policy",
            "sign-dual",
            &strict,
            &data,
            "--with",
            "rsa=one",
            "--with",
            "ed=other",
            "--out",
            &out,
            "--policy-mode",
            mode,
            "--json",
        ])
    };
    let refused = sign("enforce");
    assert_eq!(refused.code, 1, "{}{}", refused.out, refused.err);
    assert!(!std::path::Path::new(&out).exists());
    let signed = sign("warn");
    assert_eq!(signed.code, 3, "{}{}", signed.out, signed.err);
    let found = signed.json()["findings"].as_array().unwrap().clone();
    assert_eq!(
        (found.len(), signed.err.lines().count()),
        (2, 2),
        "{}",
        signed.err
    );
    assert_eq!(signed.json()["signatures"].as_array().unwrap().len(), 2);

    for mode in ["enforce", "warn"] {
        let args = [
            "policy",
            "verify-dual",
            &strict,
            &data,
            &out,
            "--any-key",
            "--policy-mode",
            mode,
            "--json",
        ];
        let ran = lab.run(&args);
        assert_eq!(ran.code, 3, "{}{}", ran.out, ran.err);
        assert_eq!(ran.json()["verified"], false);
        assert_eq!(ran.json()["signatures"][0]["check"], "denied");
    }
}

/// A policy whose keys are due after 90 days, with these rules.
fn due_policy(rules: &str) -> String {
    let old = "Symmetric Key\n    attributes";
    let new = "Symmetric Key\n    rotate_every: 90 days\n    attributes";
    POLICY.replace(old, new) + rules
}

fn due_key(lab: &Lab, policy: &str) -> String {
    let made = lab.ok(&[
        "key",
        "create",
        "--activate",
        "--json",
        "--policy",
        policy,
        "--recipe",
        "dek",
        "--name",
        "data",
    ]);
    let id = made["id"].as_str().unwrap().to_string();
    let long_ago = kmipkit::protocol::operations::SetAttributeRequest::new(Attribute::InitialDate(
        978_307_200,
    ))
    .with(|made| made.unique_identifier = Some(id.as_str().into()));
    lab.client().send(&long_ago).unwrap();
    id
}

/// Two policies with a recipe of one name: each rotates the keys that its own recipe made,
/// also in a new version of it.
#[test]
fn a_policy_rotates_only_the_keys_that_it_marked() {
    let lab = Lab::new("policy-rotate-own");
    let plain = write(&lab, "plain.yaml", &due_policy(""));
    let id = due_key(&lab, &plain);
    let named = due_policy("").replacen("name: test", "name: other", 1);
    let other = write(&lab, "other.yaml", &named);
    let before = lab.server.state.lock().unwrap().stored();
    let ran = lab.ok(&["policy", "rotate", &other, "--yes", "--json"]);
    assert_eq!(ran["due"], serde_json::json!([]));
    assert_eq!(lab.server.state.lock().unwrap().stored(), before);
    let newer = write(&lab, "newer.yaml", &due_policy("# a newer version\n"));
    let ran = lab.ok(&["policy", "rotate", &newer, "--yes", "--json"]);
    assert_eq!(ran["rotated"][0]["replaced"], id.as_str());
}

/// What a command of the policies sends follows the policies it was given.
#[test]
fn the_policies_of_an_operand_are_followed() {
    let lab = Lab::new("policy-operand");
    let plain = write(&lab, "plain.yaml", &due_policy(""));
    due_key(&lab, &plain);
    let rule = "  - rule: named\n    operations: [Re-key]\n    field: Name\n    require: true\n";
    let strict = write(&lab, "strict.yaml", &due_policy(rule));
    let before = lab.server.state.lock().unwrap().stored();
    let ran = lab.run(&["policy", "rotate", &strict, "--yes"]);
    assert_eq!(ran.code, 1, "{}{}", ran.out, ran.err);
    assert!(
        ran.out.contains("not rotated data") && ran.out.contains("named"),
        "{}",
        ran.out
    );
    // Those of --policy too.
    let ran = lab.run(&["policy", "rotate", &plain, "--yes", "--policy", &strict]);
    assert_eq!(ran.code, 1, "{}{}", ran.out, ran.err);
    assert_eq!(lab.server.state.lock().unwrap().stored(), before);
    let ran = lab.run(&["policy", "rotate", &plain, "--yes"]);
    assert_eq!(ran.code, 0, "{}{}", ran.out, ran.err);
}

/// As `key rotate`: a new key that the name does not lead to, or that is not *Active*, is no
/// good end; nor is one of which it is not known.
#[test]
fn a_key_rotated_by_its_policy_that_cannot_be_used_is_told_by_the_exit_status() {
    type Breaks = fn(&mut crate::fake::FakeServer);
    let cases: [(&str, Breaks); 3] = [
        ("name", |server| server.keeps_names = true),
        ("state", |server| {
            server.rekeyed_state = Some(State::Deactivated)
        }),
        ("unread", |server| {
            server.refuses_once_rekeyed = vec![Operation::GetAttributes]
        }),
    ];
    for (what, breaks) in cases {
        let lab = Lab::new(&format!("policy-rotated-{what}"));
        let policy = write(&lab, "test.yaml", &due_policy(""));
        let old = due_key(&lab, &policy);
        breaks(&mut lab.server.state.lock().unwrap());
        let ran = lab.run(&["policy", "rotate", &policy, "--yes", "--json"]);
        assert_eq!(ran.code, 1, "{what}: {}{}", ran.out, ran.err);
        // There is a new key all the same.
        let rotated = &ran.json()["rotated"][0];
        assert!(
            rotated["id"].is_string() && rotated["id"] != old.as_str(),
            "{what}"
        );
        assert!(
            !rotated["problems"].as_array().unwrap().is_empty(),
            "{what}"
        );
    }
}

/// The name passes to a newer key between the list and the rotation, while it is confirmed.
#[test]
fn a_key_that_is_not_the_listed_one_is_not_rotated() {
    let lab = Lab::new("policy-not-listed");
    let policy = write(&lab, "test.yaml", &due_policy(""));
    let line = crate::fake::line::Line::script("rotates");
    let port = crate::servers::serve_line(&lab.certificates, &line);
    let made = lab.run_at(
        port,
        &[
            "key",
            "create",
            "--activate",
            "--json",
            "--policy",
            &policy,
            "--recipe",
            "dek",
            "--name",
            "data",
        ],
    );
    assert_eq!(made.code, 0, "{}{}", made.out, made.err);
    let old = made.json()["id"].as_str().unwrap().to_string();
    let long_ago = Attribute::InitialDate(978_307_200);
    let long_ago = kmipkit::protocol::operations::SetAttributeRequest::new(long_ago)
        .with(|made| made.unique_identifier = Some(old.as_str().into()));
    let mut other = Client::over(line.server.clone(), kmipkit::Version::V2_1);
    other.send(&long_ago).unwrap();
    let count = |line: &crate::fake::line::Line| line.sent.lock().unwrap().len();
    let before = count(&line);
    let listed = lab.run_at(port, &["policy", "rotate", &policy, "--dry-run", "--json"]);
    assert_eq!(
        listed.json()["due"][0]["id"],
        old.as_str(),
        "{}",
        listed.out
    );
    let (id, requests) = (old.clone(), count(&line) - before);
    line.between(requests, move |server| {
        let mut other = Client::over(server.clone(), kmipkit::Version::V2_1);
        other.rotate_key(id.as_str()).send().unwrap();
    });
    let stored = || line.server.0.lock().unwrap().stored();
    let keys = stored();
    let ran = lab.run_at(port, &["policy", "rotate", &policy, "--yes", "--json"]);
    assert_eq!(ran.code, 1, "{}{}", ran.out, ran.err);
    let said = ran.json()["rotated"][0].clone();
    let why = said["error"].as_str().unwrap_or_default();
    assert!(why.contains(&format!("and not {old}")), "{said}");
    // That of the other program, and no more.
    assert_eq!(stored(), keys + 1);
}

/// The same of a migration, whether the other key is as the recipe says or not.
#[test]
fn a_key_that_is_not_the_listed_one_is_not_migrated() {
    for as_it_says in [false, true] {
        let lab = Lab::new(&format!("policy-migrate-not-listed-{as_it_says}"));
        let (old, new) = (
            write(&lab, "old.yaml", &before()),
            write(&lab, "new.yaml", POLICY),
        );
        let line = crate::fake::line::Line::script("rotates");
        let port = crate::servers::serve_line(&lab.certificates, &line);
        let create = |policy: &str, name: &str| {
            let args = ["--policy", policy, "--recipe", "dek", "--name", name];
            let mut all = vec!["key", "create", "--activate", "--json"];
            all.extend(args);
            let made = lab.run_at(port, &all);
            assert_eq!(made.code, 0, "{}{}", made.out, made.err);
            made.json()["id"].as_str().unwrap().to_string()
        };
        let listed = create(&old, "data");
        let other = create(if as_it_says { &new } else { &old }, "other");
        let count = || line.sent.lock().unwrap().len();
        let before = count();
        // One by its name: the other one is not listed.
        let args = [
            "policy", "migrate", &new, "--name", "data", "--recipe", "dek", "--json",
        ];
        let dry = lab.run_at(port, &[&args[..], &["--dry-run"]].concat());
        let found = dry.json()["to_migrate"][0].clone();
        assert_eq!(found["id"], listed.as_str(), "{}{}", dry.out, dry.err);
        // The plan begins where the migration does: it looks for the key by its name.
        let planned = {
            let sent = line.sent.lock().unwrap();
            let by_its_name = |message: &kmipkit::protocol::message::RequestMessage| {
                let item = &message.batch_items[0];
                item.operation == Operation::Locate
                    && format!("{:?}", item.payload).contains("\"data\"")
            };
            sent[before..].iter().position(by_its_name).unwrap()
        };
        let (from, to) = (listed.clone(), other.clone());
        line.between(planned, move |server| {
            let mut client = Client::over(server.clone(), kmipkit::Version::V2_1);
            let name = || Attribute::Name(kmipkit::protocol::attributes::Name::new("data"));
            let gone = client.delete_attribute(from.as_str(), Tag::Name);
            gone.send().unwrap();
            client.add_attribute(to.as_str(), name()).send().unwrap();
        });
        let stored = || line.server.0.lock().unwrap().stored();
        let keys = stored();
        let ran = lab.run_at(port, &[&args[..], &["--yes"]].concat());
        assert_eq!(ran.code, 1, "{as_it_says}: {}{}", ran.out, ran.err);
        let said = ran.json()["migrated"][0].clone();
        let why = said["error"].as_str().unwrap_or_default();
        assert!(
            why.contains(&format!("is {other} now, and not {listed}")),
            "{said}"
        );
        assert_eq!(stored(), keys);
    }
}

/// A pair of which only the public key is another is listed by that one, and is replaced.
#[test]
fn a_pair_listed_by_its_public_key_is_migrated() {
    let lab = Lab::new("policy-migrate-public");
    let text = |usage: &str| {
        format!(
            "format: 1
name: pairs
recipes:
  signing:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: RSA, Cryptographic Length: 2048}}
    public_key_attributes: {{Cryptographic Usage Mask: [{usage}]}}
"
        )
    };
    let old = write(&lab, "old.yaml", &text("Verify, Encrypt"));
    let new = write(&lab, "new.yaml", &text("Verify"));
    let args = ["--policy", &old, "--recipe", "signing", "--name", "k"];
    let made = lab.ok(&[&["key", "create", "--activate", "--json"][..], &args].concat());
    let done = lab.ok(&["policy", "migrate", &new, "--yes", "--no-trial", "--json"]);
    let public = made["public_key"].as_str().unwrap();
    assert_eq!(done["to_migrate"][0]["id"], public, "{done}");
    assert!(done["migrated"][0]["id"].is_string(), "{done}");
}

/// Of a pair, both new keys are said.
#[test]
fn a_pair_rotated_by_its_policy_says_its_new_public_key() {
    let lab = Lab::new("policy-rotated-pair");
    let text = "format: 1
name: pairs
recipes:
  signing:
    object_type: Key Pair
    rotate_every: 90 days
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 2048}
";
    let policy = write(&lab, "pairs.yaml", text);
    for json in [true, false] {
        let name = format!("pair-{json}");
        let made = lab.ok(&[
            "key",
            "create",
            "--activate",
            "--json",
            "--policy",
            &policy,
            "--recipe",
            "signing",
            "--name",
            &name,
        ]);
        let id = made["id"]
            .as_str()
            .or(made["private_key"].as_str())
            .unwrap();
        let long_ago = Attribute::InitialDate(978_307_200);
        let long_ago = kmipkit::protocol::operations::SetAttributeRequest::new(long_ago)
            .with(|made| made.unique_identifier = Some(id.into()));
        lab.client().send(&long_ago).unwrap();
        let mut args = vec!["policy", "rotate", &policy, "--yes"];
        args.extend(json.then_some("--json"));
        let ran = lab.run(&args);
        assert_eq!(ran.code, 0, "{}{}", ran.out, ran.err);
        let mut client = lab.client();
        let public = format!("{name}-public");
        let public = client.locate().name(public).send();
        let public = public.unwrap().unique_identifiers;
        let public = public.last().unwrap().to_string();
        if json {
            let rotated = ran.json()["rotated"][0].clone();
            assert_eq!(rotated["public_key"], public.as_str(), "{rotated}");
        } else {
            assert!(
                ran.out.contains(&format!("public key {public}")),
                "{}",
                ran.out
            );
        }
    }
}

/// A list that may lack a key does not end as if all were right.
#[test]
fn a_list_that_is_not_complete_is_a_failure() {
    let lab = Lab::new("policy-incomplete");
    let policy = write(&lab, "test.yaml", &due_policy(""));
    for name in ["one", "two"] {
        lab.ok(&[
            "key",
            "create",
            "--activate",
            "--json",
            "--policy",
            &policy,
            "--recipe",
            "dek",
            "--name",
            name,
        ]);
    }
    let mut state = lab.server.state.lock().unwrap();
    (state.longest_page, state.ignores_offset_items) = (1, true);
    drop(state);
    for (command, all_is_well) in [("rotate", "no key is due"), ("migrate", "every key is")] {
        let ran = lab.run(&["policy", command, &policy, "--yes"]);
        assert_eq!(ran.code, 1, "{command}: {}{}", ran.out, ran.err);
        assert!(ran.out.contains("not complete"), "{command}: {}", ran.out);
        assert!(!ran.out.contains(all_is_well), "{command}: {}", ran.out);
    }
    let said = lab.run(&["policy", "rotate", &policy, "--dry-run", "--json"]);
    assert_eq!(said.json()["complete"], false);
}

#[test]
fn all_the_policies_are_fetched_or_none() {
    const POLICY_TYPE: u32 = kmipkit_agility::POLICY_DATA_TYPE;
    let lab = Lab::new("policy-fetch-pages");
    let other = POLICY.replace("test", "other").replace("dek", "other-dek");
    keep(&lab, "test", POLICY, POLICY_TYPE);
    keep(&lab, "other", &other, POLICY_TYPE);
    let mut state = lab.server.state.lock().unwrap();
    (state.longest_page, state.says_located_items) = (1, false);
    drop(state);
    let both = lab.path("both");
    let fetched = lab.ok(&["policy", "fetch", "--out", &both, "--json"]);
    assert_eq!(fetched["policies"].as_array().unwrap().len(), 2);
    assert_eq!(std::fs::read_dir(&both).unwrap().count(), 2);

    let never = lab.path("never");
    let twice = lab.run(&["policy", "fetch", "test", "test", "--out", &never]);
    assert_eq!(twice.code, 1, "{}", twice.out);
    assert!(twice.err.contains("test.yaml"), "{}", twice.err);
    lab.server.state.lock().unwrap().ignores_offset_items = true;
    let ran = lab.run(&["policy", "fetch", "--out", &never]);
    assert_eq!(ran.code, 1, "{}", ran.out);
    assert!(ran.err.contains("may have more"), "{}", ran.err);
    // Nothing is left, not even under another name.
    let entries = std::fs::read_dir(&lab.dir).unwrap();
    let left = |name: &str| name.contains("never") || name.contains(".kmipkit-");
    let mut names = entries.map(|one| one.unwrap().file_name().into_string().unwrap());
    assert!(names.all(|name| !left(&name)));
}

/// Its time is also for the pages of the list, however many come.
#[test]
fn a_list_of_policies_that_does_not_end_is_given_up() {
    let lab = Lab::new("policy-fetch-time");
    lab.server.state.lock().unwrap().lists_for_ever =
        Some(|_| std::time::Duration::from_millis(200));
    let began = std::time::Instant::now();
    let ran = lab.run(&["policy", "fetch", "--time-limit", "1"]);
    assert_eq!(ran.code, 1, "{}{}", ran.out, ran.err);
    assert!(began.elapsed().as_secs() < 60, "{}", ran.err);
    // One page that takes longer than what is left does not hold it either.
    lab.server.state.lock().unwrap().lists_for_ever = Some(|_| std::time::Duration::from_secs(90));
    // Far from both: a machine of the CI can take seconds to begin a program.
    let began = std::time::Instant::now();
    let ran = lab.run(&["policy", "fetch", "--time-limit", "2"]);
    assert_eq!(ran.code, 1, "{}{}", ran.out, ran.err);
    assert!(began.elapsed().as_secs() < 60, "{}", ran.err);
}

/// What says that it is a policy may be of another program.
#[test]
fn what_is_no_policy_is_not_shown() {
    let lab = Lab::new("policy-fetch-hidden");
    keep(
        &lab,
        "settings",
        "format: hunter2\n",
        kmipkit_agility::POLICY_DATA_TYPE,
    );
    keep(&lab, "others", "hunter2: 1\n", 0x8000_0007);
    for args in [
        &["policy", "fetch"][..],
        &["policy", "fetch", "settings", "others"],
    ] {
        let ran = lab.run(args);
        assert_eq!(ran.code, 3, "{}{}", ran.out, ran.err);
        assert!(ran.out.contains("line 1"), "{}", ran.out);
        assert!(
            !ran.out.contains("hunter2") && !ran.err.contains("hunter2"),
            "{}",
            ran.out
        );
    }
}
