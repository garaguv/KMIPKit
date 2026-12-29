//! `secret`, `opaque`, `split-key` and `object`.

use super::objects::{place_kek, sent, text};
use super::*;
use fake::moving::Moves;
use fake::wrapping::Wraps;
use kmipkit::protocol::message::RequestMessage;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{
    CreateRequest, CreateSplitKeyRequest, ImportRequest, Payload, RegisterRequest,
};
use serde_json::json;

#[test]
fn a_secret_is_made_and_kept() {
    let lab = Lab::new("secret");
    let made = lab.ok(&[
        "secret", "create", "--name", "seed", "--length", "512", "--json",
    ]);
    let id = text(&made["id"]);
    assert_eq!(made, json!({"id": id, "activated": false}));
    let its = lab.ok(&["key", "show", id, "--json"]);
    assert_eq!(
        (&its["type"], &its["length"], &its["names"]),
        (&json!("Secret Data"), &json!(512), &json!(["seed"]))
    );
    assert_eq!(lab.run(&["secret", "create", "--length", "0"]).code, 2);
    let length = [
        "secret",
        "create",
        "--attribute",
        "cryptographic length=128",
    ];
    lab.ok(&[&length[..], &["--json"]].concat());
    let asked: CreateRequest = sent(&lab, Operation::Create);
    let is_length = |its: &&Attribute| its.tag() == Tag::CryptographicLength;
    let lengths: Vec<_> = asked.attributes.iter().filter(is_length).collect();
    assert_eq!(lengths, [&Attribute::CryptographicLength(128)]);
    let twice = lab.run(&[&length[..], &["--length", "512"]].concat());
    assert!(
        twice.code == 2 && twice.err.contains("said twice"),
        "{}",
        twice.err
    );

    let import = ["secret", "import", "-", "--name", "db", "--activate"];
    let ran = lab.run_with(&import, b"correct horse\n");
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(!ran.out.contains("horse") && !ran.err.contains("horse"));
    let id = ran.out.strip_suffix("  (Active)\n").unwrap();
    // Byte for byte, and only to a file or with --show.
    let out = lab.path("db");
    let ran = lab.run(&["key", "export", id, "--out", &out]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(std::fs::read(&out).unwrap(), b"correct horse\n");
    let file = lab.secret("seed", "a seed");
    lab.ok(&["secret", "import", &file, "--type", "seed", "--json"]);
    let asked: RegisterRequest = sent(&lab, Operation::Register);
    let ManagedObject::SecretData(its) = &asked.object else {
        panic!("{asked:?}");
    };
    assert_eq!(its.secret_data_type.to_string(), "Seed");
    assert_eq!(
        lab.run(&["secret", "import", &file, "--type", "key"]).code,
        2
    );
    let dry = lab.run(&["secret", "import", &file, "--dry-run"]);
    assert!(dry.out.contains("hidden)"), "{}", dry.out);
    assert!(!dry.out.contains("a seed") && !dry.out.contains("612073656564"));
    assert_eq!(lab.run(&["secret", "import", &lab.path("none")]).code, 1);
}

#[test]
fn any_file_is_kept_opaque() {
    let lab = Lab::new("opaque");
    let file = lab.secret("license.dat", "of anybody");
    let import = |more: &[&str]| {
        let all = ["opaque", "import", &file, "--json"];
        lab.run(&[&all[..], more].concat())
    };
    let ran = import(&["--name", "license", "--attribute", "example:tier=gold"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    let made = ran.json();
    assert_eq!(made, json!({"id": made["id"], "activated": false}));
    for (said, number) in [(None, 0x8012_3456), (Some("0x80000abc"), 0x8000_0abc)] {
        let more = said.map(|said| ["--type", said]);
        let more: Vec<&str> = more.into_iter().flatten().collect();
        assert_eq!(import(&more).code, 0);
        let asked: RegisterRequest = sent(&lab, Operation::Register);
        let ManagedObject::OpaqueObject(its) = &asked.object else {
            panic!("{asked:?}");
        };
        assert_eq!(its.opaque_data_type, number);
    }
    assert_eq!(import(&["--type", "5"]).code, 2);
    let out = lab.path("again");
    let id = text(&made["id"]);
    let said = lab.ok(&["key", "export", id, "--out", &out, "--json"]);
    assert_eq!(
        (&said["type"], &said["format"]),
        (&json!("Opaque Object"), &Value::Null)
    );
    assert_eq!(std::fs::read(&out).unwrap(), b"of anybody");
}

#[test]
fn a_key_is_split_and_joined() {
    let lab = Lab::new("split");
    lab.server.state.lock().unwrap().keeps = true;
    let raw = lab.secret("raw.key", "0123456789abcdef");
    let key = lab.ok(&["key", "import", &raw, "--json"]);
    let key = text(&key["id"]);
    let split = lab.ok(&[
        "split-key",
        "create",
        key,
        "--parts",
        "3",
        "--threshold",
        "3",
        "--json",
    ]);
    assert_eq!(
        split,
        json!({"split": key, "parts": split["parts"], "threshold": 3, "method": "XOR"})
    );
    // KMIP has the attributes of the key in the request too.
    let asked: CreateSplitKeyRequest = sent(&lab, Operation::CreateSplitKey);
    assert!(
        asked
            .attributes
            .contains(&Attribute::CryptographicLength(128))
    );
    let parts: Vec<&str> = split["parts"]
        .as_array()
        .unwrap()
        .iter()
        .map(text)
        .collect();
    assert_eq!(parts.len(), 3);
    let join = |parts: &[&str], more: &[&str]| {
        lab.run(&[&["split-key", "join"], parts, &["--json"], more].concat())
    };
    let joined = join(&parts, &["--name", "again", "--activate"]);
    assert_eq!(joined.code, 0, "{}", joined.err);
    let joined = joined.json();
    let id = text(&joined["id"]);
    assert_eq!(
        joined,
        json!({"id": id, "activated": true, "joined": parts})
    );
    let shown = lab.ok(&["key", "export", id, "--show", "--json"]);
    assert_eq!(shown["key_hex"], "30313233343536373839616263646566");
    assert_eq!(join(&parts[..2], &[]).code, 1);
    assert_eq!(join(&parts[..1], &[]).code, 2);
    assert_eq!(join(&parts, &["--type", "certificate"]).code, 2);

    // A new key, a part in each line.
    let create = |more: &[&str]| lab.run(&[&["split-key", "create"], more].concat());
    let new = create(&["--parts", "2", "--threshold", "2"]);
    assert_eq!((new.code, new.out.lines().count()), (0, 2), "{}", new.err);
    // Not all are needed: another method, which this server does not have.
    assert_eq!(create(&["--parts", "5", "--threshold", "3"]).code, 1);
    let asked: CreateSplitKeyRequest = sent(&lab, Operation::CreateSplitKey);
    assert_eq!(
        asked.split_key_method.to_string(),
        "Polynomial Sharing GF (2^8)"
    );
    for wrong in [
        &["--parts", "3"][..],
        &["--parts", "2", "--threshold", "3"],
        &["--parts", "2", "--threshold", "1"],
        &["--parts", "3", "--threshold", "2", "--method", "xor"],
        &[
            "--parts",
            "3",
            "--threshold",
            "2",
            "--method",
            "polynomial-sharing-prime-field",
        ],
    ] {
        assert_eq!(create(wrong).code, 2, "{wrong:?}");
    }
}

#[test]
fn an_object_goes_to_a_file_and_comes_back() {
    let lab = Lab::new("backup");
    lab.server.state.lock().unwrap().moves = Moves::ExportAndImport;
    let raw = lab.secret("raw.key", "0123456789abcdef");
    let key = lab.ok(&[
        "key",
        "import",
        &raw,
        "--name",
        "kept",
        "--attribute",
        "example:tier=gold",
        "--json",
    ]);
    let id = text(&key["id"]);
    let look = || lab.server.state.lock().unwrap().look(id).unwrap();
    let before = look();
    for encoding in ["ttlv", "json", "xml"] {
        let file = lab.path(&format!("backup.{encoding}"));
        let said = lab.ok(&[
            "object", "backup", id, "--as", encoding, "--out", &file, "--json",
        ]);
        assert_eq!(
            said,
            json!({"id": id, "type": "Symmetric Key", "file": file, "wrapped": false,
                "attributes": said["attributes"], "left_out": []})
        );
        assert!(said["attributes"].as_u64().unwrap() >= 5, "{said}");
        #[cfg(unix)]
        assert_eq!(mode(&file), 0o600);
        // The file is a message of KMIP, that is told without its key.
        let told = lab.bare(&["message", "show", &file], &[]);
        assert!(told.code == 0 && told.out.contains("kept"), "{}", told.err);
        assert!(told.out.contains("hidden)") && !told.out.contains("0123456789abcdef"));

        // Nothing that is there is replaced, unless it is said, and said twice.
        let ran = lab.run(&["object", "restore", &file]);
        assert_eq!(ran.code, 1);
        let ran = lab.run(&["object", "restore", &file, "--replace"]);
        assert!(
            ran.code == 2 && ran.err.contains("which is lost"),
            "{}",
            ran.err
        );
        lab.server.state.lock().unwrap().renumber(id, "elsewhere");
        let taken = lab.run(&["object", "restore", &file, "--json"]);
        // Its name is of the other one now.
        assert_eq!(taken.code, 1, "{}", taken.out);
        lab.server.state.lock().unwrap().renumber("elsewhere", id);
        let back = lab.ok(&["object", "restore", &file, "--replace", "--yes", "--json"]);
        assert_eq!(
            back,
            json!({"id": id, "type": "Symmetric Key", "was": id, "left_out": []})
        );
        let after = look();
        assert_eq!((&after.1, &after.2), (&before.1, &before.2));
        for its in &before.0 {
            assert!(after.0.contains(its), "{its:?} is lost");
        }
        let again = lab.run(&["object", "backup", id, "--as", encoding, "--out", &file]);
        assert_eq!(again.code, 1, "it overwrote the file");
    }
    // Whether it replaces is not for the file to say.
    let bytes = std::fs::read(lab.path("backup.ttlv")).unwrap();
    let mut message = RequestMessage::decode(&kmipkit::ttlv::decode(&bytes).unwrap()).unwrap();
    let version = message.header.version;
    let payload = &mut message.batch_items[0].payload;
    let mut import = ImportRequest::decode(payload, version).unwrap();
    import.replace_existing = Some(true);
    *payload = import.encode(version).unwrap();
    let sly = lab.path("sly.ttlv");
    let encoded = message.encode().unwrap();
    std::fs::write(&sly, kmipkit::ttlv::encode(&encoded).unwrap()).unwrap();
    assert_eq!(lab.run(&["object", "restore", &sly]).code, 1);
    let asked: ImportRequest = sent(&lab, Operation::Import);
    assert_eq!(asked.replace_existing, None);

    let file = lab.path("backup.json");
    let dry = lab.run(&["object", "restore", &file, "--replace", "--dry-run"]);
    assert_eq!(dry.code, 0, "{}", dry.err);
    assert!(
        dry.out
            .starts_with("not sent, as this is a dry run: Import")
    );
    assert_eq!(lab.run(&["object", "backup", id]).code, 2);
    let other = lab.run(&["object", "restore", &raw]);
    assert!(
        other.code == 1 && other.err.contains("object backup"),
        "{}",
        other.err
    );
    let with = ["object", "restore", &file, "--wrapped-with", "kek"];
    assert_eq!(lab.run(&with).code, 2);
}

#[test]
fn a_backup_is_wrapped_and_the_server_opens_it() {
    let lab = Lab::new("backup-wrapped");
    lab.server.state.lock().unwrap().moves = Moves::ExportAndImport;
    for id in ["kek", "kek-of-the-new-server"] {
        place_kek(&lab, id);
    }
    let raw = lab.secret("raw.key", "0123456789abcdef");
    let key = lab.ok(&["key", "import", &raw, "--json"]);
    let id = text(&key["id"]);
    let file = lab.path("wrapped.json");
    let backup = |out: &str| {
        lab.run(&[
            "object",
            "backup",
            id,
            "--wrapped-with",
            "kek",
            "--as",
            "json",
            "--out",
            out,
        ])
    };
    let ran = backup(&file);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.out.contains("wrapped with kek"), "{}", ran.out);
    let inside = std::fs::read_to_string(&file).unwrap();
    assert!(!inside.contains("30313233343536373839616263646566"));

    let restore = [
        "object",
        "restore",
        &file,
        "--replace",
        "--yes",
        "--wrapped-with",
        "kek-of-the-new-server",
        "--json",
    ];
    let back = lab.run(&restore);
    assert_eq!(back.code, 0, "{}", back.err);
    let asked: ImportRequest = sent(&lab, Operation::Import);
    assert_eq!(asked.key_wrap_type.unwrap().to_string(), "Not Wrapped");
    let bytes = lab.server.state.lock().unwrap().look(id).unwrap().2;
    assert_eq!(bytes.as_deref(), Some(&b"0123456789abcdef"[..]));

    lab.server.state.lock().unwrap().wraps = Wraps::InClear;
    let new = lab.path("clear.json");
    let ran = backup(&new);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("Nothing is written"), "{}", ran.err);
    assert!(!std::path::Path::new(&new).exists());
}

/// A backup of KMIP 3.0 in a server of 2.1: what this one does not have is told.
#[test]
fn what_is_left_out_of_a_restored_object_is_told() {
    let lab = Lab::new("backup-older");
    let mut state = lab.server.state.lock().unwrap();
    (state.moves, state.versions) = (Moves::ExportAndImport, vec![Version::V3_0]);
    drop(state);
    let key = lab.ok(&[
        "key",
        "create",
        "--attribute",
        "nist security category=3",
        "--json",
    ]);
    let id = text(&key["id"]);
    let file = lab.path("three.ttlv");
    assert_eq!(lab.run(&["object", "backup", id, "--out", &file]).code, 0);
    lab.server.state.lock().unwrap().versions = vec![Version::V2_1];
    let ran = lab.run(&["object", "restore", &file, "--replace", "--yes", "--json"]);
    assert_eq!(ran.code, 3, "{}{}", ran.out, ran.err);
    assert_eq!(ran.json()["left_out"], json!(["NIST Security Category"]));
}
