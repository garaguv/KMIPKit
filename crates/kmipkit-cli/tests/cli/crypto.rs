//! `kmipkit crypto`: what the server does with its keys.

use super::*;

const TEXT: &str = "4111 1111 1111 1111, card of Ana";

/// An active AES key.
fn key(lab: &Lab) -> String {
    let made = lab.ok(&["key", "create", "--activate", "--json"]);
    made["id"].as_str().unwrap().to_string()
}

/// A pair that signs: its private and its public key.
fn pair(lab: &Lab, algorithm: &str) -> (String, String) {
    let create = ["key", "create", "--algorithm", algorithm, "--activate"];
    let made = lab.ok(&[&create[..], &["--json"]].concat());
    let id = |name: &str| made[name].as_str().unwrap().to_string();
    (id("private_key"), id("public_key"))
}

/// The keys of a document, in order.
fn names(json: &Value) -> Vec<&str> {
    let mut all: Vec<&str> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    all.sort_unstable();
    all
}

fn text<'a>(json: &'a Value, name: &str) -> &'a str {
    json[name].as_str().unwrap_or_else(|| panic!("{json}"))
}

/// What it sent last for this operation, as text.
fn last(lab: &Lab, operation: Operation) -> String {
    let state = lab.server.state.lock().unwrap();
    let mut items = state.received.iter().flat_map(|sent| &sent.batch_items);
    let item = items.rfind(|item| item.operation == operation).unwrap();
    format!("{:?}", item.payload)
}

/// How many requests of this operation arrived.
fn count(lab: &Lab, operation: Operation) -> usize {
    let state = lab.server.state.lock().unwrap();
    let items = state.received.iter().flat_map(|sent| &sent.batch_items);
    items.filter(|item| item.operation == operation).count()
}

/// That nothing of what it said has these bytes.
fn hidden(ran: &Ran, secret: &[u8]) {
    let hex: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
    let clear = String::from_utf8_lossy(secret).into_owned();
    for said in [&ran.out, &ran.err] {
        assert!(!said.contains(&hex) && !said.contains(&clear), "{said}");
    }
}

#[test]
fn what_is_encrypted_is_decrypted_with_its_iv_and_its_tag() {
    let lab = Lab::new("crypto-encrypt");
    let id = key(&lab);
    let (clear, additional) = (lab.secret("card.txt", TEXT), lab.secret("aad", "row 42"));
    let sealed = lab.path("card.enc");
    let encrypt = [
        "crypto",
        "encrypt",
        &id,
        &clear,
        "--mode",
        "gcm",
        "--additional-data",
        &additional,
        "--out",
        &sealed,
    ];
    let ran = lab.run(&[&encrypt[..], &["--json"]].concat());
    assert_eq!(ran.code, 0, "{}", ran.err);
    hidden(&ran, TEXT.as_bytes());
    let made = ran.json();
    assert_eq!(names(&made), ["bytes", "file", "id", "iv", "tag"]);
    assert_eq!(made["id"], id.as_str());
    assert_eq!(made["file"], sealed.as_str());
    assert_eq!(made["bytes"], TEXT.len());
    assert_eq!(std::fs::read(&sealed).unwrap().len(), TEXT.len());
    #[cfg(unix)]
    assert_eq!(mode(&sealed), 0o600);
    // KMIP wants both said for GCM.
    let sent = last(&lab, Operation::Encrypt);
    assert!(sent.contains("RandomIV") && sent.contains("TagLength"));
    let (iv, tag) = (text(&made, "iv"), text(&made, "tag"));

    // It is not written over, and the server is not asked.
    let before = count(&lab, Operation::Encrypt);
    assert_eq!(lab.run(&encrypt).code, 1);
    assert_eq!(count(&lab, Operation::Encrypt), before);

    let decrypt = [
        "crypto",
        "decrypt",
        &id,
        &sealed,
        "--mode",
        "gcm",
        "--iv",
        iv,
        "--additional-data",
        &additional,
        "--tag",
    ];
    let again = lab.path("again.txt");
    let ran = lab.run(&[&decrypt[..], &[tag, "--out", &again, "--json"]].concat());
    assert_eq!(ran.code, 0, "{}", ran.err);
    hidden(&ran, TEXT.as_bytes());
    assert_eq!(names(&ran.json()), ["bytes", "data", "file", "id"]);
    assert_eq!(ran.json()["data"], Value::Null);
    assert_eq!(std::fs::read_to_string(&again).unwrap(), TEXT);
    #[cfg(unix)]
    assert_eq!(mode(&again), 0o600);

    // On the terminal, only if it is asked for.
    let shown = lab.run(&[&decrypt[..], &[tag, "--show"]].concat());
    assert_eq!((shown.code, shown.out.as_str()), (0, TEXT));
    let shown = lab.ok(&[&decrypt[..], &[tag, "--show", "--json"]].concat());
    let hex: String = TEXT.bytes().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(shown["data"], hex.as_str());
    assert_eq!(shown["file"], Value::Null);

    // With another tag there is no file, and no plaintext anywhere.
    let never = lab.path("never.txt");
    let wrong = "00".repeat(16);
    let ran = lab.run(&[&decrypt[..], &[&wrong, "--out", &never]].concat());
    assert_eq!(ran.code, 1, "{}", ran.out);
    hidden(&ran, TEXT.as_bytes());
    assert!(!std::path::Path::new(&never).exists());
}

#[test]
fn an_iv_of_its_own_is_sent_and_said() {
    let lab = Lab::new("crypto-iv");
    let id = key(&lab);
    let sealed = lab.path("data.enc");
    let ran = lab.run_with(
        &[
            "crypto", "encrypt", &id, "-", "--mode", "gcm", "--iv", "0a0B0c", "--out", &sealed,
        ],
        TEXT.as_bytes(),
    );
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.out.contains("\niv: 0a0b0c\ntag: "), "{}", ran.out);
    assert!(!last(&lab, Operation::Encrypt).contains("RandomIV"));
}

#[test]
fn a_command_line_that_is_wrong_is_said_before_the_server_is_asked() {
    let lab = Lab::new("crypto-usage");
    let file = lab.secret("data", "data");
    let wrong: &[(&[&str], &str)] = &[
        (&["crypto", "encrypt", "1", &file], "needs --out"),
        (&["crypto", "encrypt", "1"], "takes ID FILE|-"),
        (&["crypto", "decrypt", "1", &file], "only with --show"),
        (
            &["crypto", "decrypt", "1", &file, "--show", "--out", "x"],
            "not both",
        ),
        (
            &["crypto", "decrypt", "1", &file, "--show", "--iv", "0g"],
            "--iv",
        ),
        (
            &["crypto", "decrypt", "1", &file, "--show", "--tag", "abc"],
            "--tag",
        ),
        (
            &[
                "crypto",
                "encrypt",
                "1",
                "-",
                "--additional-data",
                "-",
                "--out",
                "x",
            ],
            "only one file",
        ),
        (
            &["crypto", "encrypt", "1", &file, "--out", "x", "--mode", "g"],
            "--mode g",
        ),
        (
            &["crypto", "sign", "1", &file, "--part-size", "0"],
            "at least 1",
        ),
        (
            &[
                "crypto",
                "sign",
                "1",
                &file,
                "--part-size",
                "9",
                "--digested",
            ],
            "without --part-size",
        ),
        (&["crypto", "verify", "1", &file], "needs --signature"),
        (&["crypto", "mac-verify", "1", &file], "needs --mac"),
        (&["crypto", "random", "32"], "only with --show"),
        (&["crypto", "random", "0", "--show"], "at least 1"),
        (&["crypto", "encapsulate", "1"], "needs --out"),
        (
            &[
                "crypto",
                "reencrypt",
                "1",
                &file,
                "--out",
                "x",
                "--recipe",
                "dek",
                "--name",
                "k",
            ],
            "--policy",
        ),
    ];
    for (args, why) in wrong {
        // No server is named: what is said is of the command line.
        let ran = lab.bare(args, &[]);
        assert_eq!(ran.code, 2, "{args:?}: {}{}", ran.out, ran.err);
        assert!(ran.err.contains(why), "{args:?}: {}", ran.err);
    }
}

#[test]
fn a_signature_is_made_and_verified() {
    let lab = Lab::new("crypto-sign");
    lab.server.state.lock().unwrap().signs_tokens = true;
    let (private, public) = pair(&lab, "RSA");
    let (file, signature) = (lab.secret("release", TEXT), lab.path("release.sig"));
    let pss = ["--padding", "pss", "--hash", "sha-256"];
    let sign = ["crypto", "sign", &private, &file];
    let made = lab.ok(&[&sign[..], &pss, &["--out", &signature, "--json"]].concat());
    assert_eq!(names(&made), ["bytes", "file", "id", "signature"]);
    let bytes = std::fs::read(&signature).unwrap();
    assert_eq!(made["bytes"], bytes.len());
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(made["signature"], hex.as_str());
    // What most programs verify: KMIP has other values for what is left out.
    let sent = last(&lab, Operation::Sign);
    for said in [
        "SaltLength",
        "MaskGenerator",
        "MaskGeneratorHashingAlgorithm",
    ] {
        assert!(sent.contains(said), "{sent}");
    }

    let verify = [
        "crypto",
        "verify",
        &public,
        &file,
        "--signature",
        &signature,
    ];
    let good = lab.ok(&[&verify[..], &pss, &["--json"]].concat());
    assert_eq!(names(&good), ["id", "valid", "validity"]);
    assert_eq!(
        (&good["valid"], &good["validity"]),
        (&Value::Bool(true), &Value::from("Valid"))
    );
    std::fs::write(&file, "another release").unwrap();
    let bad = lab.run(&[&verify[..], &pss].concat());
    assert_eq!((bad.code, bad.out), (3, format!("{public}: Invalid\n")));

    // Without --out, in hexadecimal; and a key that does not sign is refused.
    let shown = lab.run(&[&sign[..], &pss].concat());
    assert_eq!(shown.out.trim_end().len(), bytes.len() * 2);
    let refused = lab.run(&[
        "crypto",
        "sign",
        "no-such-key",
        &file,
        "--out",
        &lab.path("never"),
    ]);
    assert_eq!(refused.code, 1);
    assert!(!std::path::Path::new(&lab.path("never")).exists());
}

#[test]
fn a_digest_made_here_is_signed_as_the_data() {
    let lab = Lab::new("crypto-digested");
    lab.server.state.lock().unwrap().signs_tokens = true;
    let (private, public) = pair(&lab, "EC");
    let (file, digest) = (lab.secret("data", TEXT), lab.path("digest"));
    std::fs::write(&digest, openssl::sha::sha256(TEXT.as_bytes())).unwrap();
    let signature = lab.path("signature");
    let sign = ["crypto", "sign", &private, &digest, "--hash", "sha-256"];
    lab.ok(&[&sign[..], &["--digested", "--out", &signature, "--json"]].concat());
    assert!(last(&lab, Operation::Sign).contains("DigestedData"));
    lab.ok(&[
        "crypto",
        "verify",
        &public,
        &file,
        "--hash",
        "sha-256",
        "--signature",
        &signature,
        "--json",
    ]);
}

#[test]
fn a_code_a_digest_random_bytes_and_a_seed() {
    let lab = Lab::new("crypto-mac");
    let id = key(&lab);
    let (file, code) = (lab.secret("order", TEXT), lab.path("order.mac"));
    // The server lacks the operation: it says so, and no file is left.
    let mac = ["crypto", "mac", &id, &file];
    let lacks = lab.run(&[&mac[..], &["--out", &code]].concat());
    assert_eq!(lacks.code, 1);
    assert!(lacks.err.contains("not supported"), "{}", lacks.err);
    assert!(!std::path::Path::new(&code).exists());

    lab.server.state.lock().unwrap().hashes = true;
    let hmac = ["--algorithm", "hmac-sha256"];
    let made = lab.ok(&[&mac[..], &hmac, &["--out", &code, "--json"]].concat());
    assert_eq!(names(&made), ["bytes", "file", "id", "mac"]);
    assert_eq!(made["bytes"], 32);
    let verify = ["crypto", "mac-verify", &id, &file, "--mac", &code];
    let good = lab.ok(&[&verify[..], &hmac, &["--json"]].concat());
    assert_eq!(names(&good), ["id", "valid", "validity"]);
    std::fs::write(&code, "not that").unwrap();
    assert_eq!(lab.run(&[&verify[..], &hmac].concat()).code, 3);

    let hash = ["crypto", "hash", &file];
    let digest: String = openssl::sha::sha256(TEXT.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let ran = lab.run(&hash);
    assert_eq!(ran.out, format!("{digest}  {file}\n"), "{}", ran.err);
    let long = lab.ok(&[&hash[..], &["--hash", "sha-512", "--json"]].concat());
    assert_eq!(names(&long), ["algorithm", "bytes", "file", "hash"]);
    assert_eq!(
        (text(&long, "algorithm"), &long["bytes"]),
        ("SHA-512", &64.into())
    );

    let out = lab.path("random");
    let ran = lab.run(&["crypto", "random", "32", "--out", &out, "--json"]);
    assert_eq!(names(&ran.json()), ["bytes", "data", "file"]);
    assert_eq!(ran.json()["data"], Value::Null);
    let random = std::fs::read(&out).unwrap();
    assert_eq!(random.len(), 32);
    hidden(&ran, &random);
    #[cfg(unix)]
    assert_eq!(mode(&out), 0o600);
    let shown = lab.run(&["crypto", "random", "8", "--show"]);
    assert_eq!(shown.out.trim_end().len(), 16);

    let seed = lab.ok(&["crypto", "seed", &file, "--json"]);
    assert_eq!(
        seed,
        serde_json::json!({"bytes": TEXT.len(), "used": TEXT.len() / 2})
    );
    let dry = lab.run(&["crypto", "seed", &file, "--dry-run"]);
    assert!(
        dry.out
            .starts_with("not sent, as this is a dry run: RNG Seed\n")
    );
    hidden(&dry, TEXT.as_bytes());
    assert_eq!(count(&lab, Operation::RngSeed), 1);
}

/// Each gives in parts what it gives whole.
#[test]
fn the_data_go_in_parts() {
    let lab = Lab::new("crypto-parts");
    let mut state = lab.server.state.lock().unwrap();
    (state.hashes, state.streams) = (true, true);
    drop(state);
    let id = key(&lab);
    let file = lab.secret("data", TEXT);
    let parts = ["--part-size", "7"];
    let requests = TEXT.len().div_ceil(7);

    let sealed = lab.path("sealed");
    let encrypt = [
        "crypto", "encrypt", &id, &file, "--mode", "gcm", "--out", &sealed, "--json",
    ];
    let made = lab.ok(&[&encrypt[..], &parts].concat());
    assert_eq!(made["bytes"], TEXT.len());
    assert_eq!(count(&lab, Operation::Encrypt), requests);
    // The parameters are said once.
    assert!(!last(&lab, Operation::Encrypt).contains("CryptographicParameters"));
    let decrypt = [
        "crypto",
        "decrypt",
        &id,
        &sealed,
        "--mode",
        "gcm",
        "--iv",
        text(&made, "iv"),
        "--tag",
        text(&made, "tag"),
        "--show",
    ];
    // In parts and whole.
    for more in [&parts[..], &[]] {
        let ran = lab.run(&[&decrypt[..], more].concat());
        assert_eq!((ran.code, ran.out.as_str()), (0, TEXT), "{}", ran.err);
    }

    let hash = ["crypto", "hash", &file];
    assert_eq!(
        lab.run(&[&hash[..], &parts].concat()).out,
        lab.run(&hash).out
    );
    let mac = ["crypto", "mac", &id];
    let whole = lab.run(&[&mac[..], &[&file]].concat());
    // The standard input is read in parts too.
    let ran = lab.run_with(&[&mac[..], &["-"], &parts].concat(), TEXT.as_bytes());
    assert_eq!((ran.code, ran.out), (0, whole.out), "{}", ran.err);
    let code = lab.path("code");
    lab.run(&[&mac[..], &[&file, "--out", &code]].concat());
    let verify = ["crypto", "mac-verify", &id, &file, "--mac", &code];
    assert_eq!(lab.run(&[&verify[..], &parts].concat()).code, 0);

    lab.server.state.lock().unwrap().signs_tokens = true;
    let (private, public) = pair(&lab, "EC");
    let signature = lab.path("signature");
    let its = ["--hash", "sha-256", "--part-size", "7"];
    let sign = ["crypto", "sign", &private, &file, "--out", &signature];
    let ran = lab.run(&[&sign[..], &its].concat());
    assert_eq!(ran.code, 0, "{}", ran.err);
    let verify = [
        "crypto",
        "verify",
        &public,
        &file,
        "--signature",
        &signature,
    ];
    let ran = lab.run(&[&verify[..], &its].concat());
    assert_eq!(ran.code, 0, "{}{}", ran.out, ran.err);

    // A server that does not take them.
    lab.server.state.lock().unwrap().streams = false;
    let ran = lab.run(&[&hash[..], &parts].concat());
    assert_eq!(ran.code, 1);
    assert!(
        ran.err.contains("does not take data in parts"),
        "{}",
        ran.err
    );
}

#[test]
fn the_parameters_of_a_file_are_sent() {
    let lab = Lab::new("crypto-parameters");
    let id = key(&lab);
    let (file, sealed) = (lab.secret("data", TEXT), lab.path("sealed"));
    let parameters = lab.secret(
        "gcm.json",
        r#"{"tag":"CryptographicParameters","value":[
            {"tag":"BlockCipherMode","type":"Enumeration","value":"GCM"},
            {"tag":"RandomIV","type":"Boolean","value":true},
            {"tag":"TagLength","type":"Integer","value":12}]}"#,
    );
    let encrypt = [
        "crypto",
        "encrypt",
        &id,
        &file,
        "--out",
        &sealed,
        "--parameters",
    ];
    let ran = lab.run(&[&encrypt[..], &[&parameters]].concat());
    assert_eq!(ran.code, 0, "{}", ran.err);
    let sent = last(&lab, Operation::Encrypt);
    assert!(
        sent.contains("TagLength") && sent.contains("Integer(12)"),
        "{sent}"
    );
    let another = lab.secret(
        "name.json",
        r#"{"tag":"Comment","type":"TextString","value":"a"}"#,
    );
    assert_eq!(lab.run(&[&encrypt[..], &[&another]].concat()).code, 2);
}

/// ML-KEM is of KMIP 3.0: the two sides have the same secret, and it is never
/// here.
#[test]
fn a_secret_is_encapsulated_and_decapsulated() {
    let lab = Lab::new("crypto-kem");
    let data = lab.path("for-the-peer");
    let encapsulate = ["crypto", "encapsulate", "1", "--out", &data];
    let old = lab.run(&encapsulate);
    assert_eq!(old.code, 1);
    assert!(!std::path::Path::new(&data).exists());

    lab.server.state.lock().unwrap().versions = vec![Version::V3_0];
    let dry = lab.run(&[&encapsulate[..], &["--dry-run"]].concat());
    assert!(
        dry.out
            .starts_with("not sent, as this is a dry run: Encapsulate\n")
    );
    assert!(!std::path::Path::new(&data).exists());
    if !fake::post_quantum::available() {
        return;
    }
    let (private, public) = {
        let port = lab.server.port;
        let mut state = lab.server.state.lock().unwrap();
        (state.post_quantum, state.active_keys) = (true, true);
        drop(state);
        kem_pair(&lab, port)
    };
    let usage = ["--attribute", "Cryptographic Usage Mask=Derive Key"];
    let made = lab.ok(&[
        &["crypto", "encapsulate", &public, "--out", &data, "--json"],
        &usage[..],
    ]
    .concat());
    assert_eq!(names(&made), ["bytes", "file", "id", "public_key"]);
    assert_eq!(made["bytes"], 1088);
    assert!(last(&lab, Operation::Encapsulate).contains("CryptographicUsageMask"));
    let same = lab.ok(&[
        &["crypto", "decapsulate", &private, &data, "--json"],
        &usage[..],
    ]
    .concat());
    assert_eq!(names(&same), ["id", "private_key"]);
    let secret = |id: &str| {
        let its = lab.ok(&["key", "export", id, "--show", "--json"]);
        text(&its, "key_hex").to_string()
    };
    assert_eq!(secret(text(&made, "id")), secret(text(&same, "id")));
}

/// An ML-KEM-768 pair, made by a request of a file.
fn kem_pair(lab: &Lab, port: u16) -> (String, String) {
    let request = lab.secret(
        "pair.json",
        r#"{"tag":"RequestPayload","value":[
            {"tag":"CommonAttributes","value":[
                {"tag":"CryptographicAlgorithm","type":"Enumeration","value":"ML_KEM_768"}]},
            {"tag":"PrivateKeyAttributes","value":[
                {"tag":"CryptographicUsageMask","type":"Integer","value":"Decrypt"}]},
            {"tag":"PublicKeyAttributes","value":[
                {"tag":"CryptographicUsageMask","type":"Integer","value":"Encrypt"}]}]}"#,
    );
    let answer = lab.path("pair.out");
    let ran = lab.run_at(
        port,
        &[
            "send",
            &request,
            "--operation",
            "Create Key Pair",
            "--out",
            &answer,
        ],
    );
    assert_eq!(ran.code, 0, "{}", ran.err);
    let made: Value = serde_json::from_slice(&std::fs::read(answer).unwrap()).unwrap();
    let id = |tag: &str| {
        let mut fields = made["value"].as_array().unwrap().iter();
        let field = fields.find(|field| field["tag"] == tag).unwrap();
        text(field, "value").to_string()
    };
    (
        id("PrivateKeyUniqueIdentifier"),
        id("PublicKeyUniqueIdentifier"),
    )
}

#[test]
fn data_move_to_the_key_in_use() {
    let lab = Lab::new("crypto-reencrypt");
    let policy = lab.path("policy.yaml");
    std::fs::write(&policy, POLICY).unwrap();
    let old = key(&lab);
    let made = lab.ok(&[
        "key",
        "create",
        "--policy",
        &policy,
        "--recipe",
        "dek",
        "--name",
        "payments",
        "--activate",
        "--json",
    ]);
    let new = text(&made, "id").to_string();
    let (file, sealed) = (lab.secret("data", TEXT), lab.path("sealed"));
    let gcm = ["--mode", "gcm"];
    let encrypt = ["crypto", "encrypt", &old, &file, "--out", &sealed, "--json"];
    let was = lab.ok(&[&encrypt[..], &gcm].concat());
    let move_it = |id: &str, from: &str, its: &Value, to: &str, more: &[&str]| {
        let (iv, tag) = (text(its, "iv"), text(its, "tag"));
        let args = [
            "crypto",
            "reencrypt",
            id,
            from,
            "--policy",
            &policy,
            "--recipe",
            "dek",
            "--name",
            "payments",
            "--mode",
            "gcm",
            "--iv",
            iv,
            "--tag",
            tag,
            "--out",
            to,
            "--json",
        ];
        lab.run(&[&args[..], more].concat())
    };
    // No link of the server leads to it: whoever asks has to say it.
    let never = lab.path("never");
    for (more, why) in [
        (&[][..], "--old-key"),
        (&["--old-key", "another"], "none of"),
    ] {
        let ran = move_it(&old, &sealed, &was, &never, more);
        assert_eq!(ran.code, 1, "{more:?}: {}", ran.out);
        assert!(ran.err.contains(why), "{}", ran.err);
        assert!(!std::path::Path::new(&never).exists());
    }
    let said = ["--old-key", &*old, "--old-key", "another"];
    let move_it = |id: &str, from: &str, its: &Value, to: &str, more: &[&str]| {
        let known: &[&str] = if id == old { &said } else { &[] };
        move_it(id, from, its, to, &[known, more].concat())
    };
    let moved = lab.path("moved");
    let ran = move_it(&old, &sealed, &was, &moved, &[]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    hidden(&ran, TEXT.as_bytes());
    let is = ran.json();
    assert_eq!(
        names(&is),
        ["bytes", "file", "id", "iv", "reencrypted", "tag"]
    );
    assert_eq!((text(&is, "id"), &is["reencrypted"]), (&*new, &true.into()));
    #[cfg(unix)]
    assert_eq!(mode(&moved), 0o600);
    let decrypt = ["crypto", "decrypt", &new, &moved, "--show"];
    let its = ["--iv", text(&is, "iv"), "--tag", text(&is, "tag")];
    let ran = lab.run(&[&decrypt[..], &gcm, &its].concat());
    assert_eq!(ran.out, TEXT, "{}", ran.err);

    // A second time there is nothing to do, and no file is left.
    let again = lab.path("again");
    let ran = move_it(&new, &moved, &is, &again, &[]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(ran.json()["reencrypted"], false);
    assert_eq!(names(&ran.json()), names(&is));
    assert!(!std::path::Path::new(&again).exists());

    // What only the attributes of the key show, and what the request shows too:
    // refused, or done and told once.
    for (mark, field, deny) in [
        ("type", "Cryptographic Algorithm", "AES"),
        ("mode", "Block Cipher Mode", "GCM"),
    ] {
        let rule = format!(
            "  - rule: {mark}\n    operations: [Encrypt]\n    field: {field}\n    deny: [{deny}]\n"
        );
        std::fs::write(&policy, format!("{POLICY}{rule}")).unwrap();
        let to = lab.path(mark);
        let refused = move_it(&old, &sealed, &was, &to, &[]);
        assert_eq!(refused.code, 1, "{}", refused.out);
        assert!(refused.err.contains(mark), "{}", refused.err);
        assert!(!std::path::Path::new(&to).exists());
        let sent = move_it(&old, &sealed, &was, &to, &["--policy-mode", "warn"]);
        assert_eq!(sent.code, 3, "{}{}", sent.out, sent.err);
        assert!(sent.err.contains("against the policies"), "{}", sent.err);
        assert!(
            sent.err.contains(&format!("rule \"{mark}\"")),
            "{}",
            sent.err
        );
        let is = sent.json();
        assert_eq!(is["reencrypted"], true);
        let found = is["findings"].as_array().unwrap();
        assert!(!found.is_empty());
        // The library's own refusal has no rule: the hook told it already of the mode.
        let own = found.iter().filter(|one| one["rule"].is_null()).count();
        assert_eq!(own, usize::from(mark == "type"), "{found:?}");
        assert!(std::path::Path::new(&to).exists());
    }
    std::fs::write(&policy, POLICY).unwrap();
    let to = lab.path("allowed");
    let ran = move_it(&old, &sealed, &was, &to, &["--policy-mode", "warn"]);
    assert_eq!((ran.code, &*ran.err), (0, ""));
    assert_eq!(ran.json()["findings"], serde_json::json!([]));

    // A server that gives the data back: only if it is allowed to.
    lab.server.state.lock().unwrap().ignores_ephemeral = true;
    let ran = move_it(&old, &sealed, &was, &again, &[]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("--through-the-client"), "{}", ran.err);
    hidden(&ran, TEXT.as_bytes());
    assert!(!std::path::Path::new(&again).exists());
}

#[test]
fn the_two_ways_to_encrypt_say_when_to_use_the_other() {
    let lab = Lab::new("crypto-help");
    for (one, other) in [
        (&["encrypt"][..], "kmipkit crypto encrypt"),
        (&["decrypt"], "kmipkit crypto decrypt"),
        (&["crypto", "encrypt"], "use kmipkit encrypt"),
        (&["crypto", "decrypt"], "opened with kmipkit decrypt"),
    ] {
        let help = lab.bare(&[one, &["--help"]].concat(), &[]);
        assert!(help.out.contains(other), "{one:?}: {}", help.out);
    }
}

/// Without its tag it could not be decrypted: there is no file.
#[test]
fn what_is_encrypted_without_its_tag_is_not_kept() {
    let lab = Lab::new("crypto-no-tag");
    let id = key(&lab);
    let clear = lab.secret("card.txt", TEXT);
    let out = lab.path("card.enc");
    let encrypt = [
        "crypto", "encrypt", &id, &clear, "--mode", "gcm", "--out", &out,
    ];
    let mut state = lab.server.state.lock().unwrap();
    (state.authenticates, state.spoils) = (false, false);
    drop(state);
    let ran = lab.run(&encrypt);
    assert_eq!(ran.code, 1, "{}{}", ran.out, ran.err);
    assert!(ran.err.contains("gave no tag"), "{}", ran.err);
    // Nor with a shorter one.
    let mut state = lab.server.state.lock().unwrap();
    (state.authenticates, state.spoils) = (true, true);
    drop(state);
    let ran = lab.run(&encrypt);
    assert_eq!(ran.code, 1, "{}{}", ran.out, ran.err);
    assert!(ran.err.contains("a tag of 1 bytes, not 16"), "{}", ran.err);
    assert!(!std::path::Path::new(&out).exists());
}

/// KMIP asks for the IV Length in GCM and CTR (2.1 4.16), and this server too.
#[test]
fn the_length_of_the_iv_is_said() {
    let lab = Lab::new("crypto-iv-length");
    lab.server.state.lock().unwrap().needs_iv_length = true;
    let id = key(&lab);
    let clear = lab.secret("card.txt", TEXT);
    let long = "0f".repeat(16);
    for (mode, own, length) in [
        ("gcm", None, 96),
        ("gcm", Some(&*long), 128),
        ("ctr", None, 128),
    ] {
        let sealed = lab.path(&format!("{mode}-{length}"));
        let encrypt = ["crypto", "encrypt", &id, &clear, "--mode", mode, "--json"];
        let more = own.map_or(vec!["--out", &sealed], |iv| {
            vec!["--out", &sealed, "--iv", iv]
        });
        let made = lab.ok(&[&encrypt[..], &more].concat());
        let sent = |operation| {
            let sent = last(&lab, operation);
            let at = sent.find("IVLength").unwrap_or_else(|| panic!("{sent}"));
            assert!(
                sent[at..].starts_with(&format!("IVLength: Integer({length})")),
                "{sent}"
            );
        };
        sent(Operation::Encrypt);
        // The fake may make an IV of another length: it is the one of the data.
        let iv = text(&made, "iv");
        let mut decrypt = vec![
            "crypto", "decrypt", &id, &sealed, "--mode", mode, "--iv", iv,
        ];
        if let Some(tag) = made["tag"].as_str() {
            decrypt.extend(["--tag", tag]);
        }
        let ran = lab.run(&[&decrypt[..], &["--show"]].concat());
        assert_eq!((ran.code, &*ran.out), (0, TEXT), "{}", ran.err);
        if iv.len() * 4 == length {
            sent(Operation::Decrypt);
        }
    }
}

/// What 1.6.1 encrypted, which said no IV Length: it is opened, and it is moved to
/// the key in use once, whatever way the new parameters are given.
#[test]
fn data_without_a_length_of_the_iv_are_opened_and_not_moved_twice() {
    let lab = Lab::new("crypto-of-before");
    let policy = lab.path("policy.yaml");
    std::fs::write(&policy, POLICY).unwrap();
    let create = ["key", "create", "--policy", &policy, "--recipe", "dek"];
    let made = lab.ok(&[&create[..], &["--name", "payments", "--activate", "--json"]].concat());
    let id = text(&made, "id").to_string();
    let clear = lab.secret("card.txt", TEXT);
    // Without --mode the parameters go as they are in the file: as 1.6.1 sent them.
    let before = lab.path("before.json");
    std::fs::write(
        &before,
        r#"{"tag": "CryptographicParameters", "value": [
            {"tag": "BlockCipherMode", "type": "Enumeration", "value": "GCM"},
            {"tag": "RandomIV", "type": "Boolean", "value": true},
            {"tag": "TagLength", "type": "Integer", "value": 16}]}"#,
    )
    .unwrap();
    let long = "0f".repeat(16);
    for own in [None, Some(&*long)] {
        let sealed = lab.path(own.map_or("sealed", |_| "sealed-long"));
        let encrypt = ["crypto", "encrypt", &id, &clear, "--out", &sealed, "--json"];
        let more = own.map_or(vec![], |iv| vec!["--iv", iv]);
        let made = lab.ok(&[&encrypt[..], &["--parameters", &before], &more].concat());
        assert!(!last(&lab, Operation::Encrypt).contains("IVLength"));
        let its = ["--iv", text(&made, "iv"), "--tag", text(&made, "tag")];
        let decrypt = ["crypto", "decrypt", &id, &sealed, "--show", "--mode", "gcm"];
        let ran = lab.run(&[&decrypt[..], &its].concat());
        assert_eq!((ran.code, &*ran.out), (0, TEXT), "{}", ran.err);

        let never = lab.path("never");
        let again = [
            "crypto",
            "reencrypt",
            &id,
            &sealed,
            "--policy",
            &policy,
            "--recipe",
            "dek",
            "--name",
            "payments",
            "--out",
            &never,
            "--json",
        ];
        for how in [
            &["--mode", "gcm"][..],
            &["--mode", "gcm", "--new-mode", "gcm"],
            &["--mode", "gcm", "--new-parameters", &before],
            &["--parameters", &before, "--new-mode", "gcm"],
        ] {
            let ran = lab.run(&[&again[..], &its, how].concat());
            assert_eq!(ran.code, 0, "{how:?}: {}", ran.err);
            assert_eq!(ran.json()["reencrypted"], false, "{how:?}");
        }
    }
}
