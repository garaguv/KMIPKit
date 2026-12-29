//! `kmipkit jwt` and `kmipkit blind-index`.

use super::*;

const CLAIMS: &str = r#"{"sub":"ana","exp":4102444800}"#;

fn signer(lab: &Lab, algorithm: &str) -> (String, String) {
    lab.server.state.lock().unwrap().signs_tokens = true;
    let made = lab.ok(&[
        "key",
        "create",
        "--algorithm",
        algorithm,
        "--activate",
        "--json",
    ]);
    let id = |name: &str| made[name].as_str().unwrap().to_string();
    (id("private_key"), id("public_key"))
}

/// What a part of a token has.
fn part(token: &str, number: usize) -> Vec<u8> {
    let part = token.split('.').nth(number).unwrap();
    let mut text = part.replace('-', "+").replace('_', "/");
    text.push_str(&"=".repeat((4 - text.len() % 4) % 4));
    openssl::base64::decode_block(&text).unwrap()
}

#[test]
fn a_token_is_signed_and_its_key_published() {
    let lab = Lab::new("jwt");
    let (private, public) = signer(&lab, "EC");
    let (claims, out) = (lab.secret("claims.json", CLAIMS), lab.path("token.jwt"));
    let sign = ["jwt", "sign", &private, &claims];
    let ran = lab.run(&[&sign[..], &["--out", &out, "--json"]].concat());
    assert_eq!(ran.code, 0, "{}", ran.err);
    let token = std::fs::read_to_string(&out).unwrap();
    assert!(!ran.out.contains(&token) && !ran.err.contains(&token));
    #[cfg(unix)]
    assert_eq!(mode(&out), 0o600);
    let said = ran.json();
    let mut names: Vec<&String> = said.as_object().unwrap().keys().collect();
    names.sort_unstable();
    assert_eq!(names, ["algorithm", "file", "id", "kid", "token"]);
    assert_eq!(
        (&said["algorithm"], &said["token"]),
        (&"ES256".into(), &Value::Null)
    );
    assert_eq!(part(&token, 1), CLAIMS.as_bytes());
    let header: Value = serde_json::from_slice(&part(&token, 0)).unwrap();
    assert_eq!(
        header,
        serde_json::json!({"alg": "ES256", "kid": said["kid"], "typ": "JWT"})
    );
    assert_eq!(part(&token, 2).len(), 64);

    // The set has the key by which the token names it, and once.
    let set = lab.ok(&["jwt", "jwks", &public, &public]);
    let keys = set["keys"].as_array().unwrap();
    assert_eq!((keys.len(), &keys[0]["kid"]), (1, &said["kid"]));
    assert!(keys[0].get("d").is_none());
    assert_eq!(set, lab.ok(&["jwt", "jwks", &public, "--json"]));
    // A private key is not published.
    assert_eq!(lab.run(&["jwt", "jwks", &private]).code, 1);
    assert_eq!(lab.run(&["jwt", "jwks"]).code, 2);

    let shown = lab.run(&[&sign[..], &["--show", "--public-key", &public]].concat());
    assert_eq!(shown.out.trim_end().split('.').count(), 3, "{}", shown.err);
}

#[test]
fn what_is_no_claims_is_signed_only_as_jws() {
    let lab = Lab::new("jws");
    let (private, _) = signer(&lab, "RSA");
    let file = lab.secret("payload", "not JSON");
    let sign = ["jwt", "sign", &private, &file, "--algorithm", "PS256"];
    let refused = lab.run(&[&sign[..], &["--show"]].concat());
    assert_eq!(refused.code, 2);
    assert!(refused.err.contains("--jws") && !refused.err.contains("not JSON"));
    let ran = lab.run(&[&sign[..], &["--show", "--jws"]].concat());
    assert_eq!(ran.code, 0, "{}", ran.err);
    let header: Value = serde_json::from_slice(&part(ran.out.trim_end(), 0)).unwrap();
    assert_eq!((&header["alg"], header.get("typ")), (&"PS256".into(), None));
    // Before the server is asked: where the token goes.
    let nowhere = lab.bare(&["jwt", "sign", "1", &file], &[]);
    assert_eq!(nowhere.code, 2);
    // A token that never ends is said.
    let forever = lab.run_with(&["jwt", "sign", &private, "-", "--show"], b"{}");
    assert_eq!(forever.code, 0);
    assert!(forever.err.contains("no exp"), "{}", forever.err);
}

#[test]
fn a_value_has_always_the_same_fingerprint_in_its_column() {
    let lab = Lab::new("blind-index");
    let made = lab.ok(&["key", "create", "--activate", "--json"]);
    let id = made["id"].as_str().unwrap();
    let file = lab.path("index.key");
    let create = [
        "blind-index",
        "create-key",
        id,
        "--any-column",
        "--out",
        &file,
        "--json",
    ];
    let ran = lab.run(&create);
    assert_eq!(ran.code, 0, "{}", ran.err);
    let size = std::fs::metadata(&file).unwrap().len();
    assert_eq!(
        ran.json(),
        serde_json::json!({"key": id, "context": null, "file": file, "bytes": size})
    );
    #[cfg(unix)]
    assert_eq!(mode(&file), 0o600);
    // Another would lose every fingerprint: it is not written over.
    assert_eq!(lab.run(&create).code, 1);
    assert_eq!(std::fs::metadata(&file).unwrap().len(), size);

    let of = |context: &str, values: &str, more: &[&str]| {
        let args = [
            "blind-index",
            "fingerprint",
            &file,
            "-",
            "--key-id",
            id,
            "--context",
            context,
        ];
        let ran = lab.run_with(&[&args[..], more].concat(), values.as_bytes());
        assert_eq!(ran.code, 0, "{}", ran.err);
        assert!(!ran.out.contains("ES91") && !ran.err.contains("ES91"));
        ran.out
    };
    let two = of("customers.iban", "ES91\nES92\r\n", &[]);
    let lines: Vec<&str> = two.lines().collect();
    assert_eq!((lines.len(), lines[0].len()), (2, 64));
    assert_eq!(of("customers.iban", "ES92", &[]), format!("{}\n", lines[1]));
    assert_eq!(
        of("customers.iban", "ES92", &["--whole"]),
        format!("{}\n", lines[1])
    );
    // A line end is one more byte of a whole value.
    assert_ne!(
        of("customers.iban", "ES92\n", &["--whole"]),
        format!("{}\n", lines[1])
    );
    assert_ne!(of("suppliers.iban", "ES92", &[]), format!("{}\n", lines[1]));
    let json: Value =
        serde_json::from_str(&of("customers.iban", "ES91\nES92", &["--json"])).unwrap();
    assert_eq!(
        json,
        serde_json::json!({"context": "customers.iban", "fingerprints": lines})
    );
    let args = ["blind-index", "fingerprint", &file, "-", "--key-id", id];
    assert_eq!(lab.run_with(&args, b"ES91").code, 2, "no context");
}

/// The file of a key does not say by itself whose it is, nor of which column.
#[test]
fn the_key_of_the_fingerprints_is_of_a_column_and_of_a_key_that_are_named() {
    let lab = Lab::new("blind-index-key");
    let key = || {
        let made = lab.ok(&["key", "create", "--activate", "--json"]);
        made["id"].as_str().unwrap().to_string()
    };
    let (id, other, file) = (key(), key(), lab.path("index.key"));
    let create = |more: &[&str]| {
        let args = ["blind-index", "create-key", &id, "--out", &file, "--json"];
        lab.run(&[&args[..], more].concat())
    };
    let column = ["--context", "customers.iban"];
    for more in [&[][..], &["--any-column", "--context", "customers.iban"]] {
        let ran = create(more);
        assert_eq!(ran.code, 2, "{more:?}: {}", ran.out);
        assert!(ran.err.contains("--any-column"), "{}", ran.err);
    }
    let made = create(&column);
    assert_eq!(made.code, 0, "{}", made.err);
    assert_eq!(made.json()["context"], "customers.iban");

    let of = |more: &[&str]| {
        let args = ["blind-index", "fingerprint", &file, "-"];
        lab.run_with(&[&args[..], more].concat(), b"ES91")
    };
    let named = of(&["--key-id", &id, "--context", "customers.iban"]);
    let any = of(&["--any-key", "--context", "customers.iban"]);
    assert_eq!((named.code, any.code), (0, 0), "{}{}", named.err, any.err);
    assert_eq!(named.out, any.out);
    for (more, code) in [
        (&["--context", "customers.iban"][..], 2),
        (&["--key-id", &other, "--context", "customers.iban"], 1),
        // It opens for no other column.
        (&["--key-id", &id, "--context", "suppliers.iban"], 1),
    ] {
        let ran = of(more);
        assert_eq!((ran.code, &*ran.out), (code, ""), "{more:?}: {}", ran.err);
    }
}
