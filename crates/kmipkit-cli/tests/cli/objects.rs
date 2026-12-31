//! `key create`, `key export`, `key import` and `key derive`: the keys
//! themselves, in the forms that files have them.

use super::*;
use fake::moving::{KEK, key_attributes};
use fake::wrapping::Wraps;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::objects::{KeyBlock, KeyValue, ManagedObject};
use kmipkit::protocol::operations::{
    CreateKeyPairRequest, CreateRequest, DeriveKeyRequest, GetRequest, Payload, RegisterRequest,
};
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, State};
use openssl::pkey::PKey;
use openssl::symm::Cipher;
use serde_json::json;

/// The payload of the last request of this operation.
pub(super) fn sent<P: Payload>(lab: &Lab, operation: Operation) -> P {
    let state = lab.server.state.lock().unwrap();
    let mut all = state.received.iter().rev();
    let (item, version) = all
        .find_map(|message| {
            let mut items = message.batch_items.iter();
            let item = items.find(|item| item.operation == operation)?;
            Some((item, message.header.version))
        })
        .expect("it was sent");
    P::decode(&item.payload, version).unwrap()
}

/// Puts in the server an AES key that wraps others.
pub(super) fn place_kek(lab: &Lab, id: &str) {
    let aes = CryptographicAlgorithm::Aes;
    let usage = CryptographicUsageMask::WRAP_KEY | CryptographicUsageMask::UNWRAP_KEY;
    let mut its = key_attributes(id, aes, 256, usage);
    its.push(Attribute::CryptographicParameters(
        CryptographicParameters::default().with(|made| {
            made.cryptographic_algorithm = Some(aes.into());
            made.block_cipher_mode = Some(BlockCipherMode::AESKeyWrapPadding.into());
        }),
    ));
    let key = ManagedObject::SymmetricKey(KeyBlock::raw(KEK.to_vec(), aes, 256));
    let mut state = lab.server.state.lock().unwrap();
    state.place(id, key, State::Active, its);
}

pub(super) fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("a text: {value}"))
}

fn usage(all: &[Attribute]) -> Option<CryptographicUsageMask> {
    all.iter().find_map(|its| match its {
        Attribute::CryptographicUsageMask(mask) => Some(*mask),
        _ => None,
    })
}

#[test]
fn a_pair_of_each_algorithm() {
    use CryptographicUsageMask as U;
    let lab = Lab::new("pairs");
    lab.server.state.lock().unwrap().versions = vec![Version::V3_0];
    let (sign, agree) = ((U::SIGN, U::VERIFY), (U::KEY_AGREEMENT, U::KEY_AGREEMENT));
    for (algorithm, length, masks) in [
        ("rsa", Some(3072), sign),
        ("ed25519", Some(256), sign),
        ("Ed448", Some(448), sign),
        ("x25519", Some(256), agree),
        ("ml-dsa-65", None, sign),
        ("SLH-DSA-SHA2-128s", None, sign),
        ("ml-kem-768", None, agree),
        ("X25519MLKEM768", None, agree),
    ] {
        let made = lab.ok(&["key", "create", "--algorithm", algorithm, "--json"]);
        assert_eq!(made.as_object().unwrap().len(), 3, "{made}");
        assert!(made["private_key"].is_string() && made["public_key"].is_string());
        assert_eq!(made["activated"], false);
        let asked: CreateKeyPairRequest = sent(&lab, Operation::CreateKeyPair);
        let common = asked.common_attributes.unwrap();
        let said = common.iter().find_map(|its| match its {
            Attribute::CryptographicLength(length) => Some(*length),
            _ => None,
        });
        assert_eq!(said, length, "{algorithm}");
        let [private, public] =
            [asked.private_key_attributes, asked.public_key_attributes].map(Option::unwrap);
        assert_eq!(usage(&private), Some(masks.0), "{algorithm}");
        assert_eq!(usage(&public), Some(masks.1), "{algorithm}");
    }
    for algorithm in ["dsa", "dh"] {
        let ran = lab.run(&["key", "create", "--algorithm", algorithm]);
        assert_eq!(ran.code, 2, "{}", ran.out);
        assert!(ran.err.contains("needs --length"), "{}", ran.err);
    }
}

#[test]
fn a_key_is_made_with_any_attribute() {
    let lab = Lab::new("create-attributes");
    let create = |more: &[&str]| {
        let mut all = vec!["key", "create", "--json"];
        all.extend_from_slice(more);
        lab.run(&all)
    };
    let mask = "cryptographic usage mask=derive key";
    let made = create(&["--attribute", "example:tier=gold", "--attribute", mask]);
    assert_eq!(made.code, 0, "{}", made.err);
    let asked: CreateRequest = sent(&lab, Operation::Create);
    // The mask is the one given, in the place of that of every key.
    assert_eq!(
        usage(&asked.attributes),
        Some(CryptographicUsageMask::DERIVE_KEY)
    );
    let vendor = |its: &&Attribute| matches!(its, Attribute::Vendor(_));
    assert_eq!(asked.attributes.iter().filter(vendor).count(), 1);
    let twice = create(&["--usage", "sign", "--attribute", mask]);
    assert_eq!(twice.code, 2);
    assert!(twice.err.contains("said twice"), "{}", twice.err);

    // Of a pair it is of both keys.
    assert_eq!(create(&["--algorithm", "ec", "--attribute", mask]).code, 0);
    let asked: CreateKeyPairRequest = sent(&lab, Operation::CreateKeyPair);
    assert_eq!(
        usage(&asked.common_attributes.unwrap()),
        Some(CryptographicUsageMask::DERIVE_KEY)
    );
    assert_eq!(asked.private_key_attributes, None);
    assert_eq!(create(&["--attribute", "colour=red"]).code, 2);
    let recipe = create(&["--recipe", "x", "--name", "y", "--attribute", mask]);
    assert!(recipe.code == 2 && recipe.err.contains("--attribute is not for it"));
}

#[test]
fn a_pair_goes_to_pem_and_comes_back() {
    let lab = Lab::new("pem");
    lab.server.state.lock().unwrap().computes = true;
    let pair = lab.ok(&["key", "create", "--algorithm", "ec", "--json"]);
    let (private, public) = (text(&pair["private_key"]), text(&pair["public_key"]));
    let (file, public_file) = (lab.path("signer.pem"), lab.path("signer.pub"));
    let said = lab.run(&[
        "key",
        "export",
        private,
        "--key-format",
        "pem",
        "--out",
        &file,
        "--json",
    ]);
    assert_eq!(said.code, 0, "{}", said.err);
    let pem = std::fs::read(&file).unwrap();
    assert!(pem.starts_with(b"-----BEGIN PRIVATE KEY-----\n"));
    let key = PKey::private_key_from_pem(&pem).unwrap();
    assert_eq!(
        said.json(),
        json!({"id": private, "type": "Private Key", "format": "PKCS#8", "wrapped_with": null,
            "file": file, "bytes": pem.len(), "key_hex": null, "pem": null})
    );
    let inside = String::from_utf8(pem.clone()).unwrap();
    let inside = inside.lines().nth(1).unwrap();
    assert!(!said.out.contains(inside) && !said.err.contains(inside));
    #[cfg(unix)]
    assert_eq!(mode(&file), 0o600);
    // On the screen only with --show.
    let shown = lab.run(&["key", "export", private, "--key-format", "pem", "--show"]);
    assert_eq!(shown.out.as_bytes(), pem);
    assert_eq!(
        lab.run(&["key", "export", private, "--key-format", "pem"])
            .code,
        2
    );

    let export = ["key", "export", public, "--key-format", "pem", "--out"];
    let ran = lab.run(&[&export[..], &[&public_file]].concat());
    assert_eq!(ran.code, 0, "{}", ran.err);
    let its = PKey::public_key_from_pem(&std::fs::read(&public_file).unwrap()).unwrap();
    assert!(its.public_eq(&key));

    // What the file is, the file says.
    for (path, kind, usage) in [
        (&file, "Private Key", "Sign"),
        (&public_file, "Public Key", "Verify"),
    ] {
        let made = lab.ok(&["key", "import", path, "--key-format", "pem", "--json"]);
        let id = text(&made["id"]);
        assert_eq!(
            made,
            json!({"id": id, "type": kind, "algorithm": "EC", "length": 256, "activated": false})
        );
        let its = lab.ok(&["key", "show", id, "--json"]);
        assert_eq!(its["type"], kind);
        assert_eq!(its["usage"], json!([usage]));
    }
    // DER, and a key that has another form inside.
    let der = lab.path("signer.der");
    std::fs::write(&der, key.private_key_to_der().unwrap()).unwrap();
    lab.ok(&["key", "import", &der, "--key-format", "der", "--json"]);
    let asked: RegisterRequest = sent(&lab, Operation::Register);
    let pkcs8 = key.private_key_to_pkcs8().unwrap();
    assert_eq!(asked.object.key_bytes(), Some(&pkcs8[..]));
    let again = [
        "key",
        "import",
        &der,
        "--key-format",
        "ecprivatekey",
        "--json",
    ];
    assert_eq!(lab.ok(&again)["type"], "Private Key");
    let asked: RegisterRequest = sent(&lab, Operation::Register);
    assert_eq!(
        asked
            .object
            .key_block()
            .unwrap()
            .key_format_type
            .to_string(),
        "ECPrivateKey"
    );

    // A symmetric key has no PEM, and a certificate is not a key.
    let aes = lab.ok(&["key", "create", "--json"]);
    let to = lab.path("aes.pem");
    let ran = lab.run(&[
        "key",
        "export",
        text(&aes["id"]),
        "--key-format",
        "pem",
        "--out",
        &to,
    ]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("has no PEM"), "{}", ran.err);
    assert!(!std::path::Path::new(&to).exists());
    let ran = lab.run(&["key", "import", &lab.path("ca.pem"), "--key-format", "pem"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("certificate import"), "{}", ran.err);
}

#[test]
fn an_encrypted_key_needs_its_passphrase() {
    let lab = Lab::new("pem-encrypted");
    let key = PKey::generate_ed25519().unwrap();
    let cipher = Cipher::aes_256_cbc();
    let pem = key.private_key_to_pem_pkcs8_passphrase(cipher, b"hunter2");
    let file = lab.secret("key.pem", std::str::from_utf8(&pem.unwrap()).unwrap());
    let import = |more: &[&str]| {
        let all = ["key", "import", &file, "--key-format", "pem", "--json"];
        lab.run(&[&all[..], more].concat())
    };
    let ran = import(&[]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("--passphrase-file"), "{}", ran.err);
    let wrong = lab.secret("wrong", "hunter3");
    assert_eq!(import(&["--passphrase-file", &wrong]).code, 1);
    let right = lab.secret("right", "hunter2\n");
    let ran = import(&["--passphrase-file", &right]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    let made = ran.json();
    assert_eq!(
        (&made["algorithm"], &made["length"]),
        (&json!("Ed25519"), &json!(256))
    );
    let asked: RegisterRequest = sent(&lab, Operation::Register);
    let clear = key.private_key_to_pkcs8().unwrap();
    assert_eq!(asked.object.key_bytes(), Some(&clear[..]));
    // One that others can read is not used.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&right, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(import(&["--passphrase-file", &right]).code, 1);
    }
    let raw = lab.run(&["key", "import", &file, "--passphrase-file", &wrong]);
    assert_eq!(raw.code, 2, "{}", raw.out);
}

/// Nor is a key registered with attributes that are not of it.
#[test]
fn a_key_is_not_imported_as_another() {
    let lab = Lab::new("import-other");
    let raw = lab.secret("raw.key", "0123456789abcdef0123456789abcdef");
    let import = |more: &[&str]| lab.run(&[&["key", "import", &raw][..], more].concat());
    for (more, why) in [
        (
            ["--attribute", "cryptographic length=128"],
            "the length 256",
        ),
        (
            ["--attribute", "cryptographic algorithm=hmac-sha256"],
            "the algorithm AES",
        ),
        (["--length", "128"], "has 256 bits"),
    ] {
        let ran = import(&more);
        assert_eq!(ran.code, 2, "{more:?}: {}{}", ran.out, ran.err);
        assert!(ran.err.contains(why), "{}", ran.err);
    }
    assert_eq!(lab.server.state.lock().unwrap().stored(), 0);
    let same = import(&["--attribute", "cryptographic length=256"]);
    assert_eq!(same.code, 0, "{}", same.err);
    // Three keys of 56 bits, each byte with one of parity.
    let des = lab.secret("des.key", "0123456789abcdef01234567");
    let des = [
        "key",
        "import",
        &des,
        "--algorithm",
        "3des",
        "--length",
        "168",
    ];
    assert_eq!(lab.run(&des).code, 0);
}

#[test]
fn a_key_leaves_wrapped_and_comes_wrapped() {
    let lab = Lab::new("wrapped");
    place_kek(&lab, "kek");
    let raw = lab.secret("raw.key", "0123456789abcdef0123456789abcdef");
    let made = lab.ok(&["key", "import", &raw, "--json"]);
    let id = text(&made["id"]);
    let file = lab.path("wrapped.key");
    let export = |id: &str, out: &str, more: &[&str]| {
        let all = [
            "key",
            "export",
            id,
            "--wrapped-with",
            "kek",
            "--out",
            out,
            "--json",
        ];
        lab.run(&[&all[..], more].concat())
    };
    let ran = export(id, &file, &[]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(
        ran.json(),
        json!({"id": id, "type": "Symmetric Key", "format": "Raw", "wrapped_with": "kek",
            "file": file, "bytes": 40, "key_hex": null, "pem": null})
    );
    let wrapped = std::fs::read(&file).unwrap();
    assert_ne!(wrapped, std::fs::read(&raw).unwrap());
    let asked: GetRequest = sent(&lab, Operation::Get);
    assert!(asked.key_wrapping_specification.is_some());

    // The length is that of the key inside, not of the file.
    let made = lab.ok(&["key", "import", &file, "--wrapped-with", "kek", "--json"]);
    assert_eq!(
        (&made["algorithm"], &made["length"]),
        (&json!("AES"), &json!(256))
    );
    let asked: RegisterRequest = sent(&lab, Operation::Register);
    let block = asked.object.key_block().unwrap();
    assert_eq!(block.key_value, Some(KeyValue::Wrapped(wrapped.into())));
    let with = block.key_wrapping_data.as_ref().unwrap();
    let with = with.encryption_key_information.as_ref().unwrap();
    assert_eq!(with.unique_identifier.to_string(), "kek");
    let of_hmac = ["--wrapped-with", "kek", "--algorithm", "hmac-sha256"];
    let ran = lab.run(&[&["key", "import", &file][..], &of_hmac].concat());
    assert!(ran.code == 2 && ran.err.contains("--length"), "{}", ran.err);

    // A mode the key does not have is the server's to refuse.
    let new = lab.path("new.key");
    assert_eq!(export(id, &new, &["--wrap-mode", "nist-key-wrap"]).code, 1);
    assert_eq!(export(id, &new, &["--key-format", "pem"]).code, 2);
    let alone = [
        "key",
        "export",
        id,
        "--wrap-mode",
        "nist-key-wrap",
        "--show",
    ];
    assert_eq!(lab.run(&alone).code, 2);
    // What the server did not do as asked is not written, nor shown.
    for wraps in [
        Wraps::InClear,
        Wraps::WithoutEncodingOption,
        Wraps::WithAnotherKey,
    ] {
        lab.server.state.lock().unwrap().wraps = wraps;
        let ran = export(id, &new, &["--show"]);
        assert_eq!((ran.code, ran.out.as_str()), (1, ""), "{}", ran.err);
        assert!(ran.err.contains("Nothing is written"), "{}", ran.err);
        assert!(!ran.err.contains("0123456789abcdef") && !ran.err.contains("30313233"));
        assert!(!std::path::Path::new(&new).exists());
    }
}

#[test]
fn a_key_is_derived_in_the_server() {
    let lab = Lab::new("derive");
    lab.server.state.lock().unwrap().post_quantum = true;
    let origin = lab.secret("origin", "0123456789abcdef0123456789abcdef");
    let origin = lab.ok(&[
        "key",
        "import",
        &origin,
        "--attribute",
        "cryptographic usage mask=derive key",
        "--activate",
        "--json",
    ]);
    let origin = text(&origin["id"]);
    let info = lab.secret("info", "payments 2027");
    let derive = |more: &[&str]| {
        let all = ["key", "derive", origin, "--data", &info, "--json"];
        lab.run(&[&all[..], more].concat())
    };
    let ran = derive(&["--method", "hmac", "--name", "derived", "--activate"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    let made = ran.json();
    let id = text(&made["id"]);
    assert_eq!(
        made,
        json!({"id": id, "activated": true, "derived_from": [origin], "type": "Symmetric Key"})
    );
    let key = lab.ok(&["key", "export", id, "--show", "--json"]);
    let hmac = PKey::hmac(b"0123456789abcdef0123456789abcdef").unwrap();
    let digest = openssl::hash::MessageDigest::sha256();
    let mut signer = openssl::sign::Signer::new(digest, &hmac).unwrap();
    let is = signer.sign_oneshot_to_vec(b"payments 2027").unwrap();
    let is: String = is.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(key["key_hex"], is.as_str());

    // Everything that is said is asked for.
    let salt = lab.secret("salt", "salty");
    let all = [
        "--method",
        "pbkdf2",
        "--salt",
        &salt,
        "--iterations",
        "600000",
        "--hash",
        "sha-512",
        "--type",
        "secret-data",
        "--length",
        "128",
    ];
    assert_eq!(derive(&all).code, 1, "this server has only HMAC");
    let asked: DeriveKeyRequest = sent(&lab, Operation::DeriveKey);
    assert_eq!(asked.object_type.to_string(), "Secret Data");
    let parameters = asked.derivation_parameters;
    assert_eq!(parameters.salt.as_deref(), Some(&b"salty"[..]));
    assert_eq!(parameters.iteration_count, Some(600_000));
    let hash = parameters
        .cryptographic_parameters
        .unwrap()
        .hashing_algorithm;
    assert_eq!(hash.unwrap().to_string(), "SHA-512");
    assert!(
        asked
            .attributes
            .contains(&Attribute::CryptographicLength(128))
    );

    for wrong in [
        &[][..],
        &["--method", "rot13"],
        &["--method", "pbkdf2"],
        &["--method", "hkdf", "--type", "certificate"],
        &["--method", "hkdf", "--algorithm", "rsa"],
        &["--method", "hkdf", "--mode", "cbc"],
        &["--method", "hkdf", "--iv", "00"],
        &["--method", "encrypt", "--iv", "0"],
        &["--method", "encrypt", "--mode", "rot13"],
    ] {
        assert_eq!(derive(wrong).code, 2, "{wrong:?}");
    }
    // Of the method that encrypts, its mode and its IV.
    let all = ["--method", "encrypt", "--mode", "cbc", "--iv", "000102ff"];
    assert_eq!(derive(&all).code, 1, "this server has only HMAC");
    let asked: DeriveKeyRequest = sent(&lab, Operation::DeriveKey);
    let parameters = asked.derivation_parameters;
    assert_eq!(parameters.initialization_vector, Some(vec![0, 1, 2, 255]));
    let mode = parameters.cryptographic_parameters.unwrap();
    assert_eq!(mode.block_cipher_mode, Some(BlockCipherMode::Cbc.into()));

    let dry = derive(&["--method", "hkdf", "--dry-run"]).json();
    assert_eq!(dry["requests"][0]["operations"][0], "Derive Key");
    assert!(!dry.to_string().contains("payments 2027"));
}

/// What `--attribute` says goes in the place of what a key has by itself.
#[test]
fn an_attribute_says_the_algorithm_and_the_length() {
    let lab = Lab::new("create-instead");
    let create = |more: &[&str]| lab.run(&[&["key", "create"], more].concat());
    let count = |all: &[Attribute], tag: Tag| all.iter().filter(|its| its.tag() == tag).count();
    let (length, rsa) = ("cryptographic length=128", "cryptographic algorithm=rsa");
    assert_eq!(create(&["--attribute", length]).code, 0);
    let asked: CreateRequest = sent(&lab, Operation::Create);
    let its = Attribute::CryptographicLength(128);
    assert!(asked.attributes.contains(&its));
    assert_eq!(count(&asked.attributes, Tag::CryptographicLength), 1);
    // A pair, with its own length and usage.
    assert_eq!(create(&["--attribute", rsa]).code, 0);
    let asked: CreateKeyPairRequest = sent(&lab, Operation::CreateKeyPair);
    let common = asked.common_attributes.unwrap();
    assert!(common.contains(&Attribute::CryptographicLength(3072)));
    assert_eq!(count(&common, Tag::CryptographicAlgorithm), 1);
    for twice in [
        ["--attribute", length, "--length", "128"],
        ["--attribute", rsa, "--algorithm", "rsa"],
    ] {
        let ran = create(&twice);
        assert_eq!(ran.code, 2, "{twice:?}: {}", ran.out);
        assert!(ran.err.contains("said twice"), "{}", ran.err);
    }
    for (option, value) in [
        ("--algorithm", "rsa"),
        ("--length", "128"),
        ("--usage", "sign"),
    ] {
        let ran = create(&["--recipe", "x", "--name", "y", option, value]);
        assert_eq!(ran.code, 2, "{option}: {}", ran.out);
        assert!(
            ran.err.contains(&format!("{option} is not for it")),
            "{}",
            ran.err
        );
    }
}

/// With an Activation Date that has passed the server makes it Active: that is what
/// is said, and nothing if the server does not say its state.
#[test]
fn a_new_key_is_said_to_be_as_the_server_has_it() {
    let lab = Lab::new("create-state");
    let create = ["key", "create", "--algorithm"];
    let past = ["--attribute", "Activation Date=2020-01-01"];
    let run = |more: &[&str]| lab.run(&[&create[..], more].concat());
    for (algorithm, date, state) in [
        ("aes", &past[..], "Active"),
        ("aes", &[], "Pre-Active"),
        ("rsa", &past, "Active"),
        ("rsa", &[], "Pre-Active"),
    ] {
        let said = run(&[&[algorithm], date].concat());
        assert_eq!(said.code, 0, "{}", said.err);
        assert!(said.out.ends_with(&format!(" ({state})\n")), "{}", said.out);
        let made = run(&[&[algorithm, "--json"], date].concat()).json();
        assert_eq!(made["activated"], state == "Active");
        // It is Active already, which is what --activate asks for.
        let said = run(&[&[algorithm, "--activate"], date].concat());
        assert!(
            said.out.ends_with(" (Active)\n"),
            "{}{}",
            said.out,
            said.err
        );
    }
    lab.server.state.lock().unwrap().refuses = vec![Operation::GetAttributes];
    for algorithm in ["aes", "rsa"] {
        let said = run(&[&[algorithm], &past[..]].concat());
        assert_eq!(said.code, 0, "{}", said.err);
        assert!(!said.out.contains("ctive"), "{}", said.out);
        let made = run(&[&[algorithm, "--json"], &past[..]].concat()).json();
        assert_eq!(made["activated"], Value::Null);
    }
}
