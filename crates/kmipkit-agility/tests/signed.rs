//! Signed policies: what a signing key signs, what a trusted key accepts,
//! and a store that asks for signatures.

mod common;
#[path = "../../kmipkit/tests/fips/mod.rs"]
mod fips;

use std::path::Path;

use common::{folder, write};
use kmipkit::Version;
use kmipkit::client::Verdict;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::spec::{CryptographicAlgorithm, Enumeration, ObjectType, Operation, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit_agility::{
    ChangeKind, Guard, Mode, Policy, PolicyError, SIGNATURE_PREFIX, SigningKey, Source, Store,
    StoreError, TrustedKey,
};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;

const POLICY: &str = "format: 1
name: payments
rules:
  - rule: no-des
    field: Cryptographic Algorithm
    deny: [DES]
";

/// A new Ed25519 key pair: the signing key and its public key.
fn keys() -> (SigningKey, TrustedKey) {
    let key = PKey::generate_ed25519().unwrap();
    let signing = SigningKey::from_pem(&key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let trusted = TrustedKey::from_pem(&key.public_key_to_pem().unwrap()).unwrap();
    (signing, trusted)
}

fn invalid(result: Result<Policy, PolicyError>) -> String {
    match result {
        Err(PolicyError::Invalid(problem)) => problem.message,
        other => panic!("not refused as invalid: {other:?}"),
    }
}

#[test]
fn a_signed_policy_is_the_text_and_a_last_line() {
    let (signing, trusted) = keys();
    let signed = signing.sign(POLICY).unwrap();
    assert!(signed.starts_with(POLICY));
    let last = signed.lines().last().unwrap();
    assert!(last.starts_with(SIGNATURE_PREFIX), "{last}");
    assert!(signed.ends_with('\n'));
    // It is still a policy: the line is a comment.
    Policy::from_yaml(&signed).unwrap();
    let policy = Policy::from_signed_yaml(&signed, std::slice::from_ref(&trusted)).unwrap();
    assert_eq!(policy.name(), "payments");

    // Signing again replaces the signature; a text without a final newline
    // gets one.
    assert_eq!(signing.sign(&signed).unwrap(), signed);
    let bare = POLICY.trim_end();
    assert_eq!(signing.sign(bare).unwrap(), signed);
}

#[test]
fn a_policy_changed_unsigned_or_signed_by_another_key_is_invalid() {
    let (signing, trusted) = keys();
    let (other, other_trusted) = keys();
    let signed = signing.sign(POLICY).unwrap();

    let changed = signed.replace("[DES]", "[RC4]");
    assert!(
        invalid(Policy::from_signed_yaml(
            &changed,
            std::slice::from_ref(&trusted)
        ))
        .contains("changed after it was signed")
    );
    assert!(
        invalid(Policy::from_signed_yaml(
            POLICY,
            std::slice::from_ref(&trusted)
        ))
        .contains("is not signed")
    );
    let by_other = other.sign(POLICY).unwrap();
    assert!(
        invalid(Policy::from_signed_yaml(
            &by_other,
            std::slice::from_ref(&trusted)
        ))
        .contains("not one of a trusted key")
    );
    let garbled = format!("{POLICY}{SIGNATURE_PREFIX}not base64!\n");
    assert!(
        invalid(Policy::from_signed_yaml(
            &garbled,
            std::slice::from_ref(&trusted)
        ))
        .contains("is not signed")
    );

    // Two trusted keys: either signs, as while the signing key is changed.
    let both = [trusted, other_trusted];
    Policy::from_signed_yaml(&signed, &both).unwrap();
    Policy::from_signed_yaml(&by_other, &both).unwrap();
}

#[test]
fn any_key_openssl_verifies_with_is_taken() {
    let rsa = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let p256 = openssl::ec::EcKey::generate(
        &openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap(),
    )
    .unwrap();
    let p256 = PKey::from_ec_key(p256).unwrap();
    let ed448 = PKey::generate_ed448().unwrap();
    for (key, digest, line) in [
        (&rsa, None, "# kmipkit-signature: sha256:"),
        (&rsa, Some("sha384"), "# kmipkit-signature: sha384:"),
        (&p256, None, "# kmipkit-signature: sha256:"),
        (&p256, Some("sha3-256"), "# kmipkit-signature: sha3-256:"),
        (&ed448, None, "# kmipkit-signature: "),
    ] {
        let signing = SigningKey::from_pem(&key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        let trusted = TrustedKey::from_pem(&key.public_key_to_pem().unwrap()).unwrap();
        let signed = match digest {
            None => signing.sign(POLICY).unwrap(),
            Some(digest) => signing.sign_with(POLICY, Some(digest)).unwrap(),
        };
        let last = signed.lines().last().unwrap();
        assert!(last.starts_with(line), "{last}");
        Policy::from_signed_yaml(&signed, &[trusted]).unwrap();
    }
    let error = TrustedKey::from_pem(b"not a key").unwrap_err();
    assert!(error.to_string().contains("not a public key"), "{error}");
}

#[test]
fn a_digest_is_named_by_its_openssl_name_only() {
    let (signing, trusted) = keys();
    let error = signing.sign_with(POLICY, Some("sha 256")).unwrap_err();
    assert!(
        error.to_string().contains("not the name of a digest"),
        "{error}"
    );
    let rsa = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let error = SigningKey::from_pem(&rsa.private_key_to_pem_pkcs8().unwrap())
        .unwrap()
        .sign_with(POLICY, Some("no-such-digest"))
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("not a digest this OpenSSL knows"),
        "{error}"
    );
    // A line that names an unknown digest, or a digest for a key that
    // signs the text itself, is refused.
    let signed = signing.sign(POLICY).unwrap();
    let renamed = signed.replace("# kmipkit-signature: ", "# kmipkit-signature: whirl-9:");
    assert!(
        invalid(Policy::from_signed_yaml(
            &renamed,
            std::slice::from_ref(&trusted)
        ))
        .contains("not a digest this OpenSSL knows")
    );
    let renamed = signed.replace("# kmipkit-signature: ", "# kmipkit-signature: sha256:");
    assert!(
        invalid(Policy::from_signed_yaml(&renamed, &[trusted]))
            .contains("not one of a trusted key")
    );
}

#[test]
fn a_store_that_asks_for_signatures_takes_only_signed_versions() {
    let (signing, trusted) = keys();
    let folder = folder("store");
    let store = Store::builder(Source::folder(&folder))
        .signed_by(trusted)
        .build();

    write(&folder, "payments", POLICY);
    let error = store.guard(Mode::Enforce).unwrap_err();
    assert!(matches!(error, StoreError::Invalid(_)), "{error}");
    assert!(error.to_string().contains("is not signed"), "{error}");

    write(&folder, "payments", &signing.sign(POLICY).unwrap());
    let guard = store.guard(Mode::Enforce).unwrap();

    // Someone changes the file without the key: refused, the signed
    // version stays.
    let tampered = signing.sign(POLICY).unwrap().replace("[DES]", "[RC4]");
    write(&folder, "payments", &tampered);
    let changes = store.refresh();
    assert_eq!(changes[0].kind, ChangeKind::Invalid);
    assert!(
        changes[0].message.contains("changed after it was signed"),
        "{}",
        changes[0].message
    );
    assert!(refused(&guard, CryptographicAlgorithm::Des));
    assert!(!refused(&guard, CryptographicAlgorithm::Rc4));

    write(
        &folder,
        "payments",
        &signing
            .sign(
                &POLICY
                    .replace("[DES]", "[DES, RC4]")
                    .replace("name: payments\n", "name: payments\nserial: 2\n"),
            )
            .unwrap(),
    );
    assert_eq!(store.refresh()[0].kind, ChangeKind::Applied);
    assert!(refused(&guard, CryptographicAlgorithm::Rc4));
}

fn refused(guard: &Guard, algorithm: CryptographicAlgorithm) -> bool {
    let message = RequestMessage::new(
        Version::V2_1,
        vec![RequestBatchItem::new(
            Operation::Create,
            vec![
                Ttlv::new(
                    Tag::ObjectType,
                    Value::Enumeration(ObjectType::SymmetricKey.value()),
                ),
                Ttlv::structure(
                    Tag::Attributes,
                    vec![Ttlv::new(
                        Tag::CryptographicAlgorithm,
                        Value::Enumeration(algorithm.value()),
                    )],
                ),
            ],
        )],
    );
    matches!(guard.decide(&message), Verdict::Refuse(_))
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}

/// A key OpenSSL may not know (ML-DSA, ML-KEM need 3.5): `None` then, and
/// the test says it was skipped.
fn newer_key(name: &str) -> Option<Result<TrustedKey, String>> {
    let pem = fixture(name);
    if PKey::public_key_from_pem(&pem).is_err() {
        eprintln!("skipped: this OpenSSL cannot read {name}");
        return None;
    }
    Some(TrustedKey::from_pem(&pem).map_err(|error| error.to_string()))
}

#[test]
fn signatures_made_by_the_openssl_command_line_are_accepted() {
    let text = String::from_utf8(fixture("signed-by-openssl-ed.yaml")).unwrap();
    let trusted = TrustedKey::from_pem(&fixture("ed25519.pub")).unwrap();
    let policy = Policy::from_signed_yaml(&text, &[trusted]).unwrap();
    assert_eq!(policy.serial(), 1);

    if let Some(trusted) = newer_key("ml-dsa-65.pub") {
        let text = String::from_utf8(fixture("signed-by-openssl-mldsa.yaml")).unwrap();
        Policy::from_signed_yaml(&text, &[trusted.unwrap()]).unwrap();
    }
}

#[test]
fn signatures_with_a_digest_made_by_the_openssl_command_line_are_accepted() {
    for (signed, key) in [
        ("signed-by-openssl-rsa-pss.yaml", "rsa-pss.pub"),
        ("signed-by-openssl-ecdsa.yaml", "ecdsa-p384.pub"),
    ] {
        let text = String::from_utf8(fixture(signed)).unwrap();
        let trusted = TrustedKey::from_pem(&fixture(key)).unwrap();
        Policy::from_signed_yaml(&text, &[trusted]).unwrap();
    }
    // SM2 is taken as a key; its signatures name their digest (sm3:).
    if !fips::refuses("a key of SM2") {
        TrustedKey::from_pem(&fixture("sm2.pub")).unwrap();
    }
}

#[test]
fn keys_that_do_not_verify_are_refused_when_given() {
    if let Some(result) = newer_key("ml-kem-768.pub") {
        let error = result.unwrap_err();
        assert!(error.contains("does not verify signatures"), "{error}");
    }
    if fips::refuses("a key of X25519") {
        return;
    }
    let x25519 = PKey::generate_x25519().unwrap();
    let error = TrustedKey::from_pem(&x25519.public_key_to_pem().unwrap()).unwrap_err();
    assert!(
        error.to_string().contains("does not verify signatures"),
        "{error}"
    );
}

#[test]
fn signing_keeps_crlf_and_drops_blank_lines_and_an_old_signature() {
    let (signing, trusted) = keys();
    let crlf = POLICY.replace('\n', "\r\n");
    let signed = signing.sign(&crlf).unwrap();
    assert!(
        !signed.replace("\r\n", "").contains('\n'),
        "mixed line endings"
    );
    assert!(signed.ends_with("\r\n"));
    Policy::from_signed_yaml(&signed, std::slice::from_ref(&trusted)).unwrap();
    assert_eq!(signing.sign(&signed).unwrap(), signed);

    let with_blank = format!("{}\n\n", signing.sign(POLICY).unwrap());
    let again = signing.sign(&with_blank).unwrap();
    assert_eq!(again.matches(SIGNATURE_PREFIX).count(), 1);
    assert_eq!(again, signing.sign(POLICY).unwrap());

    // Anything but base64 after the prefix is not a signature line.
    let spaced = signing.sign(POLICY).unwrap().replace('\n', " \n");
    let message = invalid(Policy::from_signed_yaml(
        &spaced,
        std::slice::from_ref(&trusted),
    ));
    assert!(message.contains("is not signed"), "{message}");
}

/// The line is written by whoever supplies the policy, and OpenSSL knows
/// digests that prove nothing today.
#[test]
fn a_weak_digest_is_not_taken_though_its_key_signed() {
    if fips::refuses("a signature with MD5") {
        return;
    }
    let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let signing = SigningKey::from_pem(&key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let trusted = [TrustedKey::from_pem(&key.public_key_to_pem().unwrap()).unwrap()];
    for (name, digest) in [
        ("md5", MessageDigest::md5()),
        ("sha1", MessageDigest::sha1()),
    ] {
        let mut signer = Signer::new(digest, &key).unwrap();
        let signature = signer.sign_oneshot_to_vec(POLICY.as_bytes()).unwrap();
        let signature = openssl::base64::encode_block(&signature);
        let signed = format!("{POLICY}{SIGNATURE_PREFIX}{name}:{signature}\n");
        let why = invalid(Policy::from_signed_yaml(&signed, &trusted));
        assert!(
            why.contains("not a digest a policy is signed with"),
            "{why}"
        );
        // Nor is it signed with one.
        signing.sign_with(POLICY, Some(name)).unwrap_err();
    }
    for name in ["sha256", "SHA512", "sha3-384", "sm3"] {
        let Ok(signed) = signing.sign_with(POLICY, Some(name)) else {
            assert_eq!(name, "sm3", "an OpenSSL may be built without it");
            continue;
        };
        Policy::from_signed_yaml(&signed, &trusted).unwrap();
    }
}

/// The policy as version `serial`, denying `deny`, signed.
fn version(signing: &SigningKey, serial: u64, deny: &str) -> String {
    let text = POLICY.replace("[DES]", deny).replace(
        "name: payments\n",
        &format!("name: payments\nserial: {serial}\n"),
    );
    signing.sign(&text).unwrap()
}

#[test]
fn an_older_signed_version_cannot_come_back() {
    let (signing, trusted) = keys();
    let folder = folder("rollback");
    write(&folder, "payments", &version(&signing, 1, "[DES]"));
    let store = Store::builder(Source::folder(&folder))
        .signed_by(trusted)
        .build();
    let guard = store.guard(Mode::Enforce).unwrap();
    write(&folder, "payments", &version(&signing, 2, "[DES, RC4]"));
    assert_eq!(store.refresh()[0].kind, ChangeKind::Applied);

    // Version 1, signed then, comes back: refused, version 2 stays.
    write(&folder, "payments", &version(&signing, 1, "[DES]"));
    let changes = store.refresh();
    assert_eq!(changes[0].kind, ChangeKind::Invalid);
    assert!(
        changes[0].message.contains("serial 1 is not above 2"),
        "{}",
        changes[0].message
    );
    assert!(refused(&guard, CryptographicAlgorithm::Rc4));
    // Another text under the same serial is refused too.
    write(&folder, "payments", &version(&signing, 2, "[DES]"));
    assert_eq!(store.refresh()[0].kind, ChangeKind::Invalid);
    write(&folder, "payments", &version(&signing, 3, "[DES]"));
    assert_eq!(store.refresh()[0].kind, ChangeKind::Applied);
    assert!(!refused(&guard, CryptographicAlgorithm::Rc4));
}

#[test]
fn the_same_policy_signed_again_is_not_a_new_version() {
    let (signing, trusted) = keys();
    let (other, other_trusted) = keys();
    let folder = folder("resigned");
    write(&folder, "payments", &signing.sign(POLICY).unwrap());
    let store = Store::builder(Source::folder(&folder))
        .signed_by(trusted)
        .signed_by(other_trusted)
        .build();
    let _guard = store.guard(Mode::Enforce).unwrap();
    // The same text signed by the other key: another file, the same policy.
    write(&folder, "payments", &other.sign(POLICY).unwrap());
    assert!(store.refresh().is_empty());
}

#[test]
fn a_tampered_signed_policy_is_not_read_the_first_time_either() {
    let (signing, trusted) = keys();
    let folder = folder("first-tampered");
    write(
        &folder,
        "payments",
        &signing.sign(POLICY).unwrap().replace("[DES]", "[RC4]"),
    );
    let store = Store::builder(Source::folder(&folder))
        .signed_by(trusted)
        .build();
    let error = store.guard(Mode::Enforce).unwrap_err();
    assert!(
        error.to_string().contains("changed after it was signed"),
        "{error}"
    );
}

#[test]
fn remembered_serials_keep_an_older_version_out_after_a_restart() {
    let (signing, trusted) = keys();
    let folder = folder("serials");
    let serials = folder.join("serials").join("kmipkit-serials.json");
    std::fs::create_dir_all(serials.parent().unwrap()).unwrap();
    let store = |trusted: &TrustedKey| {
        Store::builder(Source::folder(&folder))
            .signed_by(trusted.clone())
            .remember_serials(&serials)
            .build()
    };
    write(&folder, "payments", &version(&signing, 2, "[DES]"));
    store(&trusted).guard(Mode::Enforce).unwrap();
    let kept = std::fs::read_to_string(&serials).unwrap();
    assert!(kept.contains("\"payments\""), "{kept}");
    assert!(kept.contains("\"serial\": 2"), "{kept}");

    // The program starts again, and finds an older version signed then.
    write(&folder, "payments", &version(&signing, 1, "[DES]"));
    let error = store(&trusted).guard(Mode::Enforce).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("older than the version with serial 2"),
        "{error}"
    );
    // Another version with the same serial is refused too.
    write(&folder, "payments", &version(&signing, 2, "[DES, RC4]"));
    store(&trusted).guard(Mode::Enforce).unwrap_err();
    // The version it had, or a later one, is taken.
    write(&folder, "payments", &version(&signing, 2, "[DES]"));
    store(&trusted).guard(Mode::Enforce).unwrap();
    write(&folder, "payments", &version(&signing, 3, "[DES]"));
    let running = store(&trusted);
    running.guard(Mode::Enforce).unwrap();
    assert!(
        std::fs::read_to_string(&serials)
            .unwrap()
            .contains("\"serial\": 3")
    );

    // A file of serials that cannot be read stops the first guard.
    std::fs::write(&serials, "not json").unwrap();
    let error = store(&trusted).guard(Mode::Enforce).unwrap_err();
    assert!(
        error.to_string().contains("not a file of serials"),
        "{error}"
    );
}

#[test]
fn the_same_text_with_its_signature_taken_away_or_forged_is_invalid() {
    let (signing, trusted) = keys();
    let folder = folder("stripped");
    let signed = signing.sign(POLICY).unwrap();
    write(&folder, "payments", &signed);
    let store = Store::builder(Source::folder(&folder))
        .signed_by(trusted)
        .build();
    let _guard = store.guard(Mode::Enforce).unwrap();
    let (body, _) = signed.rsplit_once(SIGNATURE_PREFIX).unwrap();
    for tampered in [body.to_string(), format!("{body}{SIGNATURE_PREFIX}AAAA\n")] {
        write(&folder, "payments", &tampered);
        let changes = store.refresh();
        assert_eq!(changes[0].kind, ChangeKind::Invalid, "{tampered}");
    }
    // The fingerprint in force is still the signed file's.
    write(&folder, "payments", &signed);
    assert!(store.refresh().is_empty());
}

#[test]
fn a_remembered_policy_gone_at_a_restart_is_unavailable_unless_deprecated() {
    let (signing, trusted) = keys();
    let folder = folder("serials-gone");
    let serials = folder.join("serials").join("kmipkit-serials.json");
    std::fs::create_dir_all(serials.parent().unwrap()).unwrap();
    let store = || {
        Store::builder(Source::folder(&folder))
            .signed_by(trusted.clone())
            .remember_serials(&serials)
            .build()
    };
    let other = signing
        .sign(&common::policy("other", "RC4", "AES"))
        .unwrap();
    write(&folder, "other", &other);
    write(&folder, "payments", &version(&signing, 2, "[DES]"));
    store().guard(Mode::Enforce).unwrap();

    // Gone while the program was stopped: not silently dropped.
    std::fs::remove_file(folder.join("payments.yaml")).unwrap();
    let error = store().guard(Mode::Enforce).unwrap_err();
    assert!(
        matches!(&error, StoreError::Unavailable(why) if why.contains("not given: payments")),
        "{error}"
    );

    // A signed deprecation, taken, lets it go.
    let deprecated = signing
        .sign(&POLICY.replace(
            "name: payments\n",
            "name: payments\nserial: 3\ndeprecated: true\n",
        ))
        .unwrap();
    write(&folder, "payments", &deprecated);
    store().guard(Mode::Enforce).unwrap();
    std::fs::remove_file(folder.join("payments.yaml")).unwrap();
    store().guard(Mode::Enforce).unwrap();
}

#[test]
fn an_rsa_pss_key_bound_to_another_digest_is_taken() {
    // Made by `openssl genpkey -algorithm RSA-PSS -pkeyopt
    // rsa_pss_keygen_md:sha384 -pkeyopt rsa_pss_keygen_mgf1_md:sha384`.
    TrustedKey::from_pem(&fixture("rsa-pss-sha384.pub")).unwrap();
}

#[test]
fn an_encrypted_signing_key_is_refused_without_asking_for_its_password() {
    let key = PKey::generate_ed25519().unwrap();
    let pem = key
        .private_key_to_pem_pkcs8_passphrase(openssl::symm::Cipher::aes_256_cbc(), b"secret")
        .unwrap();
    let error = SigningKey::from_pem(&pem).unwrap_err();
    assert!(error.to_string().contains("encrypted"), "{error}");
}

#[test]
fn a_signed_text_over_the_limit_is_refused_before_its_signature() {
    let (_, trusted) = keys();
    let long = format!(
        "{POLICY}#{}\n{SIGNATURE_PREFIX}AAAA\n",
        "x".repeat(1024 * 1024)
    );
    let why = invalid(Policy::from_signed_yaml(&long, &[trusted]));
    assert!(why.contains("at most"), "{why}");
}

#[test]
fn a_first_read_that_fails_remembers_no_serial() {
    let (signing, trusted) = keys();
    let folder = folder("half-read");
    let serials = folder.join("serials");
    write(&folder, "a", &version(&signing, 5, "[DES]"));
    write(&folder, "b", "format: 1\nname: other\nrules: 3\n");
    let store = Store::builder(Source::folder(&folder))
        .signed_by(trusted)
        .remember_serials(&serials)
        .build();
    store.guard(Mode::Enforce).unwrap_err();
    assert!(!serials.exists());
    std::fs::remove_file(folder.join("b.yaml")).unwrap();
    store.guard(Mode::Enforce).unwrap();
    assert!(std::fs::read_to_string(&serials).unwrap().contains('5'));
}

#[test]
fn a_version_whose_serial_cannot_be_kept_is_not_put_in_force() {
    let (signing, trusted) = keys();
    let folder = folder("serials-unwritable");
    let kept = folder.join("kept");
    write(&folder, "payments", &version(&signing, 7, "[DES]"));
    let store = Store::builder(Source::folder(&folder))
        .signed_by(trusted)
        .remember_serials(kept.join("serials.json"))
        .build();
    let error = store.guard(Mode::Enforce).unwrap_err();
    assert!(error.to_string().contains("cannot be kept"), "{error}");
    std::fs::create_dir(&kept).unwrap();
    let guard = store.guard(Mode::Enforce).unwrap();

    std::fs::rename(&kept, folder.join("away")).unwrap();
    write(&folder, "payments", &version(&signing, 8, "[DES, RC4]"));
    let changes = store.refresh();
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].kind, ChangeKind::Unavailable);
    assert!(!refused(&guard, CryptographicAlgorithm::Rc4));
    assert_eq!(store.policies()[0].policy.serial(), 7);
    assert!(store.refresh().is_empty(), "reported once");

    // Tried again, though the file is the same.
    std::fs::rename(folder.join("away"), &kept).unwrap();
    assert_eq!(store.refresh()[0].kind, ChangeKind::Applied);
    assert!(refused(&guard, CryptographicAlgorithm::Rc4));
    let text = std::fs::read_to_string(kept.join("serials.json")).unwrap();
    assert!(text.contains("\"serial\": 8"), "{text}");
}

/// Two processes of one program keep their serials in one file: neither takes
/// away what the other took.
#[test]
fn stores_that_share_a_file_of_serials_keep_the_highest_of_each() {
    let (signing, trusted) = keys();
    let folder = folder("serials-shared");
    let serials = folder.join("serials.json");
    let named = |name: &str, serial: u64| {
        let text = format!("format: 1\nname: {name}\nserial: {serial}\n");
        signing.sign(&text).unwrap()
    };
    // Each reads a folder of its own, as if the source gave them different
    // versions.
    let store = |own: &str| {
        let own = folder.join(own);
        std::fs::create_dir_all(&own).unwrap();
        let store = Store::builder(Source::folder(&own))
            .signed_by(trusted.clone())
            .remember_serials(&serials)
            .build();
        (store, own)
    };
    let ((one, its), (other, others)) = (store("one"), store("other"));
    for own in [&its, &others] {
        write(own, "payments", &named("payments", 4));
        write(own, "orders", &named("orders", 1));
    }
    let _guards = [&one, &other].map(|store| store.guard(Mode::Enforce).unwrap());
    write(&its, "payments", &named("payments", 5));
    assert_eq!(one.refresh()[0].kind, ChangeKind::Applied);
    write(&others, "orders", &named("orders", 2));
    assert_eq!(other.refresh()[0].kind, ChangeKind::Applied);

    let kept = std::fs::read_to_string(&serials).unwrap();
    let kept: serde_json::Value = serde_json::from_str(&kept).unwrap();
    assert_eq!(kept["payments"]["serial"], 5, "{kept}");
    assert_eq!(kept["orders"]["serial"], 2, "{kept}");
    // After a restart, the older one is not taken.
    let (again, _) = store("other");
    let why = again.guard(Mode::Enforce).unwrap_err().to_string();
    assert!(
        why.contains("older than the version with serial 5"),
        "{why}"
    );
}

/// The highest serial of each key counts while that key is trusted: neither a
/// key that is taken away lets an older version of another in, nor one that is
/// put back an older one of its own.
#[test]
fn serials_count_for_the_keys_that_are_trusted() {
    let ((old, old_trusted), (new, new_trusted)) = (keys(), keys());
    let folder = folder("serials-of-each-key");
    let serials = folder.join("serials.json");
    let take = |trusted: &[&TrustedKey], text: &str| {
        write(&folder, "payments", text);
        let builder = Store::builder(Source::folder(&folder)).remember_serials(&serials);
        let store = trusted
            .iter()
            .fold(builder, |builder, key| builder.signed_by((*key).clone()))
            .build();
        let guard = store
            .guard(Mode::Enforce)
            .map_err(|error| error.to_string())?;
        Ok::<u64, String>(guard.policies()[0].serial())
    };
    let refused = |trusted: &[&TrustedKey], text: &str, last: &str| {
        let why = take(trusted, text).unwrap_err();
        let says = format!("older than the version with serial {last} ");
        assert!(why.contains(&says), "{why}");
    };
    let both = [&old_trusted, &new_trusted];
    assert_eq!(take(&both, &version(&new, 2, "[DES]")), Ok(2));
    assert_eq!(take(&both, &version(&old, u64::MAX, "[DES]")), Ok(u64::MAX));
    // Trusted no more, the first key says nothing of the versions of the second.
    let only = [&new_trusted];
    refused(&only, &version(&new, 1, "[DES]"), "2");
    refused(&only, &version(&new, 2, "[DES, RC4]"), "2");
    assert_eq!(take(&only, &version(&new, 2, "[DES]")), Ok(2));
    assert_eq!(take(&only, &version(&new, 3, "[DES]")), Ok(3));
    // It was not forgotten: put back, nothing goes under what was seen of it.
    refused(&both, &version(&old, 40, "[DES]"), "18446744073709551615");
    refused(&both, &version(&new, 4, "[DES]"), "18446744073709551615");
    assert_eq!(take(&both, &version(&old, u64::MAX, "[DES]")), Ok(u64::MAX));
    assert_eq!(take(&only, &version(&new, 4, "[DES]")), Ok(4));
    refused(&only, &version(&new, 3, "[DES]"), "4");
}

/// A file that a version before 1.6.0 wrote does not say the key of a serial: it
/// counts whatever the keys, also once the file is written again; and what is
/// written has, where that version looks for it, the highest.
#[test]
fn a_file_of_serials_without_keys_is_read_and_counts() {
    let ((_, old_trusted), (new, new_trusted)) = (keys(), keys());
    let folder = folder("serials-without-keys");
    let serials = folder.join("serials.json");
    let before = r#"{
  "payments": { "content": "00", "deprecated": false, "serial": 7 },
  "gone": { "content": "00", "deprecated": true, "serial": 3 },
  "older": { "content": "00", "serial": 2, "deprecated": true }
}"#;
    std::fs::write(&serials, before).unwrap();
    let take = |trusted: &TrustedKey, text: &str| {
        write(&folder, "payments", text);
        let store = Store::builder(Source::folder(&folder))
            .signed_by(trusted.clone())
            .remember_serials(&serials)
            .build();
        store.guard(Mode::Enforce).map(drop)
    };
    for serial in [6, 7] {
        let why = take(&new_trusted, &version(&new, serial, "[DES]")).unwrap_err();
        assert!(why.to_string().contains("with serial 7 "), "{why}");
    }
    assert_eq!(std::fs::read_to_string(&serials).unwrap(), before);
    take(&new_trusted, &version(&new, 8, "[DES]")).unwrap();
    let kept = || {
        let text = std::fs::read_to_string(&serials).unwrap();
        serde_json::from_str::<serde_json::Value>(&text).unwrap()
    };
    let kept = kept();
    // As that version reads it.
    assert_eq!(kept["payments"]["serial"], 8, "{kept}");
    assert_eq!(kept["payments"]["deprecated"], false);
    assert_eq!(kept["gone"]["serial"], 3);
    // And by key.
    let of_each = kept["payments"]["keys"].as_object().unwrap();
    assert_eq!(of_each.len(), 2);
    assert_eq!(of_each[""]["serial"], 7);
    assert_eq!(kept["payments"]["content"].as_str().unwrap().len(), 64);
    // Without the key of the 8, the 7 is still there.
    write(&folder, "payments", &version(&new, 8, "[DES]"));
    let error = take(&old_trusted, &version(&new, 8, "[DES]")).unwrap_err();
    assert!(
        error.to_string().contains("not one of a trusted key"),
        "{error}"
    );
}

/// The same text signed by another key is no new version, and is seen under
/// that key too.
#[test]
fn a_version_signed_again_is_seen_under_both_keys() {
    let ((old, old_trusted), (new, new_trusted)) = (keys(), keys());
    let folder = folder("serials-signed-again");
    let serials = folder.join("serials.json");
    let builder = || Store::builder(Source::folder(&folder)).remember_serials(&serials);
    write(&folder, "payments", &version(&old, 5, "[DES]"));
    let both = builder()
        .signed_by(old_trusted)
        .signed_by(new_trusted.clone())
        .build();
    let _guard = both.guard(Mode::Enforce).unwrap();
    write(&folder, "payments", &version(&new, 5, "[DES]"));
    assert_eq!(both.refresh(), []);

    write(&folder, "payments", &version(&new, 4, "[DES]"));
    let error = builder()
        .signed_by(new_trusted)
        .build()
        .guard(Mode::Enforce);
    let error = error.unwrap_err().to_string();
    assert!(
        error.contains("older than the version with serial 5"),
        "{error}"
    );
}

/// A policy that only a key that was taken away signed is not dropped for that:
/// it is given again, or another key deprecates it.
#[test]
fn a_policy_of_a_key_taken_away_is_not_dropped() {
    let ((old, old_trusted), (new, new_trusted)) = (keys(), keys());
    let folder = folder("serials-key-taken-away");
    let serials = folder.join("serials.json");
    let policies = folder.join("policies");
    std::fs::create_dir_all(&policies).unwrap();
    let guard = |trusted: &TrustedKey| {
        let builder = Store::builder(Source::folder(&policies)).remember_serials(&serials);
        let store = builder.signed_by(trusted.clone()).build();
        store
            .guard(Mode::Enforce)
            .map(drop)
            .map_err(|error| error.to_string())
    };
    write(&policies, "payments", &version(&old, 5, "[DES]"));
    guard(&old_trusted).unwrap();
    std::fs::remove_file(policies.join("payments.yaml")).unwrap();
    write(
        &policies,
        "orders",
        &new.sign("format: 1\nname: orders\n").unwrap(),
    );
    let why = guard(&new_trusted).unwrap_err();
    assert!(why.contains("not given: payments"), "{why}");
    let gone = "format: 1\nname: payments\ndeprecated: true\n";
    write(&policies, "payments", &new.sign(gone).unwrap());
    guard(&new_trusted).unwrap();
    std::fs::remove_file(policies.join("payments.yaml")).unwrap();
    guard(&new_trusted).unwrap();
}

/// What another process of the program took counts for one that runs too: it is
/// looked at before each new version is put in force.
#[test]
fn a_store_that_runs_takes_nothing_older_than_what_another_took() {
    let (signing, trusted) = keys();
    let folder = folder("serials-running");
    let serials = folder.join("serials.json");
    let store = |own: &str| {
        let own = folder.join(own);
        std::fs::create_dir_all(&own).unwrap();
        write(&own, "payments", &version(&signing, 1, "[DES]"));
        let store = Store::builder(Source::folder(&own))
            .signed_by(trusted.clone())
            .remember_serials(&serials)
            .build();
        (store, own)
    };
    let ((one, its), (other, others)) = (store("one"), store("other"));
    let guards = [&one, &other].map(|store| store.guard(Mode::Enforce).unwrap());
    write(&others, "payments", &version(&signing, 5, "[DES]"));
    assert_eq!(other.refresh()[0].kind, ChangeKind::Applied);
    let before = std::fs::read_to_string(&serials).unwrap();
    // An older one, and another of the same serial.
    for text in [version(&signing, 3, "[DES]"), version(&signing, 5, "[RC4]")] {
        write(&its, "payments", &text);
        let changes = one.refresh();
        assert_eq!(changes[0].kind, ChangeKind::Invalid, "{changes:?}");
        let why = &changes[0].message;
        assert!(
            why.contains("older than the version with serial 5"),
            "{why}"
        );
        assert_eq!(guards[0].policies()[0].serial(), 1);
        assert_eq!(std::fs::read_to_string(&serials).unwrap(), before);
    }
    write(&its, "payments", &version(&signing, 5, "[DES]"));
    assert_eq!(one.refresh()[0].kind, ChangeKind::Applied);
    write(&its, "payments", &version(&signing, 6, "[DES]"));
    assert_eq!(one.refresh()[0].kind, ChangeKind::Applied);
    assert_eq!(guards[0].policies()[0].serial(), 6);
    let kept = std::fs::read_to_string(&serials).unwrap();
    assert!(kept.contains("\"serial\": 6"), "{kept}");
}

/// The file the processes take turns with is neither emptied nor followed.
#[cfg(unix)]
#[test]
fn the_file_of_turns_is_not_followed() {
    let (signing, trusted) = keys();
    let folder = folder("serials-turns");
    let (serials, turns) = (
        folder.join("serials.json"),
        folder.join("serials.json.lock"),
    );
    let another = folder.join("another");
    std::fs::write(&another, "kept").unwrap();
    std::os::unix::fs::symlink(&another, &turns).unwrap();
    write(&folder, "payments", &version(&signing, 1, "[DES]"));
    let guard = || {
        let builder = Store::builder(Source::folder(&folder)).remember_serials(&serials);
        builder
            .signed_by(trusted.clone())
            .build()
            .guard(Mode::Enforce)
    };
    let why = guard().unwrap_err();
    assert!(matches!(why, StoreError::Unavailable(_)), "{why:?}");
    assert_eq!(std::fs::read_to_string(&another).unwrap(), "kept");
    assert!(!serials.exists());
    std::fs::remove_file(&turns).unwrap();
    std::fs::write(&turns, "kept").unwrap();
    guard().unwrap();
    assert_eq!(std::fs::read_to_string(&turns).unwrap(), "kept");
}
