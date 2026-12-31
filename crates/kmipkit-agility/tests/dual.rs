//! Two signatures with keys of two recipes (decision 0040), against the fake
//! server of the library's tests: what counts as two, and what does not.

mod common;
mod keys;

use std::sync::atomic::{AtomicBool, Ordering};

use keys::{Answers, At, Lost, active, connected, is_refused, names, over, sent, set, turns};
use kmipkit::client::{Settings, UnreadableAttributes};
use kmipkit::protocol::attributes::{
    Attribute, CryptographicParameters, Link, Name, RevocationReason,
};
use kmipkit::protocol::operations::DeleteAttributeRequest;
use kmipkit::spec::{
    CryptographicAlgorithm, DigitalSignatureAlgorithm, Enumeration as _, HashingAlgorithm,
    LinkType, MaskGenerator, Operation, PaddingMethod, RevocationReasonCode, Tag,
};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, Version};
use kmipkit_agility::{
    Guard, KeyError, KeySignature, Mode, Policy, SignWith, SignatureCheck, Source, Store,
    VerifyOptions,
};

use SignatureCheck::{Denied, Invalid, Unknown, Valid};

const DATA: &[u8] = b"a contract";

fn policy(rules: &str) -> Policy {
    Policy::from_yaml(&format!(
        "format: 1
name: dual
recipes:
  rsa:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: RSA, Cryptographic Length: 3072}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
  ed:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: Ed25519, Cryptographic Length: 256}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
  ecdsa:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}}
  ec:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: EC, Cryptographic Length: 256}}
  ml:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: ML-DSA-65}}
  dek:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: 256}}
{rules}"
    ))
    .unwrap()
}

/// The policies of `policy`, with the recipes `keep` and no other.
fn only(keep: &[&str]) -> Policy {
    let recipe = |name: &&str| {
        let algorithm = if *name == "rsa" { "RSA" } else { "Ed25519" };
        let length = if *name == "rsa" { 3072 } else { 256 };
        format!(
            "  {name}:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: {algorithm}, Cryptographic Length: {length}}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
"
        )
    };
    let recipes: String = keep.iter().map(recipe).collect();
    Policy::from_yaml(&format!("format: 1\nname: dual\nrecipes:\n{recipes}")).unwrap()
}

#[test]
fn two_versions_of_the_policies_do_not_sign_together() {
    // Each version has one of the two recipes: none of them says to sign so.
    for turn in 0..4 {
        let (_, shared, guard, _) = signed(Version::V2_1);
        guard.set_policy(only(&["rsa"]));
        let refreshed = guard.clone();
        let change = move |_: &keys::fake::Shared, at: usize| {
            if at == turn {
                refreshed.set_policy(only(&["ed"]));
            }
        };
        let mut client = over(&guard, At(shared.clone(), 0, change), Version::V2_1);
        let error = guard.sign_dual(&mut client, &both(), DATA).unwrap_err();
        assert!(error.to_string().contains("\"ed\""), "{turn}: {error}");
        assert!(!sent(&shared).contains(&Operation::Sign), "{turn}");
    }
}

#[test]
fn two_signatures_end_under_the_policies_they_began_with() {
    let mut refreshes = 0;
    for turn in turns() {
        let (_, shared, guard, _) = signed(Version::V2_1);
        let (refreshed, done) = (guard.clone(), std::sync::Arc::new(AtomicBool::new(false)));
        let now = std::sync::Arc::clone(&done);
        let change = move |_: &keys::fake::Shared, at: usize| {
            if at == turn {
                now.store(true, Ordering::Relaxed);
                refreshed.set_policy(only(&["ed"]));
            }
        };
        let mut client = over(&guard, At(shared.clone(), 0, change), Version::V2_1);
        guard.sign_dual(&mut client, &both(), DATA).unwrap();
        if !done.load(Ordering::Relaxed) {
            break;
        }
        refreshes += 1;
    }
    assert!(refreshes > 2, "{refreshes}");
}

/// Two signatures, of the keys `one` (RSA) and `other` (Ed25519).
fn signed(version: Version) -> (Client, keys::fake::Shared, Guard, [KeySignature; 2]) {
    let (mut client, shared, guard) = connected(version);
    guard.set_policy(policy(""));
    active(&mut client, &guard, "rsa", "one");
    active(&mut client, &guard, "ed", "other");
    let signatures = guard.sign_dual(&mut client, &both(), DATA).unwrap();
    shared.0.lock().unwrap().received.clear();
    (client, shared, guard, signatures)
}

fn both() -> [SignWith; 2] {
    [SignWith::new("rsa", "one"), SignWith::new("ed", "other")]
}

#[test]
fn both_signatures_are_made_and_verified() {
    for (version, refers) in keys::servers() {
        let (mut client, shared, guard, _) = signed(version);
        keys::set_refers(&shared, refers);
        let signatures = guard.sign_dual(&mut client, &both(), DATA).unwrap();
        assert_eq!(
            names(&mut client, &signatures[0].public_key),
            ["one-public"]
        );
        assert_eq!(
            names(&mut client, &signatures[1].public_key),
            ["other-public"]
        );
        let options = VerifyOptions::default();
        let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
        assert_eq!(checks.unwrap(), [Valid, Valid]);
        let checks = guard.verify_dual(&mut client, b"another", &signatures, options);
        assert!(matches!(checks, Err(KeyError::NotVerified { .. })));
    }
}

#[test]
fn one_valid_signature_is_enough_only_if_the_program_says_so() {
    let (mut client, _, guard, good) = signed(Version::V2_1);
    for wrong in [0, 1] {
        let mut signatures = good.clone();
        signatures[wrong].signature[0] ^= 1;
        let mut verify = |options| guard.verify_dual(&mut client, DATA, &signatures, options);
        assert!(matches!(
            verify(VerifyOptions::default()),
            Err(KeyError::NotVerified { message: why, .. }) if why.contains("not valid")
        ));
        let checks = verify(VerifyOptions::default().one_is_enough(true)).unwrap();
        assert_eq!((&checks[wrong], &checks[1 - wrong]), (&Invalid, &Valid));
    }
    let mut signatures = good;
    for signature in &mut signatures {
        signature.signature[0] ^= 1;
    }
    let options = VerifyOptions::default().one_is_enough(true);
    let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
    assert!(matches!(checks, Err(KeyError::NotVerified { .. })));
}

#[test]
fn the_same_key_or_signature_twice_never_counts() {
    let (mut client, shared, guard, good) = signed(Version::V2_1);
    let [one, other] = good.clone();
    let all = VerifyOptions::default()
        .one_is_enough(true)
        .accept_denied(true);
    let mut altered = one.clone();
    altered.signature[0] ^= 1;
    let mut copied = other.clone();
    copied.signature = one.signature.clone();
    for pair in [
        [one.clone(), one.clone()],
        [one.clone(), altered],
        [one.clone(), copied],
    ] {
        for options in [VerifyOptions::default(), all] {
            let checks = guard.verify_dual(&mut client, DATA, &pair, options);
            let Err(error @ KeyError::NotVerified { .. }) = checks else {
                panic!("{checks:?}")
            };
            assert!(Error::from(error).nothing_was_sent());
        }
    }
    assert_eq!(sent(&shared), []);
    // A key of the same kind may be the same one, registered twice.
    let twin = active(&mut client, &guard, "rsa", "twin");
    let public = twin.public_key.unwrap();
    let pair = [one, KeySignature::new(public, b"another".to_vec())];
    let checks = guard.verify_dual(&mut client, DATA, &pair, all);
    let Err(error @ KeyError::NotVerified { checks: None, .. }) = checks else {
        panic!("{checks:?}")
    };
    assert!(error.to_string().contains("one kind"), "{error}");
    // The attributes of both were asked for.
    let error = Error::from(error);
    assert!(matches!(error, Error::LaterRequest(_)), "{error:?}");
    assert!(!error.nothing_was_sent() && !sent(&shared).is_empty());
    assert!(!sent(&shared).contains(&Operation::SignatureVerify));
}

#[test]
fn a_key_the_policies_refuse_now_does_not_count_unless_accepted() {
    let (mut client, _, guard, signatures) = signed(Version::V2_1);
    let rules = [
        "field: Cryptographic Algorithm\n    deny: RSA",
        "field: Cryptographic Length\n    when: {Cryptographic Algorithm: RSA}\n    allow: 4096",
        "field: Cryptographic Algorithm\n    object_types: [Private Key]\n    deny: RSA",
    ];
    for rule in rules {
        // Of a policy that makes none: with its recipe it would not load.
        let text = format!(
            "format: 1\nname: later\nrules:\n  - rule: no-rsa\n    operations: [Create Key Pair]\n    {rule}\n"
        );
        guard.set_policy(Policy::from_yaml(&text).unwrap());
        // Whatever the mode: this is not a request to refuse.
        for mode in [Mode::Enforce, Mode::Off] {
            guard.set_mode(mode);
            let mut verify = |options| guard.verify_dual(&mut client, DATA, &signatures, options);
            assert!(matches!(
                verify(VerifyOptions::default()),
                Err(KeyError::NotVerified { message: why, .. }) if why.contains("no-rsa")
            ));
            let checks = verify(VerifyOptions::default().one_is_enough(true)).unwrap();
            assert!(matches!(&checks, [Denied(why), Valid] if why.contains("no-rsa")));
            let checks = verify(VerifyOptions::default().accept_denied(true)).unwrap();
            assert_eq!(checks, [Valid, Valid]);
        }
    }
    // A rule about how a key is made says nothing of its kind.
    let way = "format: 1\nname: later\nrules:\n  - rule: grouped\n    operations: [Create Key Pair]\n    field: Object Group\n    require: true\n";
    guard.set_policy(Policy::from_yaml(way).unwrap());
    let options = VerifyOptions::default();
    let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
    assert_eq!(checks.unwrap(), [Valid, Valid]);
}

#[test]
fn what_the_server_does_not_say_is_not_valid() {
    type Change = fn(&mut keys::fake::FakeServer);
    let cases: [Change; 5] = [
        |s| s.refuses = vec![Operation::SignatureVerify],
        |s| s.refuses = vec![Operation::GetAttributes],
        |s| s.hides = vec![Tag::CryptographicAlgorithm],
        |s| s.says_states = false,
        |s| s.ignores = vec![Operation::SignatureVerify],
    ];
    for (index, change) in cases.into_iter().enumerate() {
        let (mut client, shared, guard, signatures) = signed(Version::V2_1);
        change(&mut shared.0.lock().unwrap());
        for options in [
            VerifyOptions::default(),
            VerifyOptions::default()
                .one_is_enough(true)
                .accept_denied(true),
        ] {
            let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
            assert!(
                matches!(&checks, Err(KeyError::NotVerified { message: why, .. }) if why.contains("not known")),
                "{index}: {checks:?}"
            );
        }
    }
}

#[test]
fn a_compromised_key_never_counts() {
    let (mut client, _, guard, signatures) = signed(Version::V2_1);
    client
        .revoke(
            &signatures[0].public_key,
            RevocationReason::new(RevocationReasonCode::KeyCompromise),
        )
        .send()
        .unwrap();
    let options = VerifyOptions::default()
        .one_is_enough(true)
        .accept_denied(true);
    let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
    let checks = checks.unwrap();
    assert!(matches!(&checks, [Unknown(why), Valid] if why.contains("Compromised")));
    let options = VerifyOptions::default().accept_denied(true);
    let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
    assert!(matches!(checks, Err(KeyError::NotVerified { .. })));
}

/// *Revoke* is of one object, and it is with the private key that somebody
/// else signs.
#[test]
fn a_compromised_private_key_never_counts() {
    for &version in Version::ALL {
        let (mut client, _, guard, signatures) = signed(version);
        let private = guard.key(&mut client, "one").unwrap();
        let reason = RevocationReason::new(RevocationReasonCode::KeyCompromise);
        client.revoke(&private, reason).send().unwrap();
        let all = VerifyOptions::default()
            .accept_denied(true)
            .without_private_key(true);
        for options in [VerifyOptions::default(), all] {
            let error = guard.verify_dual(&mut client, DATA, &signatures, options);
            let Err(KeyError::NotVerified {
                checks: Some(checks),
                ..
            }) = error
            else {
                panic!("{error:?}")
            };
            assert!(
                matches!(&checks, [Unknown(why), Valid] if why.contains("private key is Compromised")),
                "{checks:?}"
            );
        }
    }
}

#[test]
fn a_private_key_that_is_not_known_needs_the_program_to_say_so() {
    let (mut client, shared, guard, signatures) = signed(Version::V2_1);
    let strict = VerifyOptions::default();
    let imported = strict.without_private_key(true);
    let mut verify = |options| guard.verify_dual(&mut client, DATA, &signatures, options);
    // No link to it, as one imported alone. The fake server verifies by that
    // link itself, so it is hidden and not deleted.
    shared.0.lock().unwrap().hides = vec![Tag::Link];
    assert!(matches!(
        verify(strict),
        Err(KeyError::NotVerified { message, .. }) if message.contains("not known")
    ));
    assert_eq!(verify(imported).unwrap(), [Valid, Valid]);
    // A rule of the private key alone is judged by what both have alike.
    let text = "format: 1\nname: later\nrules:\n  - rule: no-rsa\n    object_types: [Private Key]\n    field: Cryptographic Algorithm\n    deny: RSA\n";
    guard.set_policy(Policy::from_yaml(text).unwrap());
    assert!(matches!(
        verify(imported),
        Err(KeyError::NotVerified {
            checks: Some([Denied(_), Valid]),
            ..
        })
    ));
}

#[test]
fn a_rule_limited_to_some_keys_is_not_forgotten() {
    for (rule, named) in [
        (
            "object_types: [Private Key]\n    when: {Cryptographic Usage Mask: [Sign]}",
            true,
        ),
        ("when: {Cryptographic Usage Mask: [Sign]}", true),
        ("names: [one]", true),
        ("names: [\"on*\"]", false),
        ("when: {Name: [\"on*\"]}", false),
    ] {
        let (mut client, _, guard, signatures) = signed(Version::V2_1);
        if !named {
            for name in ["one", "one-public"] {
                let id = guard.key(&mut client, name).unwrap();
                let request = DeleteAttributeRequest {
                    unique_identifier: Some(id),
                    current_attribute: Some(Attribute::Name(Name::new(name))),
                    attribute_reference: None,
                };
                client.send(&request).unwrap();
            }
        }
        let text = format!(
            "format: 1\nname: later\nrules:\n  - rule: no-rsa\n    {rule}\n    field: Cryptographic Algorithm\n    deny: RSA\n"
        );
        guard.set_policy(Policy::from_yaml(&text).unwrap());
        let options = VerifyOptions::default();
        let error = guard.verify_dual(&mut client, DATA, &signatures, options);
        let Err(KeyError::NotVerified {
            checks: Some(checks),
            ..
        }) = error
        else {
            panic!("{rule}: {error:?}")
        };
        // The other key, which the rule is not about, is not touched by it.
        assert!(
            match named {
                true => matches!(&checks, [Denied(why), Valid] if why.contains("no-rsa")),
                false => matches!(&checks, [Unknown(why), Valid] if why.contains("no-rsa")),
            },
            "{rule}: {checks:?}"
        );
    }
}

#[test]
fn without_a_policy_nothing_says_that_a_key_is_allowed() {
    let (mut client, _, guard, signatures) = signed(Version::V2_1);
    let gone = "format: 1\nname: dual\ndeprecated: true\nrules:\n  - rule: x\n    field: Cryptographic Algorithm\n    deny: RSA\n";
    guard.set_policy(Policy::from_yaml(gone).unwrap());
    assert!(guard.policies().is_empty());
    let options = VerifyOptions::default();
    let error = guard.verify_dual(&mut client, DATA, &signatures, options);
    assert!(
        matches!(&error, Err(KeyError::NotVerified { message, .. }) if message.contains("no policy")),
        "{error:?}"
    );
    let options = options.accept_denied(true);
    let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
    assert_eq!(checks.unwrap(), [Valid, Valid]);
}

/// The rules of a store's floor are in force with no policy of its source.
#[test]
fn the_floor_alone_says_whether_a_key_is_allowed() {
    let (mut client, _, _, signatures) = signed(Version::V2_1);
    let folder = common::folder("dual-floor");
    common::write(&folder, "gone", "format: 1\nname: gone\ndeprecated: true\n");
    let floor = later("field: Cryptographic Algorithm\n    deny: RSA");
    let store = Store::builder(Source::folder(&folder)).floor(floor).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    assert!(guard.policies().is_empty());
    let found = checks(&guard, &mut client, &signatures, VerifyOptions::default());
    assert_eq!([is(&found[0]), is(&found[1])], [Refused, Good], "{found:?}");
}

/// An algorithm whose name says its size has no *Cryptographic Length*, and
/// a server need not say one.
#[test]
fn a_post_quantum_key_without_a_length_signs_and_counts() {
    let (_, shared, guard, _) = signed(Version::V3_0);
    // The fake server gives every key a length: that of these is not said.
    let no_length = |_, _, payload: &mut Vec<Ttlv>| {
        for field in payload {
            if let Value::Structure(read) = &mut field.value {
                let ml = Value::Enumeration(CryptographicAlgorithm::MlDsa65.value());
                if read.iter().any(|item| item.value == ml) {
                    read.retain(|item| item.tag != Tag::CryptographicLength);
                }
            }
        }
    };
    let mut client = over(&guard, Answers(shared, no_length), Version::V3_0);
    for name in ["ml", "ml-2"] {
        active(&mut client, &guard, "ml", name);
    }
    let keys = [SignWith::new("rsa", "one"), SignWith::new("ml", "ml")];
    let signatures = guard.sign_dual(&mut client, &keys, DATA).unwrap();
    let options = VerifyOptions::default();
    let found = checks(&guard, &mut client, &signatures, options);
    assert_eq!(found, [Valid, Valid]);
    // Two of them may still be one key.
    let twice = [SignWith::new("ml", "ml"), SignWith::new("ml", "ml-2")];
    let refused = guard.sign_dual(&mut client, &twice, DATA);
    assert!(is_refused(&refused, ""));
    // A rule on the length is not passed by a key that does not say it.
    guard.set_policy(later(
        "field: Cryptographic Length\n    allow: {at_least: 128}",
    ));
    let found = checks(&guard, &mut client, &signatures, options);
    assert_eq!([is(&found[0]), is(&found[1])], [Good, NotSaid], "{found:?}");
}

/// Whoever sends the signature may say how it is verified.
#[test]
fn parameters_the_policies_refuse_do_not_weaken_a_signature() {
    for operation in ["Sign", "Signature Verify"] {
        for of_the_key in [false, true] {
            let (mut client, _, guard, mut signatures) = signed(Version::V2_1);
            let weak = CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::Sha1.into()),
                ..Default::default()
            };
            if of_the_key {
                let attribute = Attribute::CryptographicParameters(weak);
                set(&mut client, &signatures[0].public_key, attribute);
            } else {
                signatures[0].cryptographic_parameters = Some(weak);
            }
            let text = format!(
                "format: 1\nname: later\nrules:\n  - rule: no-sha1\n    operations: [{operation}]\n    field: Hashing Algorithm\n    deny: SHA-1\n"
            );
            guard.set_policy(Policy::from_yaml(&text).unwrap());
            guard.set_mode(Mode::Off);
            let options = VerifyOptions::default();
            let error = guard.verify_dual(&mut client, DATA, &signatures, options);
            assert!(
                matches!(
                    &error,
                    Err(KeyError::NotVerified { checks: Some([Denied(why), Valid]), .. })
                        if why.contains("no-sha1")
                ),
                "{error:?}"
            );
            let options = options.accept_denied(true);
            let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
            assert_eq!(checks.unwrap(), [Valid, Valid]);
        }
    }
}

fn later(rule: &str) -> Policy {
    Policy::from_yaml(&format!(
        "format: 1\nname: later\nrules:\n  - rule: use\n    {rule}\n"
    ))
    .unwrap()
}

type Parameters = CryptographicParameters;

fn hash(hash: HashingAlgorithm) -> Parameters {
    Parameters {
        hashing_algorithm: Some(hash.into()),
        ..Default::default()
    }
}

fn named(algorithm: DigitalSignatureAlgorithm) -> Parameters {
    Parameters {
        digital_signature_algorithm: Some(algorithm.into()),
        ..Default::default()
    }
}

fn padded(padding: PaddingMethod) -> Parameters {
    Parameters {
        padding_method: Some(padding.into()),
        ..Default::default()
    }
}

/// What is each signature, whatever the answer is.
fn checks(
    guard: &Guard,
    client: &mut Client,
    signatures: &[KeySignature; 2],
    options: VerifyOptions,
) -> [SignatureCheck; 2] {
    match guard.verify_dual(client, DATA, signatures, options) {
        Ok(checks) => checks,
        Err(KeyError::NotVerified {
            checks: Some(checks),
            ..
        }) => checks,
        other => panic!("{other:?}"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Is {
    Good,
    Refused,
    NotSaid,
}
use Is::{Good, NotSaid, Refused};

fn is(check: &SignatureCheck) -> Is {
    match check {
        Valid => Good,
        // "use", or "floor/use" for the rule of a store's floor.
        Denied(why) if why.contains("use\"") => Refused,
        Unknown(why) if why.contains("use\"") => NotSaid,
        other => panic!("{other:?}"),
    }
}

/// A rule on how a signature is made, the parameters that came with an RSA
/// one, and what it is worth. The Ed25519 one beside it, which has no such
/// parameters, counts.
#[test]
fn a_rule_on_how_it_is_signed_is_never_passed_over() {
    use DigitalSignatureAlgorithm::{
        EcdsaWithSha256, RsassaPss, Sha1WithRsaEncryption, Sha3_256WithRsaEncryption,
        Sha256WithRsaEncryption,
    };
    use HashingAlgorithm::{Sha1, Sha256};
    use PaddingMethod::{Pkcs1V1_5, Pss};
    const NO_SHA1: &str = "field: Hashing Algorithm\n    deny: [SHA-1]";
    const SHA256: &str = "field: Hashing Algorithm\n    allow: [SHA-256]";
    let scoped = |scope: &str| format!("{scope}\n    {NO_SHA1}");
    let rule = |field: &str, effect: &str| format!("field: {field}\n    {effect}");
    let contradiction = Parameters {
        digital_signature_algorithm: Some(Sha1WithRsaEncryption.into()),
        ..hash(Sha256)
    };
    let pss = Parameters {
        padding_method: Some(Pss.into()),
        ..hash(Sha256)
    };
    let sha1_pkcs1 = Parameters {
        padding_method: Some(Pkcs1V1_5.into()),
        ..hash(Sha1)
    };
    let whole = Parameters {
        mask_generator: Some(MaskGenerator::Mgf1.into()),
        mask_generator_hashing_algorithm: Some(Sha256.into()),
        salt_length: Some(32),
        ..pss.clone()
    };
    let salt = rule("Salt Length", "allow: {at_least: 32}");
    let mask = rule("Mask Generator Hashing Algorithm", "deny: SHA-1");
    let no_pkcs1 = rule("Padding Method", "deny: PKCS1 v1.5");
    let cases = [
        // The hash is in the name of the algorithm.
        (NO_SHA1.into(), Some(named(Sha1WithRsaEncryption)), Refused),
        (SHA256.into(), Some(named(Sha1WithRsaEncryption)), Refused),
        (SHA256.into(), Some(named(Sha3_256WithRsaEncryption)), Refused),
        (NO_SHA1.into(), Some(named(Sha256WithRsaEncryption)), Good),
        (SHA256.into(), Some(named(Sha256WithRsaEncryption)), Good),
        (SHA256.into(), Some(named(EcdsaWithSha256)), Good),
        (SHA256.into(), Some(hash(Sha256)), Good),
        // Nobody says it.
        (SHA256.into(), None, NotSaid),
        (NO_SHA1.into(), None, NotSaid),
        (SHA256.into(), Some(padded(Pss)), NotSaid),
        (NO_SHA1.into(), Some(padded(Pkcs1V1_5)), NotSaid),
        (NO_SHA1.into(), Some(named(RsassaPss)), NotSaid),
        // The scope is of the key, which a request does not show.
        (scoped("object_types: [Private Key, Public Key]"), Some(hash(Sha1)), Refused),
        (scoped("object_types: [Private Key]"), Some(hash(Sha1)), Refused),
        (scoped("object_types: [Public Key]"), Some(hash(Sha1)), Refused),
        (scoped("object_types: [Symmetric Key]"), Some(hash(Sha1)), Good),
        (scoped("names: [\"on*\"]"), Some(hash(Sha1)), Refused),
        (scoped("names: [one-public]"), Some(hash(Sha1)), Refused),
        (scoped("names: [another]"), Some(hash(Sha1)), Good),
        (scoped("names: [\"on*\"]"), None, NotSaid),
        (scoped("when: {Cryptographic Algorithm: RSA}"), Some(hash(Sha1)), Refused),
        (scoped("when: {Cryptographic Algorithm: ECDSA}"), Some(hash(Sha1)), Good),
        (scoped("when: {Cryptographic Usage Mask: [Sign]}"), Some(hash(Sha1)), Refused),
        (scoped("operations: [Encrypt]"), Some(hash(Sha1)), Good),
        // A scope in the parameters that nobody says.
        (scoped("when: {Padding Method: PSS}"), Some(hash(Sha1)), NotSaid),
        (scoped("when: {Padding Method: PSS}"), Some(hash(Sha256)), Good),
        (scoped("when: {Padding Method: PKCS1 v1.5}"), Some(named(Sha1WithRsaEncryption)), Refused),
        // Two that contradict each other: both are looked at.
        (NO_SHA1.into(), Some(contradiction.clone()), Refused),
        (SHA256.into(), Some(contradiction), Refused),
        // The other fields.
        (no_pkcs1.clone(), Some(named(Sha256WithRsaEncryption)), Refused),
        (no_pkcs1.clone(), Some(named(RsassaPss)), Good),
        (no_pkcs1.clone(), Some(hash(Sha256)), NotSaid),
        (no_pkcs1, None, NotSaid),
        (rule("Digital Signature Algorithm", "deny: SHA-1 with RSA Encryption"), Some(hash(Sha1)), NotSaid),
        (rule("Digital Signature Algorithm", "deny: SHA-1 with RSA Encryption"), Some(sha1_pkcs1.clone()), Refused),
        (rule("Digital Signature Algorithm", "deny: SHA-256 with RSA Encryption"), Some(sha1_pkcs1), Good),
        (rule("Digital Signature Algorithm", "deny: RSASSA-PSS"), Some(padded(Pss)), Refused),
        (salt.clone(), Some(pss.clone()), NotSaid),
        (salt.clone(), Some(hash(Sha256)), NotSaid),
        (salt.clone(), Some(padded(Pkcs1V1_5)), Good),
        (salt, Some(whole.clone()), Good),
        // KMIP: SHA-1 and MGF1 if they are not said.
        (mask.clone(), Some(pss.clone()), Refused),
        (mask.clone(), Some(padded(Pkcs1V1_5)), Good),
        (mask, Some(whole), Good),
        (rule("Mask Generator", "allow: MGF1"), Some(pss), Good),
        // The key itself, in an operation that uses it.
        (
            "operations: [Sign]\n    field: Cryptographic Length\n    allow: {at_least: 4096}\n    when: {Cryptographic Algorithm: RSA}".into(),
            None,
            Refused,
        ),
        // Not of a signature.
        (rule("Block Cipher Mode", "deny: ECB"), None, Good),
        (rule("Cryptographic Usage Mask", "allow: Encrypt"), None, Good),
    ];
    for (rule, parameters, expected) in cases {
        let rule: String = rule;
        // With the signature, or as the key's own when it has none.
        for of_the_key in [false, true] {
            let (mut client, _, guard, mut signatures) = signed(Version::V2_1);
            match (&parameters, of_the_key) {
                (Some(parameters), true) => {
                    let own = Attribute::CryptographicParameters(parameters.clone());
                    for id in [
                        &signatures[0].public_key,
                        &guard.key(&mut client, "one").unwrap(),
                    ] {
                        set(&mut client, id, own.clone());
                    }
                }
                (parameters, _) => signatures[0].cryptographic_parameters = (*parameters).clone(),
            }
            guard.set_policy(later(&rule));
            guard.set_mode(Mode::Off);
            let options = VerifyOptions::default();
            let found = checks(&guard, &mut client, &signatures, options);
            let what = format!("{rule}\n{parameters:?}, of the key: {of_the_key}: {found:?}");
            assert_eq!([is(&found[0]), is(&found[1])], [expected, Good], "{what}");
            let accepted = checks(
                &guard,
                &mut client,
                &signatures,
                options.accept_denied(true),
            );
            assert_eq!(accepted, [Valid, Valid], "{what}");
        }
    }
}

#[test]
fn what_is_not_read_of_a_key_is_not_known_to_pass_the_rule() {
    let no_sha1 = "field: Hashing Algorithm\n    deny: SHA-1";
    // Its own parameters, and nothing else says the hash.
    let (mut client, _, guard, signatures) = signed(Version::V2_1);
    let own = Attribute::CryptographicParameters(hash(HashingAlgorithm::Sha1));
    set(&mut client, &signatures[0].public_key, own);
    guard.set_policy(later(no_sha1));
    let options = VerifyOptions::default();
    let found = checks(&guard, &mut client, &signatures, options);
    assert_eq!([is(&found[0]), is(&found[1])], [Refused, Good]);
    // The private key is not known, and the rule is about what only it says.
    let (mut client, shared, guard, mut signatures) = signed(Version::V2_1);
    signatures[0].cryptographic_parameters = Some(hash(HashingAlgorithm::Sha1));
    shared.0.lock().unwrap().hides = vec![Tag::Link];
    let options = options.without_private_key(true);
    for scope in [
        "names: [one]",
        "when: {Cryptographic Usage Mask: [Sign]}",
        "when: {Object Group: contracts}",
    ] {
        guard.set_policy(later(&format!("{scope}\n    {no_sha1}")));
        let found = checks(&guard, &mut client, &signatures, options);
        assert_eq!([is(&found[0]), is(&found[1])], [NotSaid, Good], "{scope}");
    }
    // A rule that would not refuse it, whatever the rest is.
    for rule in [
        "names: [one]\n    field: Hashing Algorithm\n    deny: MD5",
        "names: [one]\n    field: Cryptographic Algorithm\n    deny: DES",
        "field: Recommended Curve\n    deny: P-192",
    ] {
        guard.set_policy(later(rule));
        let found = checks(&guard, &mut client, &signatures, options);
        assert_eq!(found[0], Valid, "{rule}");
    }
    // Its own parameters, that cannot be read: there may be a hash in them.
    let (_, shared, guard, signatures) = signed(Version::V2_1);
    guard.set_policy(later(no_sha1));
    let unreadable = |_, _, payload: &mut Vec<Ttlv>| {
        for field in payload {
            if let (true, Value::Structure(read)) = (field.tag == Tag::Attributes, &mut field.value)
            {
                let wrong = Ttlv::new(Tag::HashingAlgorithm, Value::Boolean(true));
                read.push(Ttlv::structure(Tag::CryptographicParameters, vec![wrong]));
            }
        }
    };
    let mut client = over(&guard, Answers(shared, unreadable), Version::V2_1);
    client.set_settings(Settings::new().unreadable_attributes(UnreadableAttributes::Keep));
    let found = checks(&guard, &mut client, &signatures, VerifyOptions::default());
    assert_eq!([is(&found[0]), is(&found[1])], [NotSaid, NotSaid]);
    // A key that lost its names.
    let (mut client, _, guard, mut signatures) = signed(Version::V2_1);
    signatures[0].cryptographic_parameters = Some(hash(HashingAlgorithm::Sha1));
    for name in ["one", "one-public"] {
        let id = guard.key(&mut client, name).unwrap();
        let request = DeleteAttributeRequest {
            unique_identifier: Some(id),
            current_attribute: Some(Attribute::Name(Name::new(name))),
            attribute_reference: None,
        };
        client.send(&request).unwrap();
    }
    guard.set_policy(later(&format!("names: [one]\n    {no_sha1}")));
    let found = checks(&guard, &mut client, &signatures, VerifyOptions::default());
    assert!(
        matches!(&found, [Unknown(why), Valid] if why.contains("no name now")),
        "{found:?}"
    );
}

/// A rule on the hash is not about an algorithm that has none of its own,
/// unless somebody writes one; a *Hash-ML-DSA* has it in its name.
#[test]
fn an_algorithm_without_a_separate_hash_is_not_refused_for_it() {
    use CryptographicAlgorithm as A;
    let only_sha256 = "field: Hashing Algorithm\n    allow: SHA-256";
    let hedged = "field: Deterministic\n    allow: true";
    let no_name = "field: Digital Signature Algorithm\n    deny: SHA-1 with RSA Encryption";
    for (algorithm, rule, parameters, expected) in [
        (A::Ed25519, only_sha256, None, Good),
        (A::Ed448, only_sha256, None, Good),
        (A::MlDsa65, only_sha256, None, Good),
        (A::SlhDsaSha2_128s, only_sha256, None, Good),
        (A::MlDsa65, no_name, None, Good),
        (
            A::MlDsa65,
            "field: Padding Method\n    deny: PKCS1 v1.5",
            None,
            Good,
        ),
        (A::MlDsa65, "field: Salt Length\n    deny: 0", None, Good),
        (
            A::MlDsa65,
            only_sha256,
            Some(hash(HashingAlgorithm::Sha512)),
            Refused,
        ),
        (
            A::Ed25519,
            only_sha256,
            Some(hash(HashingAlgorithm::Sha1)),
            Refused,
        ),
        (A::HashMlDsa65WithSha512, only_sha256, None, Refused),
        (A::HashSlhDsaSha2_128sWithSha256, only_sha256, None, Good),
        (
            A::HashSlhDsaShake128sWithShake128,
            only_sha256,
            None,
            NotSaid,
        ),
        (A::MlDsa65, hedged, None, Refused),
        (A::Ed25519, hedged, None, Good),
        (A::Ecdsa, only_sha256, None, NotSaid),
        (
            A::Ecdsa,
            "field: Padding Method\n    deny: PKCS1 v1.5",
            None,
            Good,
        ),
        (
            A::Ecdsa,
            "operations: [Sign]\n    field: Recommended Curve\n    deny: P-192",
            None,
            NotSaid,
        ),
        (A::Ecdsa, "field: Salt Length\n    deny: 0", None, Good),
    ] {
        let (mut client, _, guard, mut signatures) = signed(Version::V3_0);
        for id in [
            &guard.key(&mut client, "other").unwrap(),
            &signatures[1].public_key,
        ] {
            set(
                &mut client,
                id,
                Attribute::CryptographicAlgorithm(algorithm.into()),
            );
        }
        signatures[1].cryptographic_parameters = parameters;
        guard.set_policy(later(rule));
        let found = checks(&guard, &mut client, &signatures, VerifyOptions::default());
        assert_eq!(is(&found[1]), expected, "{algorithm:?}, {rule}: {found:?}");
    }
}

/// Nor does it give a signature its own *Verify* would not take.
#[test]
fn it_does_not_sign_what_would_not_count() {
    for (rule, parameters, expected) in [
        (
            "when: {Cryptographic Algorithm: RSA}\n    deny: SHA-1",
            Some(hash(HashingAlgorithm::Sha1)),
            Refused,
        ),
        (
            "names: [one]\n    deny: SHA-1",
            Some(named(DigitalSignatureAlgorithm::Sha1WithRsaEncryption)),
            Refused,
        ),
        ("allow: SHA-256", None, NotSaid),
        ("allow: SHA-256", Some(hash(HashingAlgorithm::Sha256)), Good),
    ] {
        let (mut client, shared, guard, _) = signed(Version::V2_1);
        let rule = format!("rules:\n  - rule: use\n    field: Hashing Algorithm\n    {rule}\n");
        guard.set_policy(policy(&rule));
        let mut keys = both();
        keys[0].cryptographic_parameters = parameters;
        let signed = guard.sign_dual(&mut client, &keys, DATA);
        if expected == Good {
            let options = VerifyOptions::default();
            let found = guard.verify_dual(&mut client, DATA, &signed.unwrap(), options);
            assert_eq!(found.unwrap(), [Valid, Valid]);
            continue;
        }
        assert!(is_refused(&signed, "\"use\""), "{signed:?}");
        assert!(!sent(&shared).contains(&Operation::Sign));
        for mode in [Mode::Warn, Mode::Off] {
            guard.set_mode(mode);
            guard.sign_dual(&mut client, &keys, DATA).unwrap();
        }
    }
}

#[test]
fn two_keys_that_may_be_one_do_not_sign() {
    let (mut client, shared, guard, _) = signed(Version::V2_1);
    for recipe in ["ecdsa", "ec"] {
        active(&mut client, &guard, recipe, recipe);
    }
    active(&mut client, &guard, "dek", "dek");
    let mut sign = |one: (&str, &str), other: (&str, &str)| {
        let keys = [one, other].map(|(recipe, name)| SignWith::new(recipe, name));
        guard.sign_dual(&mut client, &keys, DATA)
    };
    let ed = ("ed", "other");
    for other in [ed, ("ec", "ec"), ("dek", "dek")] {
        let refused = sign(ed, other);
        assert!(is_refused(&refused, ""));
    }
    let refused = sign(("ecdsa", "ecdsa"), ("ec", "ec"));
    assert!(is_refused(&refused, ""));
    assert!(matches!(
        sign(ed, ("rsa", "ec")),
        Err(KeyError::NotAsRecipe(_))
    ));
    assert!(matches!(sign(ed, ("rsa", "x")), Err(KeyError::NotFound(_))));
    assert!(!sent(&shared).contains(&Operation::Sign));
    sign(ed, ("ecdsa", "ecdsa")).unwrap();
}

#[test]
fn one_signature_alone_is_not_given() {
    let (mut client, shared, guard, _) = signed(Version::V2_1);
    shared.0.lock().unwrap().ignores = vec![Operation::Sign];
    let signed = guard.sign_dual(&mut client, &both(), DATA);
    assert!(matches!(signed, Err(KeyError::NotKnown(_))));
    shared.0.lock().unwrap().ignores.clear();
    shared.0.lock().unwrap().hides = vec![Tag::Link];
    let signed = guard.sign_dual(&mut client, &both(), DATA);
    assert!(matches!(signed, Err(KeyError::NotKnown(_))));
    shared.0.lock().unwrap().hides.clear();
    let ed = guard.key(&mut client, "other").unwrap();
    let other = Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Ed448.into());
    set(&mut client, &ed, other);
    let signed = guard.sign_dual(&mut client, &both(), DATA);
    assert!(matches!(signed, Err(KeyError::NotAsRecipe(_))));
}

#[test]
fn a_lost_connection_is_an_error_and_not_a_check() {
    for at in 0..6 {
        let (_, shared, guard, signatures) = signed(Version::V2_1);
        let lost = Lost {
            shared: shared.clone(),
            at,
            done: true,
        };
        let mut client = over(&guard, lost, Version::V2_1);
        let options = VerifyOptions::default().one_is_enough(true);
        let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
        assert!(matches!(checks, Err(KeyError::Client(error)) if error.is_connection_failure()));
    }
    for at in turns() {
        let (_, shared, guard, _) = signed(Version::V2_1);
        let lost = Lost {
            shared,
            at,
            done: true,
        };
        match guard.sign_dual(&mut over(&guard, lost, Version::V2_1), &both(), DATA) {
            Err(KeyError::Client(error)) => assert!(error.is_connection_failure()),
            Ok(_) => break,
            other => panic!("{other:?}"),
        }
    }
}

/// The parameters leave something out that the key's own say: the server may
/// take it from there, or not.
#[test]
fn what_the_parameters_leave_out_and_the_key_says_is_looked_at() {
    let (mut client, _, guard, mut signatures) = signed(Version::V2_1);
    signatures[0].cryptographic_parameters = Some(padded(PaddingMethod::Pkcs1V1_5));
    let rule =
        "operations: [Sign, Signature Verify]\n    field: Hashing Algorithm\n    allow: [SHA-256]";
    guard.set_policy(later(rule));
    for (own, expected) in [
        (HashingAlgorithm::Sha1, Refused),
        (HashingAlgorithm::Sha256, NotSaid),
    ] {
        let own = Attribute::CryptographicParameters(hash(own));
        set(&mut client, &signatures[0].public_key, own);
        let checks = checks(&guard, &mut client, &signatures, VerifyOptions::default());
        assert_eq!(is(&checks[0]), expected, "{:?}", checks[0]);
    }
}

/// *EC* is what some servers call the algorithm of an ECDSA key.
#[test]
fn a_signature_of_an_ec_key_is_an_ecdsa_one() {
    let (mut client, _, guard) = connected(Version::V2_1);
    guard.set_policy(policy(""));
    active(&mut client, &guard, "ec", "one");
    active(&mut client, &guard, "rsa", "other");
    let keys = [SignWith::new("ec", "one"), SignWith::new("rsa", "other")];
    let mut signatures = guard.sign_dual(&mut client, &keys, DATA).unwrap();
    signatures[1].cryptographic_parameters =
        Some(named(DigitalSignatureAlgorithm::Sha256WithRsaEncryption));
    guard.set_policy(later(
        "field: Digital Signature Algorithm\n    allow: [ECDSA with SHA256, SHA-256 with RSA Encryption]",
    ));
    for padding_method in [None, Some(PaddingMethod::None.into())] {
        for (of, expected) in [
            (HashingAlgorithm::Sha256, Good),
            (HashingAlgorithm::Sha1, Refused),
        ] {
            signatures[0].cryptographic_parameters = Some(Parameters {
                padding_method,
                ..hash(of)
            });
            let checks = checks(&guard, &mut client, &signatures, VerifyOptions::default());
            assert_eq!(is(&checks[0]), expected, "{:?}", checks[0]);
        }
    }
}

#[test]
fn the_private_key_of_a_signature_has_to_be_one_and_of_it() {
    let (mut client, _, guard, signatures) = signed(Version::V2_1);
    let private = guard.key(&mut client, "other").unwrap();
    // A public key that says it is its own private key; and one that names
    // that of another pair.
    for to in [&signatures[0].public_key, &private] {
        let link = Attribute::Link(Link {
            link_type: LinkType::PrivateKeyLink.into(),
            linked_object: to.clone(),
        });
        set(&mut client, &signatures[0].public_key, link);
        let options = VerifyOptions::default();
        let error = guard.verify_dual(&mut client, DATA, &signatures, options);
        let Err(KeyError::NotVerified { message, .. }) = error else {
            panic!("{error:?}")
        };
        assert!(message.contains("is not a private key whose"), "{message}");
    }
}

#[test]
fn a_signature_is_not_verified_by_a_name() {
    let (mut client, shared, guard, [one, other]) = signed(Version::V3_0);
    let name = kmipkit::protocol::Identifier::Name("one-public".into());
    let named = KeySignature::new(name, one.signature);
    let options = VerifyOptions::default();
    let error = guard.verify_dual(&mut client, DATA, &[named, other], options);
    assert!(matches!(error, Err(KeyError::Client(_))), "{error:?}");
    assert!(sent(&shared).is_empty());
}

/// A link may say a name that no object has, or that several have.
#[test]
fn a_public_key_by_a_name_that_is_not_of_one_object_signs_nothing() {
    let (mut client, shared, guard, _) = signed(Version::V3_0);
    let private = guard.key(&mut client, "one").unwrap();
    let other = guard.key(&mut client, "other").unwrap();
    shared.0.lock().unwrap().repeats_names = true;
    for name in ["other-public", "nobody"] {
        let link = Attribute::PublicKeyLink(kmipkit::protocol::Identifier::Name(name.into()));
        set(&mut client, &private, link);
        if name == "other-public" {
            let twice = Attribute::Name(Name::new(name));
            set(&mut client, &other, twice);
        }
        shared.0.lock().unwrap().received.clear();
        let error = guard.sign_dual(&mut client, &both(), DATA).unwrap_err();
        let KeyError::NotKnown(why) = &error else {
            panic!("{error:?}")
        };
        assert!(why.contains("does not say the public key"), "{why}");
        assert!(!sent(&shared).contains(&Operation::Sign));
    }
}

#[test]
fn the_parameters_given_are_those_sent() {
    let (mut client, shared, guard, _) = signed(Version::V2_1);
    let [rsa, ed] = both();
    let rsa = rsa.parameters(hash(HashingAlgorithm::Sha512));
    let made = guard.sign_dual(&mut client, &[rsa, ed], DATA).unwrap();
    let wanted = Some(hash(HashingAlgorithm::Sha512));
    assert_eq!(made[0].cryptographic_parameters, wanted);
    let sent_with = |operation: Operation| {
        let server = shared.0.lock().unwrap();
        let items = server.received.iter().flat_map(|m| &m.batch_items);
        items
            .filter(|item| item.operation == operation)
            .map(|item| {
                let sha512 = HashingAlgorithm::Sha512.value();
                item.payload.iter().any(|field| {
                    field.tag == Tag::CryptographicParameters
                        && matches!(&field.value, Value::Structure(inside)
                            if inside.iter().any(|one| one.value == Value::Enumeration(sha512)))
                })
            })
            .filter(|with| *with)
            .count()
    };
    assert!(sent_with(Operation::Sign) >= 1);

    // A signature kept as its parts, with what it was made with.
    let kept = made.clone().map(|one| {
        let again = KeySignature::new(one.public_key.clone(), one.signature.clone());
        match one.cryptographic_parameters {
            Some(parameters) => again.parameters(parameters),
            None => again,
        }
    });
    assert_eq!(kept, made);
    let before = sent_with(Operation::SignatureVerify);
    let options = VerifyOptions::default();
    let checks = guard.verify_dual(&mut client, DATA, &kept, options);
    assert_eq!(checks.unwrap(), [Valid, Valid]);
    assert!(sent_with(Operation::SignatureVerify) > before);
}

/// A rule that requires a field the algorithm uses is asked of the real key, its
/// type and its names; and one that the algorithm has no use for is not.
#[test]
fn what_a_rule_requires_of_a_signature_has_to_be_said() {
    let sha256 = || Some(hash(HashingAlgorithm::Sha256));
    for (rule, own, parameters, expected) in [
        ("object_types: [Private Key]", None, None, Refused),
        ("object_types: [Private Key]", None, sha256(), Good),
        ("names: [one]", None, None, Refused),
        ("when: {Cryptographic Algorithm: RSA}", None, None, Refused),
        ("when: {Cryptographic Algorithm: RSA}", sha256(), None, Good),
        // The server may take it from the key's own, or not.
        (
            "when: {Cryptographic Algorithm: RSA}",
            sha256(),
            Some(padded(PaddingMethod::Pkcs1V1_5)),
            NotSaid,
        ),
        // Of another field of the request, which the check does not have.
        ("field: Data", None, None, Good),
    ] {
        let (mut client, shared, guard, mut signatures) = signed(Version::V2_1);
        if let Some(own) = own {
            let private = guard.key(&mut client, "one").unwrap();
            for id in [&private, &signatures[0].public_key] {
                let own = Attribute::CryptographicParameters(own.clone());
                set(&mut client, id, own);
            }
        }
        let field = match rule.contains("field:") {
            true => "",
            false => "\n    field: Hashing Algorithm",
        };
        let rule = format!(
            "rules:\n  - rule: use\n    operations: [Sign, Signature Verify]\n    {rule}{field}\n    require: true\n"
        );
        guard.set_policy(policy(&rule));
        signatures[0].cryptographic_parameters = parameters.clone();
        let options = VerifyOptions::default();
        let found = checks(&guard, &mut client, &signatures, options);
        // Ed25519 has no hash apart.
        assert_eq!([is(&found[0]), is(&found[1])], [expected, Good], "{rule}");
        let mut keys = both();
        keys[0].cryptographic_parameters = parameters;
        shared.0.lock().unwrap().received.clear();
        let signed = guard.sign_dual(&mut client, &keys, DATA);
        if expected == Good {
            signed.unwrap();
            continue;
        }
        assert!(is_refused(&signed, "\"use\""), "{signed:?}");
        assert!(!sent(&shared).contains(&Operation::Sign));
    }
}

/// The fields of KMIP 3.0 that an algorithm uses, and RSA does not.
#[test]
fn what_a_rule_requires_of_a_signature_may_be_of_kmip_3_0() {
    let (mut client, _, guard, mut signatures) = signed(Version::V3_0);
    guard.set_policy(policy(
        "rules:\n  - rule: use\n    operations: [Sign]\n    object_types: [Private Key]\n    field: Context String\n    require: true\n",
    ));
    let options = VerifyOptions::default();
    let found = checks(&guard, &mut client, &signatures, options);
    assert_eq!([is(&found[0]), is(&found[1])], [Good, Refused]);
    let signed = guard.sign_dual(&mut client, &both(), DATA);
    assert!(is_refused(&signed, "\"use\""), "{signed:?}");
    let said = CryptographicParameters::new().context_string(b"payments".to_vec());
    signatures[1].cryptographic_parameters = Some(said);
    let found = checks(&guard, &mut client, &signatures, options);
    assert_eq!([is(&found[0]), is(&found[1])], [Good, Good]);
}

/// The recipe does not say the length, and a rule does: a key the rules would not
/// let be made now signs nothing that would count.
#[test]
fn a_key_the_rules_refuse_now_does_not_sign() {
    let (mut client, shared, guard, signatures) = signed(Version::V2_1);
    let text = "format: 1
name: dual
recipes:
  rsa:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA}
  ed:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: Ed25519}
rules:
  - rule: use
    operations: [Create Key Pair, Register]
    when: {Cryptographic Algorithm: RSA}
    field: Cryptographic Length
    allow: {at_least: 4096}
";
    guard.set_policy(Policy::from_yaml(text).unwrap());
    let options = VerifyOptions::default();
    let found = checks(&guard, &mut client, &signatures, options);
    assert_eq!([is(&found[0]), is(&found[1])], [Refused, Good]);
    let signed = guard.sign_dual(&mut client, &both(), DATA);
    assert!(is_refused(&signed, "\"use\""), "{signed:?}");
    assert!(!sent(&shared).contains(&Operation::Sign));
    // It is not known: nor then.
    shared.0.lock().unwrap().hides = vec![Tag::CryptographicLength];
    let signed = guard.sign_dual(&mut client, &both(), DATA);
    assert!(is_refused(&signed, "\"use\""), "{signed:?}");
    shared.0.lock().unwrap().hides.clear();
    guard.set_policy(Policy::from_yaml(&text.replace("4096", "3072")).unwrap());
    guard.sign_dual(&mut client, &both(), DATA).unwrap();
}

/// The parameters of the private key are those it signed with, if the signature
/// says none: those of the public key do not hide them.
#[test]
fn the_parameters_of_both_keys_are_looked_at() {
    use HashingAlgorithm::{Sha1, Sha256};
    for (of_public, of_private, garbled, expected) in [
        (Some(Sha256), Some(Sha1), false, Refused),
        (Some(Sha1), Some(Sha256), false, Refused),
        (None, Some(Sha1), false, Refused),
        (Some(Sha256), Some(Sha256), false, Good),
        (Some(Sha256), None, false, Good),
        (Some(Sha256), Some(Sha256), true, NotSaid),
    ] {
        let (mut client, shared, guard, signatures) = signed(Version::V2_1);
        let private = guard.key(&mut client, "one").unwrap();
        for (id, says) in [
            (&signatures[0].public_key, of_public),
            (&private, of_private),
        ] {
            if let Some(says) = says {
                set(
                    &mut client,
                    id,
                    Attribute::CryptographicParameters(hash(says)),
                );
            }
        }
        // Those of the private key come in a way that cannot be read.
        let garble = move |_, _, payload: &mut Vec<Ttlv>| {
            let is_private = |item: &Ttlv| {
                let private = Value::Enumeration(kmipkit::spec::ObjectType::PrivateKey.value());
                item.tag == Tag::ObjectType && item.value == private
            };
            for field in payload {
                if let Value::Structure(items) = &mut field.value
                    && garbled
                    && items.iter().any(is_private)
                {
                    for item in items {
                        if item.tag == Tag::CryptographicParameters {
                            let wrong = Ttlv::new(Tag::HashingAlgorithm, Value::Boolean(true));
                            item.value = Value::Structure(vec![wrong]);
                        }
                    }
                }
            }
        };
        let mut client = over(&guard, Answers(shared, garble), Version::V2_1);
        client.set_settings(Settings::new().unreadable_attributes(UnreadableAttributes::Keep));
        let rule = "operations: [Sign]\n    when: {Cryptographic Algorithm: RSA}\n    field: Hashing Algorithm\n    deny: SHA-1";
        guard.set_policy(later(rule));
        let options = VerifyOptions::default();
        let found = checks(&guard, &mut client, &signatures, options);
        let case = (of_public, of_private, garbled);
        assert_eq!(is(&found[0]), expected, "{case:?}: {:?}", found[0]);
    }
}
