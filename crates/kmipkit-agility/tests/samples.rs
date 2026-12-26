//! The sample policies of `docs/agility/samples`: each is read, and what its
//! comments say it refuses, reports, fills in and lets pass is put to a
//! guard. Every rule of every sample is proved by at least one request, and
//! the key of every recipe passes its policy. The same for the policies for
//! standards, `docs/agility/packs`, whose rules also say their source.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use kmipkit::Version;
use kmipkit::client::Verdict;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::spec::{self, Enumeration, Operation, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit_agility::{Finding, FindingKind, Guard, Makes, Mode, Policy, PolicyTag};

fn samples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/agility/samples")
}

fn packs() -> PathBuf {
    samples().join("../packs")
}

/// The field `name` with `value`, both written as a policy writes them.
fn f(name: &str, value: &str) -> Ttlv {
    let tag = Tag::from_name(name).unwrap_or_else(|| panic!("no field {name:?}"));
    if spec::holds_mask(tag) {
        let bits = value.split(", ").fold(0, |bits, bit| {
            let known = (0..32).map(|shift| 1u32 << shift);
            let found = known
                .into_iter()
                .find(|known| spec::value_name(tag, *known) == Some(bit));
            bits | found.unwrap_or_else(|| panic!("no bit {bit:?} in {name}"))
        });
        return Ttlv::new(tag, Value::Integer(bits as i32));
    }
    let numbers = (0..=0x1000).chain(Tag::ENTRIES.iter().map(|entry| entry.value));
    let value = if let Some(number) = { numbers }
        .into_iter()
        .find(|number| spec::value_name(tag, *number) == Some(value))
    {
        Value::Enumeration(number)
    } else if let Ok(flag) = value.parse::<bool>() {
        Value::Boolean(flag)
    } else if let Ok(number) = value.parse::<i32>() {
        Value::Integer(number)
    } else {
        Value::TextString(value.into())
    };
    Ttlv::new(tag, value)
}

/// The structure `name` with `fields` inside.
fn s(name: &str, fields: Vec<Ttlv>) -> Ttlv {
    Ttlv::structure(Tag::from_name(name).unwrap(), fields)
}

/// A *Name* as `version` writes it: a structure up to KMIP 2.1, a text in
/// 3.0.
fn name_in(version: Version, text: &str) -> Ttlv {
    if version == Version::V3_0 {
        return Ttlv::new(Tag::Name, Value::TextString(text.into()));
    }
    s(
        "Name",
        vec![
            f("Name Value", text),
            f("Name Type", "Uninterpreted Text String"),
        ],
    )
}

/// A *Name* of KMIP 2.1.
fn named(text: &str) -> Ttlv {
    name_in(Version::V2_1, text)
}

/// What a sample says of a request.
enum Says {
    /// Refused, by this rule.
    Refuses(&'static str),
    /// Sent as written, and reported by this rule.
    Reports(&'static str),
    /// Sent with a field this rule added.
    Fills(&'static str),
    /// Sent as written, and nothing reported.
    Passes,
}
use Says::{Fills, Passes, Refuses, Reports};

type Case = (Says, Version, &'static str, Vec<Ttlv>);

/// A request of `operation` in KMIP 2.1.
fn on(says: Says, operation: &'static str, payload: Vec<Ttlv>) -> Case {
    (says, Version::V2_1, operation, payload)
}

/// A *Create* of a symmetric key with these attributes.
fn create(says: Says, attributes: Vec<Ttlv>) -> Case {
    register(says, "Create", "Symmetric Key", attributes)
}

/// A request that makes or stores an object of a type, with attributes.
fn register(says: Says, operation: &'static str, object_type: &str, attributes: Vec<Ttlv>) -> Case {
    let payload = vec![f("Object Type", object_type), s("Attributes", attributes)];
    on(says, operation, payload)
}

/// A *Create Key Pair*: the attributes of both keys, of the private key
/// and of the public key.
fn pair(says: Says, common: Vec<Ttlv>, private: Vec<Ttlv>, public: Vec<Ttlv>) -> Case {
    let payload = vec![
        s("Common Attributes", common),
        s("Private Key Attributes", private),
        s("Public Key Attributes", public),
    ];
    on(says, "Create Key Pair", payload)
}

/// A request that uses the key `key-1` with these *Cryptographic
/// Parameters*; with none, the request has no parameters at all.
fn using(says: Says, operation: &'static str, parameters: Vec<Ttlv>) -> Case {
    let mut payload = vec![f("Unique Identifier", "key-1")];
    if !parameters.is_empty() {
        payload.push(s("Cryptographic Parameters", parameters));
    }
    on(says, operation, payload)
}

/// The same request over KMIP 3.0.
fn in_3_0(case: Case) -> Case {
    (case.0, Version::V3_0, case.2, case.3)
}

/// AES, of `length` bits, to encrypt and decrypt, named `name`.
fn aes(length: &str, name: &str) -> Vec<Ttlv> {
    vec![
        f("Cryptographic Algorithm", "AES"),
        f("Cryptographic Length", length),
        f("Cryptographic Usage Mask", "Encrypt, Decrypt"),
        named(name),
    ]
}

/// `attributes` and one more.
fn and(mut attributes: Vec<Ttlv>, name: &str, value: &str) -> Vec<Ttlv> {
    attributes.push(f(name, value));
    attributes
}

/// `attributes` without the field `name`.
fn without(mut attributes: Vec<Ttlv>, name: &str) -> Vec<Ttlv> {
    let tag = Tag::from_name(name).unwrap();
    attributes.retain(|item| item.tag.known() != Some(tag));
    attributes
}

/// A pair of `algorithm` (and `length`, unless empty) whose private key
/// has the usage `private` and its public key `public`.
fn pair_of(says: Says, algorithm: &str, length: &str, private: &str, public: &str) -> Case {
    let mut common = Vec::new();
    if !algorithm.is_empty() {
        common.push(f("Cryptographic Algorithm", algorithm));
    }
    if !length.is_empty() {
        common.push(f("Cryptographic Length", length));
    }
    pair(
        says,
        common,
        vec![f("Cryptographic Usage Mask", private), named("a")],
        vec![f("Cryptographic Usage Mask", public), named("a-public")],
    )
}

/// A guard that enforces `policy`, without the mark of its policies, and
/// what it finds.
fn guard(policy: Policy) -> (Guard, Arc<Mutex<Vec<Finding>>>) {
    let guard = Guard::new(policy, Mode::Enforce);
    guard.set_tag(PolicyTag::Off);
    let findings = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&findings);
    guard.on_finding(move |finding| kept.lock().unwrap().push(finding.clone()));
    (guard, findings)
}

/// The names of the rules written in `text`.
fn rules_of(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| line.trim_start().strip_prefix("- rule: "))
        .map(|rule| rule.split('#').next().unwrap().trim().to_string())
        .collect()
}

/// Puts `cases` to the policy in `file`, and returns the rules they proved
/// and how many requests were refused.
fn prove(file: &str, policy: Policy, cases: Vec<Case>) -> (BTreeSet<String>, usize) {
    let (guard, findings) = guard(policy);
    let mut proved = BTreeSet::new();
    let (mut refused, mut passed) = (0, 0);
    for (index, (says, version, operation, payload)) in cases.into_iter().enumerate() {
        let operation = Operation::from_name(operation).unwrap();
        let item = RequestBatchItem::new(operation, payload);
        let message = RequestMessage::new(version, vec![item]);
        findings.lock().unwrap().clear();
        let verdict = guard.decide(&message);
        let found = findings.lock().unwrap().clone();
        let here = format!("{file}, case {index} ({operation:?}): {verdict:?}\n{found:#?}");
        let by = |kind: FindingKind, rule: &str| {
            found
                .iter()
                .any(|finding| finding.kind == kind && finding.rule == rule)
        };
        match says {
            Refuses(rule) => {
                let Verdict::Refuse(reason) = &verdict else {
                    panic!("expected a refusal: {here}");
                };
                assert!(reason.contains(&format!("rule {rule:?}")), "{here}");
                proved.insert(rule.to_string());
                refused += 1;
            }
            Reports(rule) => {
                assert_eq!(verdict, Verdict::Send, "{here}");
                assert!(by(FindingKind::Warned, rule), "{here}");
                assert!(
                    found.iter().all(|f| f.kind == FindingKind::Warned),
                    "{here}"
                );
                proved.insert(rule.to_string());
            }
            Fills(rule) => {
                assert!(matches!(verdict, Verdict::Fill(_)), "{here}");
                assert!(by(FindingKind::Filled, rule), "{here}");
                proved.insert(rule.to_string());
            }
            Passes => {
                assert_eq!(verdict, Verdict::Send, "{here}");
                assert!(found.is_empty(), "{here}");
                passed += 1;
            }
        }
    }
    assert!(passed > 0, "{file}: no request it lets pass");
    (proved, refused)
}

/// The key each recipe of `policy` makes, named as the recipe, is not
/// refused, in KMIP 2.1 and 3.0.
fn the_keys_of_the_recipes_pass(file: &str, policy: &Policy) {
    let (guard, _) = guard(policy.clone());
    for recipe in policy.recipes() {
        for version in [Version::V2_1, Version::V3_0] {
            let with = |items: &[Ttlv], name: String| {
                let mut items = items.to_vec();
                items.push(name_in(version, &name));
                items
            };
            let name = recipe.name().to_string();
            let item = match recipe.makes() {
                Makes::KeyPair => RequestBatchItem::new(
                    Operation::CreateKeyPair,
                    vec![
                        s("Common Attributes", recipe.attributes().to_vec()),
                        s(
                            "Private Key Attributes",
                            with(recipe.private_key_attributes(), name.clone()),
                        ),
                        s(
                            "Public Key Attributes",
                            with(recipe.public_key_attributes(), format!("{name}-public")),
                        ),
                    ],
                ),
                Makes::Object(object_type) => RequestBatchItem::new(
                    Operation::Create,
                    vec![
                        Ttlv::new(Tag::ObjectType, Value::Enumeration(object_type as u32)),
                        s("Attributes", with(recipe.attributes(), name)),
                    ],
                ),
                other => panic!("{other:?}"),
            };
            let verdict = guard.decide(&RequestMessage::new(version, vec![item]));
            assert!(
                !matches!(verdict, Verdict::Refuse(_)),
                "{file}, recipe {}, KMIP {version}: {verdict:?}",
                recipe.name()
            );
        }
    }
}

/// The requests each sample is put to: what its comments say.
fn cases(file: &str) -> Vec<Case> {
    let algorithm = |name: &str| vec![f("Cryptographic Algorithm", name)];
    let mode = |name: &str| vec![f("Block Cipher Mode", name)];
    let hash = |name: &str| vec![f("Hashing Algorithm", name)];
    let length = |bits: &str| vec![f("Cryptographic Length", bits)];
    let key = |operation, says, id: &str| on(says, operation, vec![f("Unique Identifier", id)]);
    let delete = |says, attribute: &str| {
        let fields = vec![
            f("Unique Identifier", "key-1"),
            f("Attribute Reference", attribute),
        ];
        on(says, "Delete Attribute", fields)
    };
    let locate = |attributes| on(Passes, "Locate", vec![s("Attributes", attributes)]);
    match file {
        "01-first-policy.yaml" => vec![
            create(Refuses("no-des"), algorithm("DES")),
            on(
                Refuses("no-des"),
                "Locate",
                vec![s("Attributes", algorithm("3DES"))],
            ),
            create(Passes, algorithm("AES")),
            using(Passes, "Encrypt", vec![]),
        ],
        "02-key-sizes.yaml" => vec![
            create(Refuses("symmetric-256"), aes("128", "a")),
            create(
                Refuses("say-the-length"),
                without(aes("256", "a"), "Cryptographic Length"),
            ),
            pair_of(Refuses("rsa-3072-to-8192"), "RSA", "2048", "Sign", "Verify"),
            pair_of(
                Refuses("rsa-3072-to-8192"),
                "RSA",
                "16384",
                "Sign",
                "Verify",
            ),
            pair_of(Refuses("ec-sizes"), "ECDSA", "224", "Sign", "Verify"),
            register(
                Refuses("nothing-under-112"),
                "Register",
                "Secret Data",
                length("80"),
            ),
            create(Passes, aes("256", "a")),
            pair_of(Passes, "RSA", "4096", "Sign", "Verify"),
            pair_of(Passes, "ECDSA", "384", "Sign", "Verify"),
            in_3_0(pair_of(Passes, "ML-DSA-65", "", "Sign", "Verify")),
            locate(length("128")),
        ],
        "03-usage-separation.yaml" => {
            let usage = |mask: &str| {
                and(
                    without(aes("256", "a"), "Cryptographic Usage Mask"),
                    "Cryptographic Usage Mask",
                    mask,
                )
            };
            vec![
                create(
                    Refuses("say-the-usage"),
                    without(aes("256", "a"), "Cryptographic Usage Mask"),
                ),
                create(Refuses("symmetric-usage"), usage("Sign")),
                create(
                    Refuses("wrapping-keys-only-wrap"),
                    usage("Wrap Key, Encrypt"),
                ),
                pair_of(
                    Refuses("private-key-usage"),
                    "RSA",
                    "3072",
                    "Sign, Verify",
                    "Verify",
                ),
                pair_of(Refuses("public-key-usage"), "RSA", "3072", "Sign", "Sign"),
                pair_of(
                    Refuses("not-a-ca"),
                    "RSA",
                    "3072",
                    "Sign, Certificate Sign",
                    "Verify",
                ),
                create(Passes, usage("Encrypt, Decrypt")),
                create(Passes, usage("Wrap Key, Unwrap Key")),
                pair_of(Passes, "RSA", "3072", "Sign", "Verify"),
            ]
        }
        "04-extractable-sensitive.yaml" => {
            let get = |says, fields| on(says, "Get", fields);
            let wrapped = s(
                "Key Wrapping Specification",
                vec![f("Wrapping Method", "Encrypt")],
            );
            vec![
                create(Fills("sensitive-by-default"), aes("256", "a")),
                register(
                    Fills("sensitive-by-default"),
                    "Register",
                    "Symmetric Key",
                    aes("256", "a"),
                ),
                pair_of(
                    Fills("sensitive-by-default"),
                    "RSA",
                    "3072",
                    "Sign",
                    "Verify",
                ),
                create(
                    Fills("kek-stays-by-default"),
                    and(aes("256", "storage-kek"), "Sensitive", "true"),
                ),
                create(
                    Refuses("sensitive"),
                    and(aes("256", "a"), "Sensitive", "false"),
                ),
                create(
                    Refuses("kek-stays"),
                    and(
                        and(aes("256", "storage-kek"), "Sensitive", "true"),
                        "Extractable",
                        "true",
                    ),
                ),
                get(
                    Refuses("get-wrapped"),
                    vec![f("Unique Identifier", "key-1")],
                ),
                create(Passes, and(aes("256", "a"), "Sensitive", "true")),
                // Not a key that wraps keys: it may be extractable.
                create(
                    Passes,
                    and(
                        and(aes("256", "a"), "Sensitive", "true"),
                        "Extractable",
                        "true",
                    ),
                ),
                get(Passes, vec![f("Unique Identifier", "key-1"), wrapped]),
            ]
        }
        "05-names-and-groups.yaml" => vec![
            create(Refuses("named"), without(aes("256", "a"), "Name")),
            create(Refuses("no-temporary"), aes("256", "orders-tmp")),
            create(Refuses("name-shape"), aes("256", "dek")),
            create(
                Refuses("orders-group"),
                and(aes("256", "orders-dek"), "Object Group", "billing"),
            ),
            create(
                Refuses("billing-group"),
                and(aes("256", "billing-kek"), "Object Group", "orders"),
            ),
            create(Fills("orders-group-by-default"), aes("256", "orders-dek")),
            create(
                Passes,
                and(aes("256", "billing-kek"), "Object Group", "billing"),
            ),
            create(
                Passes,
                and(aes("256", "orders-dek-migrating"), "Object Group", "orders"),
            ),
            // KMIP 3.0 has no Object Group: nothing is filled in, and a
            // group is not checked.
            in_3_0(create(Passes, aes("256", "orders-dek"))),
        ],
        "06-by-operation.yaml" => {
            let gcm = |tag: &str, random: &str| {
                vec![
                    f("Block Cipher Mode", "GCM"),
                    f("Tag Length", tag),
                    f("Random IV", random),
                ]
            };
            let signing = |hash: &str, padding: &str| {
                vec![f("Hashing Algorithm", hash), f("Padding Method", padding)]
            };
            vec![
                using(Refuses("say-the-mode"), "Encrypt", vec![]),
                using(Refuses("authenticated-modes"), "Encrypt", mode("CBC")),
                using(Refuses("authenticated-modes"), "Decrypt", mode("CBC")),
                using(Refuses("tag-length"), "Encrypt", gcm("8", "true")),
                using(Refuses("random-iv"), "Encrypt", gcm("16", "false")),
                using(Refuses("no-weak-hashes"), "Sign", hash("SHA-1")),
                using(Refuses("no-weak-hashes"), "Hash", hash("SHA-1")),
                using(
                    Refuses("rsa-oaep"),
                    "Encrypt",
                    and(mode("GCM"), "Padding Method", "PKCS1 v1.5"),
                ),
                on(Refuses("destroy-says-which"), "Destroy", vec![]),
                key(
                    "Destroy",
                    Refuses("destroy-no-placeholder"),
                    "ID Placeholder",
                ),
                delete(Refuses("keep-end-dates"), "Deactivation Date"),
                using(
                    Reports("pss-soon"),
                    "Sign",
                    signing("SHA-256", "PKCS1 v1.5"),
                ),
                using(Passes, "Encrypt", gcm("16", "true")),
                using(Passes, "Decrypt", vec![]),
                using(Passes, "Sign", signing("SHA-256", "PSS")),
                key("Destroy", Passes, "key-1"),
                delete(Passes, "Comment"),
                locate(algorithm("DES")),
            ]
        }
        "07-migration.yaml" => vec![
            create(Refuses("new-keys-aes-256"), aes("128", "orders-dek")),
            register(
                Refuses("new-keys-aes-256"),
                "Register",
                "Symmetric Key",
                aes("128", "orders-dek"),
            ),
            create(Refuses("orders-names"), aes("256", "billing-dek")),
            using(Reports("cbc-until-2027"), "Encrypt", mode("CBC")),
            create(Passes, aes("256", "orders-dek-migrating")),
            using(Passes, "Decrypt", mode("CBC")),
            locate(and(algorithm("AES"), "Cryptographic Length", "128")),
        ],
        "08-post-quantum-hybrid.yaml" => vec![
            pair_of(
                Refuses("signature-algorithms"),
                "RSA",
                "3072",
                "Sign",
                "Verify",
            ),
            pair_of(
                Refuses("signature-algorithms"),
                "ECDSA",
                "256",
                "Sign",
                "Verify",
            ),
            pair_of(Refuses("say-the-algorithm"), "", "", "Sign", "Verify"),
            using(Refuses("long-hashes"), "Sign", hash("SHA-1")),
            using(Refuses("long-hashes"), "Signature Verify", hash("SHA-256")),
            in_3_0(pair_of(
                Reports("ml-dsa-65-or-more"),
                "ML-DSA-44",
                "",
                "Sign",
                "Verify",
            )),
            pair_of(Passes, "Ed25519", "", "Sign", "Verify"),
            in_3_0(pair_of(Passes, "ML-DSA-65", "", "Sign", "Verify")),
            using(Passes, "Sign", vec![]),
            using(Passes, "Sign", hash("SHA-512")),
        ],
        "09-local-floor.yaml" => vec![
            create(Refuses("never-broken"), algorithm("3DES")),
            register(
                Refuses("never-broken"),
                "Import",
                "Symmetric Key",
                algorithm("RC4"),
            ),
            create(Refuses("never-under-128"), aes("112", "a")),
            create(Passes, aes("128", "a")),
            locate(algorithm("DES")),
        ],
        "10-company-baseline.yaml" => {
            // What the two rules that fill in would add: with it, a
            // request is sent as written.
            let whole = |attributes: Vec<Ttlv>| {
                and(
                    and(attributes, "Sensitive", "true"),
                    "Contact Information",
                    "me@example.com",
                )
            };
            let usage = |mask: &str| {
                and(
                    without(whole(aes("256", "a")), "Cryptographic Usage Mask"),
                    "Cryptographic Usage Mask",
                    mask,
                )
            };
            let sym = |says, attributes| create(says, whole(attributes));
            let contact = || f("Contact Information", "me@example.com");
            let pair_with = |says, algorithm: &str, length: &str, private: &str, public: &str| {
                pair(
                    says,
                    vec![
                        f("Cryptographic Algorithm", algorithm),
                        f("Cryptographic Length", length),
                        f("Sensitive", "true"),
                        contact(),
                    ],
                    vec![f("Cryptographic Usage Mask", private), named("a")],
                    vec![f("Cryptographic Usage Mask", public), named("a-public")],
                )
            };
            vec![
                create(
                    Fills("contact-by-default"),
                    and(aes("256", "a"), "Sensitive", "true"),
                ),
                create(
                    Fills("sensitive-by-default"),
                    and(aes("256", "a"), "Contact Information", "me@example.com"),
                ),
                sym(
                    Refuses("no-broken-algorithms"),
                    and(
                        without(aes("256", "a"), "Cryptographic Algorithm"),
                        "Cryptographic Algorithm",
                        "DES",
                    ),
                ),
                sym(
                    Refuses("say-the-algorithm"),
                    without(aes("256", "a"), "Cryptographic Algorithm"),
                ),
                sym(
                    Refuses("symmetric-algorithms"),
                    and(
                        without(aes("256", "a"), "Cryptographic Algorithm"),
                        "Cryptographic Algorithm",
                        "Camellia",
                    ),
                ),
                register(
                    Refuses("nothing-under-112"),
                    "Register",
                    "Secret Data",
                    whole(vec![f("Cryptographic Length", "80"), named("a")]),
                ),
                sym(Refuses("symmetric-256"), aes("128", "a")),
                pair_with(Refuses("rsa-sizes"), "RSA", "2048", "Sign", "Verify"),
                pair_with(Refuses("ec-sizes"), "ECDSA", "224", "Sign", "Verify"),
                pair_with(
                    Refuses("not-a-ca"),
                    "RSA",
                    "3072",
                    "Sign, Certificate Sign",
                    "Verify",
                ),
                create(
                    Refuses("say-the-usage"),
                    without(whole(aes("256", "a")), "Cryptographic Usage Mask"),
                ),
                create(
                    Refuses("wrapping-keys-only-wrap"),
                    usage("Wrap Key, Encrypt"),
                ),
                pair_with(
                    Refuses("private-key-usage"),
                    "RSA",
                    "3072",
                    "Sign, Verify",
                    "Verify",
                ),
                pair_with(Refuses("public-key-usage"), "RSA", "3072", "Sign", "Sign"),
                create(
                    Refuses("sensitive"),
                    and(
                        and(aes("256", "a"), "Sensitive", "false"),
                        "Contact Information",
                        "me@example.com",
                    ),
                ),
                sym(
                    Refuses("kek-stays"),
                    and(aes("256", "storage-kek"), "Extractable", "true"),
                ),
                sym(Refuses("named"), without(aes("256", "a"), "Name")),
                sym(Refuses("no-temporary"), aes("256", "orders-tmp")),
                using(Refuses("no-ecb"), "Encrypt", mode("ECB")),
                using(Refuses("no-weak-hashes"), "Sign", hash("SHA-1")),
                key(
                    "Destroy",
                    Refuses("destroy-no-placeholder"),
                    "ID Placeholder",
                ),
                delete(Refuses("keep-end-dates"), "Deactivation Date"),
                using(Reports("cbc-until-2027"), "Encrypt", mode("CBC")),
                sym(Passes, aes("256", "a")),
                pair_with(Passes, "RSA", "3072", "Sign", "Verify"),
                using(Passes, "Encrypt", mode("GCM")),
                locate(algorithm("DES")),
            ]
        }
        "payments.yaml" => vec![
            create(Refuses("no-des"), algorithm("3DES")),
            create(Refuses("aes-256"), aes("128", "a")),
            using(Refuses("no-ecb-no-cbc"), "Encrypt", mode("CBC")),
            create(Refuses("named"), without(aes("256", "a"), "Name")),
            using(Reports("sha1"), "Sign", hash("SHA-1")),
            create(Fills("group"), aes("256", "payments-dek")),
            create(Passes, aes("256", "orders-dek")),
            using(Passes, "Encrypt", mode("GCM")),
        ],
        "post-quantum.yaml" => vec![
            pair_of(
                Refuses("post-quantum-key-pairs"),
                "ML-KEM-768",
                "",
                "Sign",
                "Verify",
            ),
            on(Refuses("say-the-algorithm"), "Create Key Pair", vec![]),
            register(
                Refuses("rsa-3072"),
                "Register",
                "Private Key",
                and(algorithm("RSA"), "Cryptographic Length", "2048"),
            ),
            using(Reports("classical-signatures"), "Sign", algorithm("ECDSA")),
            in_3_0(pair_of(Passes, "ML-DSA-65", "", "Sign", "Verify")),
            using(Passes, "Sign", vec![]),
        ],
        "rollout/1-warn.yaml" => vec![
            using(Reports("old-hashes"), "Sign", hash("SHA-1")),
            using(Reports("old-hashes"), "Hash", hash("MD5")),
            using(Passes, "Sign", hash("SHA-256")),
        ],
        "rollout/2-enforce.yaml" => vec![
            using(Refuses("old-hashes"), "Sign", hash("SHA-1")),
            using(Refuses("old-hashes"), "Hash", hash("MD5")),
            using(Passes, "Sign", hash("SHA-256")),
            using(Passes, "Sign", vec![]),
        ],
        // Deprecated: its rule is in the file, and is not applied.
        "rollout/3-deprecated.yaml" => vec![using(Passes, "Sign", hash("SHA-1"))],
        "by-client/base.yaml" => vec![
            create(Refuses("no-broken-algorithms"), algorithm("RC4")),
            create(Refuses("symmetric-256"), aes("128", "a")),
            create(Refuses("named"), without(aes("256", "a"), "Name")),
            using(Reports("sha1"), "Hash", hash("SHA-1")),
            create(Passes, aes("256", "a")),
        ],
        "by-client/cards.yaml" => vec![
            create(Refuses("cards-names"), aes("256", "orders-dek")),
            using(Refuses("no-ecb-no-cbc"), "Decrypt", mode("ECB")),
            create(Passes, aes("256", "cards-dek")),
            using(Passes, "Encrypt", mode("GCM")),
        ],
        "by-client/cards-pqc.yaml" => vec![
            create(Refuses("cards-names"), aes("256", "orders-dek")),
            using(Refuses("no-ecb-no-cbc"), "Encrypt", mode("CBC")),
            pair(
                Refuses("pqc-key-pairs"),
                algorithm("ECDSA"),
                vec![named("cards-signing")],
                vec![named("cards-signing-public")],
            ),
            create(Passes, aes("256", "cards-dek")),
        ],
        other => panic!("{other}: a sample this test has no requests for"),
    }
}

/// Every policy of the folder of samples, by its path from the folder.
fn policy_files() -> Vec<String> {
    let mut files = Vec::new();
    let mut folders = vec![String::new()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(samples().join(&folder)).unwrap() {
            let entry = entry.unwrap();
            let name = format!("{folder}{}", entry.file_name().to_string_lossy());
            if entry.file_type().unwrap().is_dir() {
                folders.push(format!("{name}/"));
            } else if name.ends_with(".yaml") && !name.ends_with("clients.yaml") {
                files.push(name);
            }
        }
    }
    files.sort();
    files
}

/// Reads the policy `file` of `folder` and puts to it `cases`, which are what
/// its comments say.
fn does_what_its_comments_say(folder: &Path, file: &str, cases: Vec<Case>) {
    let path = folder.join(file);
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\r\n", "\n");
    let policy = Policy::from_file(&path).unwrap_or_else(|error| panic!("{file}: {error}"));
    the_keys_of_the_recipes_pass(file, &policy);
    let (proved, refused) = prove(file, policy.clone(), cases);
    assert!(
        refused > 0 || text.contains("\n# Refuses: nothing"),
        "{file}: no request it refuses"
    );
    if policy.deprecated() {
        assert!(proved.is_empty(), "{file}");
        return;
    }
    assert_eq!(proved, rules_of(&text), "{file}: the rules proved");
    // What a sample says it refuses, reports or fills in is named in
    // its comments with the rule in brackets, or the rules.
    let comments: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix('#'))
        .map(str::trim)
        .collect();
    let comments = comments.join(" ");
    let named: BTreeSet<&str> = comments
        .split('(')
        .filter_map(|after| after.split_once(')'))
        .flat_map(|(inside, _)| inside.split(", "))
        .collect();
    for rule in &proved {
        assert!(
            named.contains(rule.as_str()),
            "{file}: its comments do not say what {rule} does"
        );
    }
}

#[test]
fn every_sample_does_what_its_comments_say() {
    let files = policy_files();
    assert_eq!(files.len(), 18, "{files:?}");
    for file in &files {
        does_what_its_comments_say(&samples(), file, cases(file));
    }
}

/// An elliptic curve pair that names its curve and not its length.
fn curve(says: Says, name: &str) -> Case {
    let domain = vec![f("Recommended Curve", name)];
    pair(
        says,
        vec![
            f("Cryptographic Algorithm", "ECDSA"),
            s("Cryptographic Domain Parameters", domain),
        ],
        vec![f("Cryptographic Usage Mask", "Sign")],
        vec![f("Cryptographic Usage Mask", "Verify")],
    )
}

/// `attributes` with another value of the field `name`.
fn with(attributes: Vec<Ttlv>, name: &str, value: &str) -> Vec<Ttlv> {
    and(without(attributes, name), name, value)
}

/// The requests each pack is put to: what its comments say.
fn pack_cases(file: &str) -> Vec<Case> {
    let sym = |says, algorithm: &str, length: &str| {
        create(
            says,
            with(aes(length, "a"), "Cryptographic Algorithm", algorithm),
        )
    };
    let mac = |says, length: &str| {
        let key = with(aes(length, "a"), "Cryptographic Algorithm", "HMAC-SHA256");
        let usage = "MAC Generate, MAC Verify";
        create(says, with(key, "Cryptographic Usage Mask", usage))
    };
    let usage = |says, length: &str, mask: &str| {
        create(
            says,
            with(aes(length, "a"), "Cryptographic Usage Mask", mask),
        )
    };
    let signing =
        |says, algorithm: &str, length: &str| pair_of(says, algorithm, length, "Sign", "Verify");
    let old_key = |algorithm: &str| {
        let attributes = vec![f("Cryptographic Algorithm", algorithm)];
        on(Passes, "Locate", vec![s("Attributes", attributes)])
    };
    // A request that uses a key and names one field of its parameters.
    let uses =
        |says, operation, field: &str, value: &str| using(says, operation, vec![f(field, value)]);
    const HASH: &str = "Hashing Algorithm";
    const SIGNATURE: &str = "Digital Signature Algorithm";
    let mut cases = vec![
        create(
            Refuses("say-the-algorithm"),
            without(aes("256", "a"), "Cryptographic Algorithm"),
        ),
        signing(Refuses("say-the-algorithm"), "", "3072"),
        create(
            Refuses("say-the-length"),
            without(aes("256", "a"), "Cryptographic Length"),
        ),
        sym(Refuses("symmetric-algorithms"), "3DES", "168"),
        sym(Refuses("symmetric-algorithms"), "DES", "56"),
        register(
            Refuses("symmetric-algorithms"),
            "Register",
            "Symmetric Key",
            vec![f("Cryptographic Algorithm", "RC4")],
        ),
        signing(Refuses("key-pair-algorithms"), "SM2", "256"),
        register(
            Refuses("key-pair-algorithms"),
            "Register",
            "Private Key",
            vec![f("Cryptographic Algorithm", "SM2")],
        ),
        sym(Passes, "AES", "256"),
        usage(Passes, "256", "Wrap Key, Unwrap Key"),
        in_3_0(signing(Passes, "ML-DSA-87", "")),
        using(Passes, "Encrypt", vec![]),
        using(Passes, "Sign", vec![]),
        uses(Passes, "Decrypt", "Cryptographic Algorithm", "3DES"),
        uses(Passes, "Signature Verify", HASH, "SHA-1"),
        uses(Passes, "Sign", HASH, "SHA-384"),
        old_key("3DES"),
        old_key("RSA"),
    ];
    let strength = matches!(file, "nist-sp-800-57.yaml" | "pci-dss.yaml");
    if strength {
        cases.extend([
            signing(Refuses("say-the-modulus"), "RSA", ""),
            mac(Refuses("symmetric-112"), "80"),
            signing(Refuses("modulus-2048"), "RSA", "1024"),
            signing(Refuses("key-pair-algorithms"), "DSA", "3072"),
            signing(Refuses("ec-224"), "ECDSA", "192"),
            curve(Refuses("curves-224"), "P-192"),
            uses(Refuses("signature-hashes"), "Sign", HASH, "SHA-1"),
            uses(Refuses("signature-hashes"), "Sign", HASH, "MD5"),
            uses(
                Refuses("signature-algorithms"),
                "Sign",
                SIGNATURE,
                "SHA-1 with RSA Encryption",
            ),
            sym(Passes, "AES", "128"),
            mac(Passes, "128"),
            signing(Passes, "RSA", "3072"),
            signing(Passes, "ECDSA", "256"),
            signing(Passes, "Ed25519", ""),
            // No rule can ask for a length or a curve.
            signing(Passes, "ECDSA", ""),
            curve(Passes, "P-256"),
            uses(Passes, "Hash", HASH, "SHA-1"),
            uses(Passes, "Sign", SIGNATURE, "ECDSA with SHA256"),
        ]);
    }
    cases.extend(match file {
        "nist-sp-800-57.yaml" => vec![
            mac(Reports("symmetric-112-until-2030"), "112"),
            signing(Reports("modulus-until-2030"), "RSA", "2048"),
            signing(Reports("ec-until-2030"), "ECDSA", "224"),
            curve(Reports("curves-until-2030"), "P-224"),
            uses(Reports("hashes-until-2030"), "Sign", HASH, "SHA-224"),
            uses(
                Reports("signatures-until-2030"),
                "Sign",
                SIGNATURE,
                "ECDSA with SHA224",
            ),
            uses(
                Refuses("no-pkcs1-encryption"),
                "Encrypt",
                "Padding Method",
                "PKCS1 v1.5",
            ),
            uses(Passes, "Encrypt", "Padding Method", "OAEP"),
            uses(Passes, "Decrypt", "Padding Method", "PKCS1 v1.5"),
            usage(
                Refuses("wrapping-keys-only-wrap"),
                "256",
                "Encrypt, Decrypt, Wrap Key",
            ),
            usage(Refuses("mac-keys-only-mac"), "256", "Encrypt, MAC Generate"),
            pair_of(
                Refuses("signing-keys-only-sign"),
                "RSA",
                "3072",
                "Sign, Decrypt",
                "Verify, Encrypt",
            ),
        ],
        "pci-dss.yaml" => vec![
            mac(Reports("symmetric-128-recommended"), "112"),
            signing(Reports("modulus-3072-recommended"), "RSA", "2048"),
            signing(Reports("ec-256-recommended"), "ECDSA", "224"),
            curve(Reports("curves-256-recommended"), "P-224"),
            usage(Refuses("wrapping-keys-256"), "128", "Wrap Key, Unwrap Key"),
        ],
        "cnsa-2.0.yaml" => vec![
            sym(Refuses("symmetric-algorithms"), "HMAC-SHA256", "256"),
            sym(Passes, "HMAC-SHA384", "64"),
            sym(Refuses("aes-256"), "AES", "128"),
            sym(Refuses("aes-256"), "AES", "192"),
            signing(Refuses("key-pair-algorithms"), "RSA", "15360"),
            signing(Refuses("key-pair-algorithms"), "ECDSA", "384"),
            curve(Refuses("key-pair-algorithms"), "P-384"),
            in_3_0(signing(Refuses("key-pair-algorithms"), "ML-DSA-65", "")),
            in_3_0(signing(Refuses("key-pair-algorithms"), "ML-KEM-768", "")),
            in_3_0(signing(
                Refuses("key-pair-algorithms"),
                "SLH-DSA-SHA2-256s",
                "",
            )),
            uses(Refuses("hashes"), "Sign", HASH, "SHA-256"),
            uses(Refuses("hashes"), "Hash", HASH, "SHA3-384"),
            uses(
                Reports("classical-until-2031"),
                "Sign",
                "Cryptographic Algorithm",
                "RSA",
            ),
            uses(
                Reports("classical-signatures-until-2031"),
                "Sign",
                SIGNATURE,
                "ECDSA with SHA384",
            ),
            in_3_0(signing(Passes, "ML-KEM-1024", "")),
        ],
        "ens.yaml" => vec![
            signing(Refuses("say-the-modulus"), "RSA", ""),
            sym(Refuses("symmetric-algorithms"), "HMAC-SHA1", "160"),
            in_3_0(signing(Refuses("key-pair-algorithms"), "ML-DSA-44", "")),
            signing(Refuses("modulus-3072"), "RSA", "2048"),
            signing(Refuses("ec-256"), "ECDSA", "224"),
            curve(Refuses("curves-256"), "P-224"),
            uses(Refuses("hashes"), "Sign", HASH, "SHA-1"),
            uses(
                Refuses("signature-algorithms"),
                "Sign",
                SIGNATURE,
                "SHA-1 with RSA Encryption",
            ),
            uses(Refuses("no-ecb"), "Encrypt", "Block Cipher Mode", "ECB"),
            signing(Reports("legacy-public-key"), "RSA", "3072"),
            signing(Reports("legacy-public-key"), "ECDSA", ""),
            curve(Reports("legacy-public-key"), "P-256"),
            uses(Reports("legacy-hashes"), "Sign", HASH, "SHA-224"),
            uses(
                Reports("legacy-padding"),
                "Encrypt",
                "Padding Method",
                "PKCS1 v1.5",
            ),
            uses(
                Reports("legacy-signatures"),
                "Sign",
                SIGNATURE,
                "RSASSA-PSS",
            ),
            uses(
                Reports("unauthenticated-modes"),
                "Encrypt",
                "Block Cipher Mode",
                "CBC",
            ),
            sym(Passes, "AES", "128"),
            sym(Passes, "ChaCha20Poly1305", "256"),
            in_3_0(signing(Passes, "ML-KEM-768", "")),
            uses(Passes, "Encrypt", "Block Cipher Mode", "GCM"),
        ],
        other => panic!("{other}: a pack this test has no requests for"),
    });
    cases
}

const PACKS: [&str; 4] = ["cnsa-2.0", "ens", "nist-sp-800-57", "pci-dss"];

#[test]
fn every_pack_does_what_its_comments_say() {
    let mut files: Vec<String> = std::fs::read_dir(packs())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".yaml"))
        .collect();
    files.sort();
    assert_eq!(files, PACKS.map(|pack| format!("{pack}.yaml")));
    for file in &files {
        does_what_its_comments_say(&packs(), file, pack_cases(file));
    }
}

/// A key that comes wrapped names, in its *Key Wrapping Data*, the algorithm
/// of the key that wraps it: no pack judges the key by it, and each still
/// judges it by its own.
#[test]
fn a_wrapped_key_is_not_judged_by_the_algorithm_of_its_wrapping() {
    // The key, by its type, algorithm and length, and what wraps it.
    let wrapped = |says, operation, object_type: &str, of: (&str, &str), by: &str| {
        let own = |mut more: Vec<Ttlv>| {
            more.push(f("Cryptographic Algorithm", of.0));
            if !of.1.is_empty() {
                more.push(f("Cryptographic Length", of.1));
            }
            more
        };
        let parameters = s(
            "Cryptographic Parameters",
            vec![f("Cryptographic Algorithm", by)],
        );
        let wrapping = s(
            "Key Wrapping Data",
            vec![
                f("Wrapping Method", "Encrypt"),
                s(
                    "Encryption Key Information",
                    vec![f("Unique Identifier", "kek"), parameters],
                ),
            ],
        );
        let block = s("Key Block", own(vec![wrapping]));
        let payload = vec![
            f("Object Type", object_type),
            s("Attributes", own(Vec::new())),
            s(object_type, vec![block]),
        ];
        (says, Version::V3_0, operation, payload)
    };
    for pack in PACKS {
        let policy = Policy::from_file(packs().join(format!("{pack}.yaml"))).unwrap();
        let mut cases = Vec::new();
        for operation in ["Register", "Import"] {
            let aes =
                |says, length, by| wrapped(says, operation, "Symmetric Key", ("AES", length), by);
            for by in ["RSA", "ECDH", "3DES", "AES"] {
                cases.push(aes(Passes, "256", by));
                cases.push(wrapped(
                    Passes,
                    operation,
                    "Private Key",
                    ("ML-DSA-87", ""),
                    by,
                ));
            }
            // By its own algorithm, whatever wraps it.
            for by in ["RSA", "AES"] {
                let des = ("3DES", "168");
                let rule = "symmetric-algorithms";
                cases.push(wrapped(Refuses(rule), operation, "Symmetric Key", des, by));
                let (rule, length) = match pack {
                    "cnsa-2.0" => ("key-pair-algorithms", "4096"),
                    "ens" => ("modulus-3072", "2048"),
                    _ => ("modulus-2048", "1024"),
                };
                let rsa = ("RSA", length);
                cases.push(wrapped(Refuses(rule), operation, "Private Key", rsa, by));
            }
        }
        prove(pack, policy, cases);
    }

    // A rule that is not limited to an operation nor to a type is about all
    // the request says, but its scope is still that of the key; and the
    // algorithm of the wrapping is not one the key already has.
    let rule = |text: &str| Policy::from_yaml(&format!("format: 1\nname: x\nrules:\n{text}"));
    let policy = rule(
        "  - rule: no-3des\n    field: Cryptographic Algorithm\n    deny: 3DES
  - rule: rsa-2048\n    when: {Cryptographic Algorithm: RSA}
    field: Cryptographic Length\n    allow: {at_least: 2048}\n",
    );
    let aes = |says, by| wrapped(says, "Register", "Symmetric Key", ("AES", "256"), by);
    let cases = vec![aes(Refuses("no-3des"), "3DES"), aes(Passes, "RSA")];
    prove("not limited", policy.unwrap(), cases);
    let policy = rule(
        "  - rule: say-it\n    operations: Register\n    field: Cryptographic Algorithm\n    require: true\n",
    );
    let silent = |says, by| {
        let mut case = aes(says, by);
        case.3.iter_mut().for_each(strip);
        case
    };
    let cases = vec![silent(Refuses("say-it"), "AES"), aes(Passes, "AES")];
    prove("required", policy.unwrap(), cases);
}

/// Takes the *Cryptographic Algorithm* out of `item`, but not out of its *Key
/// Wrapping Data*.
fn strip(item: &mut Ttlv) {
    if let Value::Structure(children) = &mut item.value {
        children.retain(|child| child.tag.known() != Some(Tag::CryptographicAlgorithm));
        let own = |child: &&mut Ttlv| child.tag.known() != Some(Tag::KeyWrappingData);
        children.iter_mut().filter(own).for_each(strip);
    }
}

/// Every rule of a pack has a comment with its source, and it and every
/// recipe are in the pack's page.
#[test]
fn every_rule_of_a_pack_says_its_source() {
    for pack in PACKS {
        let read = |extension: &str| {
            let path = packs().join(format!("{pack}.{extension}"));
            std::fs::read_to_string(path).unwrap().replace("\r\n", "\n")
        };
        let (text, page) = (read("yaml"), read("md"));
        let lines: Vec<&str> = text.lines().map(str::trim_start).collect();
        for (at, line) in lines.iter().enumerate() {
            let Some(rule) = line.strip_prefix("- rule: ") else {
                continue;
            };
            let source = lines[..at]
                .iter()
                .rev()
                .take_while(|line| line.starts_with('#'))
                .any(|line| line.starts_with("# Source: "));
            assert!(source, "{pack}: {rule} does not say its source");
            assert!(page.contains(&format!("| `{rule}` |")), "{pack}.md: {rule}");
        }
        let policy = Policy::from_yaml(&text).unwrap();
        assert_eq!(policy.name(), pack);
        for recipe in policy.recipes() {
            let row = format!("| `{}` |", recipe.name());
            assert!(page.contains(&row), "{pack}.md: {row}");
        }
    }
}

/// The three versions of `rollout/` are one policy, each later than the
/// one before.
#[test]
fn the_versions_of_the_rollout_are_one_policy() {
    let version = |file: &str| Policy::from_file(samples().join("rollout").join(file)).unwrap();
    let versions = ["1-warn.yaml", "2-enforce.yaml", "3-deprecated.yaml"].map(version);
    assert!(versions.iter().all(|policy| policy.name() == "hashes"));
    assert_eq!(versions.each_ref().map(Policy::serial), [1, 2, 3]);
    assert_eq!(
        versions.each_ref().map(Policy::deprecated),
        [false, false, true]
    );
}

/// The floor's rules come first under another policy, with `floor/` before
/// their names, and a policy whose recipe breaks the floor is refused.
#[test]
fn the_floor_holds_under_another_sample() {
    let floor = Policy::from_file(samples().join("09-local-floor.yaml")).unwrap();
    let payments = Policy::from_file(samples().join("payments.yaml")).unwrap();
    let (guard, _) = guard(payments.under(&floor).unwrap());
    let des = RequestBatchItem::new(
        Operation::Import,
        vec![
            f("Object Type", "Symmetric Key"),
            s("Attributes", vec![f("Cryptographic Algorithm", "DES")]),
        ],
    );
    let verdict = guard.decide(&RequestMessage::new(Version::V2_1, vec![des]));
    let Verdict::Refuse(reason) = verdict else {
        panic!("{verdict:?}");
    };
    // Import is not among the operations of the rule of payments.
    assert!(reason.contains("rule \"floor/never-broken\""), "{reason}");

    let weak = Policy::from_yaml(
        "format: 1\nname: weak\nrecipes:\n  old:\n    object_type: Symmetric Key\n    attributes:\n      Cryptographic Algorithm: 3DES\n",
    )
    .unwrap();
    let problem = weak.under(&floor).unwrap_err().to_string();
    assert!(
        problem.contains("below the local floor \"floor\""),
        "{problem}"
    );
}

/// Every key and every form of value of the two formats is in a sample
/// (`docs/agility/samples.md`, "Where each option is").
#[test]
fn every_option_of_the_formats_is_in_a_sample() {
    let mut files = policy_files();
    files.push("by-client/clients.yaml".to_string());
    // What the samples say, without their comments.
    let said: String = files
        .iter()
        .flat_map(|file| {
            let text = std::fs::read_to_string(samples().join(file)).unwrap();
            let lines: Vec<String> = text
                .lines()
                .map(|line| line.split(" #").next().unwrap().trim_end().to_string())
                .filter(|line| !line.trim_start().starts_with('#'))
                .collect();
            lines
        })
        .collect::<Vec<_>>()
        .join("\n");
    for option in [
        // The document.
        "format: 1",
        "\nname: ",
        "\nserial: ",
        "\ndeprecated: true",
        "\nrecipes:",
        "\nrules:",
        // A recipe.
        "object_type: Symmetric Key",
        "object_type: Secret Data",
        "object_type: Key Pair",
        "    attributes:",
        "    private_key_attributes:",
        "    public_key_attributes:",
        "rotate_every: 90 days",
        "rotate_every: 12 hours",
        "Cryptographic Algorithm: AES",
        "Cryptographic Usage Mask: [Encrypt, Decrypt]",
        "Cryptographic Usage Mask: Sign",
        "Cryptographic Length: 256",
        "Sensitive: true",
        "Contact Information: keys@example.com",
        // A rule.
        "  - rule: ",
        "    field: ",
        "    operations: [",
        "    object_types: [",
        "    names: [",
        "    when:",
        "    reason: ",
        "    allow: ",
        "    deny: ",
        "    warn: ",
        "    require: true",
        "    fill: ",
        // The values.
        "deny: [DES, 3DES]",
        "warn: CBC",
        "allow: [Wrap Key, Unwrap Key]",
        "allow: [256, 384, 521]",
        "allow: {at_least: 256}",
        "deny: {at_most: 111}",
        "allow: {at_least: 3072, at_most: 8192}",
        "allow: [orders-*, billing-*]",
        "allow: true",
        "deny: false",
        "fill: true",
        "fill: orders",
        "deny: ID Placeholder",
        "deny: [Deactivation Date, Protect Stop Date]",
        // The clients file.
        "\nclients:",
        "  - cn: cards-07",
        "  - cn: [cards-*, billing-*]",
        "  - cn: \"*\"",
        "    policies: [base, cards]",
        "    policies: []",
        "    policies: base",
    ] {
        assert!(said.contains(option), "no sample has {option:?}");
    }
}
