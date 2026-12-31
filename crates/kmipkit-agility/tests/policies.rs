//! Policies read from YAML, and what they say of request messages: what is
//! refused, warned of, required and filled in, in each mode.

use std::sync::{Arc, Mutex};

use kmipkit::Version;
use kmipkit::client::Verdict;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, Enumeration, ObjectType, Operation, Tag,
};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit_agility::{Finding, FindingKind, Guard, Makes, Mode, Policy, PolicyError, PolicyTag};

/// A guard without the mark of its policies ([`PolicyTag::Off`]): these
/// tests are about what the rules do; `tag.rs` is about the mark.
fn guard(policy: Policy, mode: Mode) -> Guard {
    let guard = Guard::new(policy, mode);
    guard.set_tag(PolicyTag::Off);
    guard
}

/// The policy of the examples of `docs/agility/policy-format.md`.
const PAYMENTS: &str = "\
format: 1
name: payments
recipes:
  payments-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  payments-signing:
    object_type: Key Pair
    attributes:
      Cryptographic Algorithm: ECDSA
      Cryptographic Length: 256
    private_key_attributes:
      Cryptographic Usage Mask: Sign
    public_key_attributes:
      Cryptographic Usage Mask: Verify
rules:
  - rule: no-des
    operations: [Create, Register]
    field: Cryptographic Algorithm
    deny: [DES, 3DES]
    reason: DES is broken
  - rule: aes-256
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Length
    allow: {at_least: 256}
  - rule: usage
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Usage Mask
    allow: [Encrypt, Decrypt, Wrap Key, Unwrap Key]
  - rule: no-ecb
    operations: [Encrypt, Decrypt]
    field: Block Cipher Mode
    deny: ECB
  - rule: sha1
    field: Hashing Algorithm
    warn: SHA-1
  - rule: named
    operations: [Create, Create Key Pair]
    field: Name
    require: true
  - rule: group
    operations: [Create]
    names: [payments-*]
    field: Object Group
    fill: payments
";

fn policy() -> Policy {
    Policy::from_yaml(PAYMENTS).expect("the policy of the tests is valid")
}

fn invalid(text: &str) -> String {
    match Policy::from_yaml(text) {
        Err(PolicyError::Invalid(problem)) => problem.to_string(),
        other => panic!("expected an invalid policy, got {other:?}"),
    }
}

fn enumeration(tag: Tag, value: u32) -> Ttlv {
    Ttlv::new(tag, Value::Enumeration(value))
}

fn name(text: &str) -> Ttlv {
    Ttlv::structure(
        Tag::Name,
        vec![
            Ttlv::new(Tag::NameValue, Value::TextString(text.into())),
            enumeration(Tag::NameType, 1),
        ],
    )
}

/// A *Create* of a symmetric key with these attributes.
fn create(attributes: Vec<Ttlv>) -> RequestBatchItem {
    RequestBatchItem::new(
        Operation::Create,
        vec![
            enumeration(Tag::ObjectType, ObjectType::SymmetricKey.value()),
            Ttlv::structure(Tag::Attributes, attributes),
        ],
    )
}

fn aes(length: i32, name_text: &str) -> Vec<Ttlv> {
    vec![
        enumeration(
            Tag::CryptographicAlgorithm,
            CryptographicAlgorithm::Aes.value(),
        ),
        Ttlv::new(Tag::CryptographicLength, Value::Integer(length)),
        name(name_text),
    ]
}

fn message(items: Vec<RequestBatchItem>) -> RequestMessage {
    RequestMessage::new(Version::V2_1, items)
}

fn refusal(verdict: Verdict) -> String {
    match verdict {
        Verdict::Refuse(reason) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A guard whose findings are kept.
fn watched(mode: Mode) -> (Guard, Arc<Mutex<Vec<Finding>>>) {
    let guard = guard(policy(), mode);
    let findings = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&findings);
    guard.on_finding(move |finding| kept.lock().unwrap().push(finding.clone()));
    (guard, findings)
}

#[test]
fn a_policy_is_read_with_its_recipes() {
    let policy = policy();
    assert_eq!(policy.name(), "payments");
    let dek = policy.recipe("payments-dek").unwrap();
    assert_eq!(dek.makes(), Makes::Object(ObjectType::SymmetricKey));
    assert_eq!(dek.attributes().len(), 3);
    assert_eq!(dek.attributes()[2].value, Value::Integer(4 | 8));
    let signing = policy.recipe("payments-signing").unwrap();
    assert_eq!(signing.makes(), Makes::KeyPair);
    assert_eq!(signing.private_key_attributes().len(), 1);
    assert!(policy.recipe("nothing").is_none());
}

#[test]
fn a_request_the_policy_allows_is_sent_as_written() {
    let guard = guard(policy(), Mode::Enforce);
    let verdict = guard.decide(&message(vec![create(aes(256, "orders-1"))]));
    assert_eq!(verdict, Verdict::Send);
}

#[test]
fn a_denied_value_refuses_the_request_with_the_rule_and_its_reason() {
    let (guard, findings) = watched(Mode::Enforce);
    let mut attributes = aes(256, "orders-1");
    attributes[0] = enumeration(
        Tag::CryptographicAlgorithm,
        CryptographicAlgorithm::Des.value(),
    );
    let reason = refusal(guard.decide(&message(vec![create(attributes)])));
    assert_eq!(
        reason,
        "policy \"payments\", rule \"no-des\": Cryptographic Algorithm DES is denied: DES is broken"
    );
    let findings = findings.lock().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, FindingKind::Refused);
    assert_eq!(findings[0].rule, "no-des");
    assert_eq!(findings[0].operation, Some(Operation::Create));
    assert!(findings[0].enforced);
}

#[test]
fn allow_takes_a_range_and_the_bits_of_a_mask() {
    let guard = guard(policy(), Mode::Enforce);
    let reason = refusal(guard.decide(&message(vec![create(aes(128, "orders-1"))])));
    assert!(
        reason.ends_with(
            "rule \"aes-256\": Cryptographic Length 128 is not allowed (allowed: at least 256)"
        ),
        "{reason}"
    );

    let mut attributes = aes(256, "orders-1");
    attributes.push(Ttlv::new(
        Tag::CryptographicUsageMask,
        Value::Integer(4 | 8 | 0x80),
    ));
    let reason = refusal(guard.decide(&message(vec![create(attributes)])));
    assert!(
        reason.contains("Cryptographic Usage Mask [Encrypt, Decrypt, MAC Generate] is not allowed"),
        "{reason}"
    );
}

#[test]
fn a_rule_looks_inside_the_structures_of_any_operation() {
    let guard = guard(policy(), Mode::Enforce);
    let encrypt = |mode: BlockCipherMode| {
        message(vec![RequestBatchItem::new(
            Operation::Encrypt,
            vec![
                Ttlv::new(Tag::UniqueIdentifier, Value::TextString("1".into())),
                Ttlv::structure(
                    Tag::CryptographicParameters,
                    vec![enumeration(Tag::BlockCipherMode, mode.value())],
                ),
            ],
        )])
    };
    assert_eq!(guard.decide(&encrypt(BlockCipherMode::Gcm)), Verdict::Send);
    let reason = refusal(guard.decide(&encrypt(BlockCipherMode::Ecb)));
    assert!(
        reason.contains("rule \"no-ecb\": Block Cipher Mode ECB is denied"),
        "{reason}"
    );
}

#[test]
fn require_refuses_a_request_without_the_field() {
    let guard = guard(policy(), Mode::Enforce);
    let mut attributes = aes(256, "x");
    attributes.pop();
    let reason = refusal(guard.decide(&message(vec![create(attributes)])));
    assert!(
        reason.ends_with("rule \"named\": Name is required"),
        "{reason}"
    );
}

#[test]
fn fill_adds_an_omitted_field_in_the_scope_of_its_names() {
    let (guard, findings) = watched(Mode::Enforce);
    // Not a name the rule names: sent as written.
    assert_eq!(
        guard.decide(&message(vec![create(aes(256, "orders-1"))])),
        Verdict::Send
    );

    let Verdict::Fill(filled) = guard.decide(&message(vec![create(aes(256, "payments-1"))])) else {
        panic!("expected the request with the group filled in");
    };
    let Value::Structure(attributes) = &filled.batch_items[0].payload[1].value else {
        panic!("the attributes are a structure");
    };
    assert_eq!(
        attributes.last().unwrap(),
        &Ttlv::new(Tag::ObjectGroup, Value::TextString("payments".into()))
    );
    let findings = findings.lock().unwrap();
    assert_eq!(findings[0].kind, FindingKind::Filled);
    assert_eq!(findings[0].message, "Object Group filled in: payments");

    // A group the program wrote is never changed.
    let mut attributes = aes(256, "payments-1");
    attributes.push(Ttlv::new(
        Tag::ObjectGroup,
        Value::TextString("mine".into()),
    ));
    assert_eq!(
        guard.decide(&message(vec![create(attributes)])),
        Verdict::Send
    );
}

#[test]
fn warn_reports_and_sends() {
    let (guard, findings) = watched(Mode::Enforce);
    let request = message(vec![RequestBatchItem::new(
        Operation::Hash,
        vec![Ttlv::structure(
            Tag::CryptographicParameters,
            vec![enumeration(Tag::HashingAlgorithm, 4)],
        )],
    )]);
    assert_eq!(guard.decide(&request), Verdict::Send);
    let findings = findings.lock().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, FindingKind::Warned);
    assert_eq!(
        findings[0].message,
        "Hashing Algorithm SHA-1 is discouraged"
    );
}

#[test]
fn warn_mode_sends_everything_and_reports_what_it_would_have_done() {
    let (guard, findings) = watched(Mode::Warn);
    let mut attributes = aes(256, "payments-1");
    attributes[0] = enumeration(
        Tag::CryptographicAlgorithm,
        CryptographicAlgorithm::Des.value(),
    );
    assert_eq!(
        guard.decide(&message(vec![create(attributes)])),
        Verdict::Send
    );
    let findings = findings.lock().unwrap();
    let kinds: Vec<_> = findings.iter().map(|f| (f.kind, f.enforced)).collect();
    assert_eq!(
        kinds,
        [(FindingKind::Filled, false), (FindingKind::Refused, false)]
    );
}

#[test]
fn off_sends_everything_and_reports_nothing() {
    let (guard, findings) = watched(Mode::Off);
    let mut attributes = aes(256, "payments-1");
    attributes[0] = enumeration(
        Tag::CryptographicAlgorithm,
        CryptographicAlgorithm::Des.value(),
    );
    assert_eq!(
        guard.decide(&message(vec![create(attributes)])),
        Verdict::Send
    );
    assert!(findings.lock().unwrap().is_empty());
    guard.set_mode(Mode::Enforce);
    assert_eq!(guard.mode(), Mode::Enforce);
}

#[test]
fn when_limits_a_rule_to_requests_whose_other_field_has_a_value() {
    let policy = Policy::from_yaml(
        "
format: 1
name: rsa
rules:
  - rule: rsa-3072
    operations: [Create Key Pair]
    when:
      Cryptographic Algorithm: RSA
    field: Cryptographic Length
    allow: {at_least: 3072}
",
    )
    .unwrap();
    let guard = guard(policy, Mode::Enforce);
    let pair = |algorithm: CryptographicAlgorithm, length: i32| {
        message(vec![RequestBatchItem::new(
            Operation::CreateKeyPair,
            vec![Ttlv::structure(
                Tag::CommonAttributes,
                vec![
                    enumeration(Tag::CryptographicAlgorithm, algorithm.value()),
                    Ttlv::new(Tag::CryptographicLength, Value::Integer(length)),
                ],
            )],
        )])
    };
    assert_eq!(
        guard.decide(&pair(CryptographicAlgorithm::Ecdsa, 256)),
        Verdict::Send
    );
    assert_eq!(
        guard.decide(&pair(CryptographicAlgorithm::Rsa, 4096)),
        Verdict::Send
    );
    let reason = refusal(guard.decide(&pair(CryptographicAlgorithm::Rsa, 2048)));
    assert!(
        reason.contains("Cryptographic Length 2048 is not allowed"),
        "{reason}"
    );
}

#[test]
fn a_batch_is_refused_whole_by_any_of_its_items() {
    let guard = guard(policy(), Mode::Enforce);
    let reason = refusal(guard.decide(&message(vec![
        create(aes(256, "orders-1")),
        create(aes(128, "orders-2")),
    ])));
    assert!(reason.contains("aes-256"), "{reason}");
}

#[test]
fn a_new_policy_applies_to_the_requests_sent_after_it() {
    let guard = guard(policy(), Mode::Enforce);
    let hook = guard.hook();
    let request = message(vec![create(aes(128, "orders-1"))]);
    assert!(matches!(hook(&request), Verdict::Refuse(_)));
    guard.set_policy(Policy::from_yaml("format: 1\nname: open\n").unwrap());
    assert_eq!(hook(&request), Verdict::Send);
    assert_eq!(guard.policies()[0].name(), "open");
}

#[test]
fn every_mistake_is_refused_with_where_it_is() {
    let cases = [
        (
            "format: 2\nname: x\n",
            "line 1, column 9: format: this library reads format 1, not \"2\"",
        ),
        ("format: 1\n", "name: required"),
        (
            "format: 1\nname: x\nrule: []\n",
            "line 3, column 1: rule: the format has no such key",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Cryptographic Algoritm\n    deny: DES\n",
            "line 5, column 12: rules[0].field: \"Cryptographic Algoritm\" is not a field of the specification",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Cryptographic Algorithm\n    deny: [DES, Des]\n",
            "line 6, column 17: rules[0].deny: \"Des\" is not a value of Cryptographic Algorithm",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Cryptographic Algorithm\n    deny: DES\n    warn: DES\n",
            "rules[0]: a rule says what it does with one of allow, deny, warn, require, fill; this one has deny and warn",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Cryptographic Algorithm\n",
            "this one has none",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Name\n    deny: x\n  - rule: a\n    field: Name\n    require: true\n",
            "rules[1]: a second rule \"a\"",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    operations: Crate\n    field: Name\n    require: true\n",
            "\"Crate\" is not an Operation of the specification",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Cryptographic Algorithm\n    allow: {at_least: 3}\n",
            "Cryptographic Algorithm is not a number",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Name\n    fill: x\n",
            "a Name is unique: it cannot be filled in",
        ),
        (
            "format: 1\nname: x\nrecipes:\n  k:\n    object_type: Symmetric Key\n    attributes:\n      Cryptographic Length: long\n",
            "recipes.k.attributes.Cryptographic Length: Cryptographic Length is not an attribute a policy can set",
        ),
        (
            "format: 1\nname: x\nrecipes:\n  k:\n    object_type: Symmetric Key\n    private_key_attributes:\n      Cryptographic Length: 1\n",
            "private_key_attributes and public_key_attributes are for a Key Pair",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Initial Date\n    fill: 1\n",
            "the Initial Date cannot be filled in",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Object Group\n    fill: []\n",
            "rules[0].fill: at least one value",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: \"\"\n    field: Object Group\n    require: true\n",
            "rules[0].rule: a rule has a name",
        ),
        (
            "format: 1\nname: &a x\n",
            "anchors (`&name`) are not allowed",
        ),
        (
            "format: 1\nname: x\nname: y\n",
            "line 3, column 1: name: the key is given twice",
        ),
        (
            "format: 1\nname: x\n---\nformat: 1\n",
            "a policy file holds one document",
        ),
    ];
    for (text, expected) in cases {
        let problem = invalid(text);
        assert!(
            problem.contains(expected),
            "{text}\n  gave: {problem}\n  expected: {expected}"
        );
    }
}

#[test]
fn a_recipe_its_own_rules_refuse_makes_the_policy_invalid() {
    let text = PAYMENTS.replace(
        "Cryptographic Length: 256\n      Cryptographic Usage",
        "Cryptographic Length: 128\n      Cryptographic Usage",
    );
    let problem = invalid(&text);
    assert_eq!(
        problem,
        "line 4, column 3: recipes.payments-dek: its own rules refuse it in KMIP 2.0: rule \"aes-256\": Cryptographic Length 128 is not allowed (allowed: at least 256)"
    );
}

#[test]
fn a_recipe_says_how_often_its_key_is_rotated() {
    let recipe = |object_type: &str, every: &str| {
        Policy::from_yaml(&format!(
            "format: 1\nname: p\nrecipes:\n  k:\n    object_type: {object_type}\n    {every}\n"
        ))
    };
    let seconds = |every: &str| {
        let policy = recipe("Symmetric Key", every).unwrap();
        policy.recipes()[0].rotate_every().map(|e| e.as_secs())
    };
    assert_eq!(seconds("attributes: {}"), None);
    assert_eq!(seconds("rotate_every: 90 days"), Some(7_776_000));
    assert_eq!(seconds("rotate_every: 1 day"), Some(86_400));
    assert_eq!(seconds("rotate_every: 12 hours"), Some(43_200));
    let most = Some(106_751 * 86_400);
    assert_eq!(seconds("rotate_every: 106751 days"), most);
    assert_eq!(seconds("rotate_every: 2562024 hours"), most);
    for wrong in [
        "0 days",
        "-1 days",
        "+1 days",
        "90",
        "90days",
        "90  days",
        "1.5 days",
        "90 Days",
        "3 months",
        "days",
        "4294967296 days",
        "106752 days",
        "2562025 hours",
        "1 day 2 hours",
    ] {
        let error = recipe("Symmetric Key", &format!("rotate_every: {wrong}")).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "not a valid policy: line 6, column 19: recipes.k.rotate_every: {wrong:?}: a whole number, 1 or more, then one space and days or hours (90 days), and at most 106751 days"
            )
        );
    }
    let error = recipe("Symmetric Key", "rotate_every: [90 days]").unwrap_err();
    assert!(error.to_string().contains("a text"), "{error}");
    let error = recipe("Secret Data", "rotate_every: 90 days").unwrap_err();
    assert!(error.to_string().contains("line 6, column 19"), "{error}");
    assert!(error.to_string().contains("Secret Data"), "{error}");
    assert!(recipe("Key Pair", "rotate_every: 90 days").is_ok());
}

#[test]
fn a_policy_file_is_read_from_disk() {
    let error = Policy::from_file("/nonexistent/policy.yaml").unwrap_err();
    assert!(matches!(error, PolicyError::Io(_)));
    assert!(
        error
            .to_string()
            .starts_with("the policy could not be read: ")
    );
}

/// Every YAML example of the reference of the format is a valid policy, or
/// a valid part of one: the page cannot show what the library refuses.
#[test]
fn every_example_of_the_reference_of_the_format_is_valid() {
    let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/agility/policy-format.md");
    // A checkout on Windows may end its lines with "\r\n".
    let text = std::fs::read_to_string(page).unwrap().replace("\r\n", "\n");
    let mut blocks = 0;
    for block in text.split("```yaml\n").skip(1) {
        let block = block.split("```").next().unwrap();
        let header = "format: 1\nname: example\n";
        // A whole policy that names its schema first (docs/editors.md).
        let whole = if block.starts_with("format:") || block.starts_with("# yaml-language-server:")
        {
            block.to_string()
        } else if block.starts_with("recipes:") || block.starts_with("rules:") {
            format!("{header}{block}")
        } else if block.trim_start().starts_with("# ") || block.starts_with("  - rule:") {
            format!("{header}rules:\n{block}")
        } else {
            panic!("a block of the page this test does not know how to read:\n{block}");
        };
        if let Err(error) = Policy::from_yaml(&whole) {
            panic!("{error}\n{whole}");
        }
        blocks += 1;
    }
    assert!(blocks >= 9, "{blocks} blocks");
}

/// A policy of a few rules, for the tests below.
fn rules(text: &str) -> Guard {
    let policy = Policy::from_yaml(&format!("format: 1\nname: test\nrules:\n{text}"))
        .unwrap_or_else(|error| panic!("{error}"));
    guard(policy, Mode::Enforce)
}

fn create_in(version: Version, attributes: Vec<Ttlv>) -> RequestMessage {
    RequestMessage::new(version, vec![create(attributes)])
}

#[test]
fn a_rule_on_name_reads_its_text_in_every_version() {
    let guard = rules(
        "  - rule: prefix\n    operations: [Create]\n    field: Name\n    allow: [payments-*]\n",
    );
    let text_name = |text: &str| Ttlv::new(Tag::Name, Value::TextString(text.into()));
    for (version, named) in [
        (Version::V2_0, name("payments-1")),
        (Version::V2_1, name("payments-1")),
        (Version::V3_0, text_name("payments-1")),
    ] {
        assert_eq!(
            guard.decide(&create_in(version, vec![named])),
            Verdict::Send,
            "{version}"
        );
    }
    for (version, named) in [
        (Version::V2_1, name("orders-1")),
        (Version::V3_0, text_name("orders-1")),
    ] {
        let reason = refusal(guard.decide(&create_in(version, vec![named])));
        assert!(
            reason.contains("Name orders-1 is not allowed"),
            "{version}: {reason}"
        );
    }

    let guard = rules(
        "  - rule: no-test\n    field: Cryptographic Length\n    when:\n      Name: test-*\n    allow: {at_least: 256}\n",
    );
    let request = create_in(Version::V2_1, aes(128, "test-1"));
    assert!(matches!(guard.decide(&request), Verdict::Refuse(_)));
    assert_eq!(
        guard.decide(&create_in(Version::V2_1, aes(128, "prod-1"))),
        Verdict::Send
    );
}

#[test]
fn nothing_is_filled_in_a_search() {
    let guard = rules("  - rule: group\n    field: Object Group\n    fill: payments\n");
    let locate = message(vec![RequestBatchItem::new(
        Operation::Locate,
        vec![Ttlv::structure(Tag::Attributes, vec![name("payments-old")])],
    )]);
    assert_eq!(guard.decide(&locate), Verdict::Send);
    assert!(matches!(
        guard.decide(&message(vec![create(aes(256, "x"))])),
        Verdict::Fill(_)
    ));
}

#[test]
fn a_value_the_version_does_not_have_is_not_filled_in() {
    let guard = rules(
        "  - rule: pq\n    operations: [Create]\n    field: Cryptographic Algorithm\n    fill: ML-KEM-768\n",
    );
    let bare = |version| {
        create_in(
            version,
            vec![Ttlv::new(Tag::CryptographicLength, Value::Integer(256))],
        )
    };
    assert_eq!(guard.decide(&bare(Version::V2_1)), Verdict::Send);
    assert!(matches!(
        guard.decide(&bare(Version::V3_0)),
        Verdict::Fill(_)
    ));
}

#[test]
fn warn_mode_reports_every_rule_past_a_refusal() {
    let guard = rules(
        "  - rule: d1\n    field: Cryptographic Algorithm\n    deny: DES\n  - rule: d2\n    field: Cryptographic Length\n    deny: 56\n  - rule: w\n    field: Cryptographic Length\n    warn: 56\n",
    );
    guard.set_mode(Mode::Warn);
    let found = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&found);
    guard.on_finding(move |finding| kept.lock().unwrap().push(finding.rule.clone()));
    let mut attributes = aes(56, "x");
    attributes[0] = enumeration(
        Tag::CryptographicAlgorithm,
        CryptographicAlgorithm::Des.value(),
    );
    assert_eq!(
        guard.decide(&message(vec![create(attributes)])),
        Verdict::Send
    );
    let mut found = found.lock().unwrap().clone();
    found.sort();
    assert_eq!(found, ["d1", "d2", "w"]);
}

#[test]
fn a_field_filled_in_a_refused_request_is_reported_as_not_enforced() {
    let (guard, findings) = watched(Mode::Enforce);
    let mut attributes = aes(256, "payments-1");
    attributes[0] = enumeration(
        Tag::CryptographicAlgorithm,
        CryptographicAlgorithm::Des.value(),
    );
    assert!(matches!(
        guard.decide(&message(vec![create(attributes)])),
        Verdict::Refuse(_)
    ));
    let findings = findings.lock().unwrap();
    let filled = findings
        .iter()
        .find(|f| f.kind == FindingKind::Filled)
        .unwrap();
    assert!(!filled.enforced);
}

#[test]
fn values_have_the_type_of_their_field() {
    // Object Group is a text: "2019" is the text, not a number.
    let guard = rules("  - rule: g\n    field: Object Group\n    deny: [\"2019\"]\n");
    let mut attributes = aes(256, "x");
    attributes.push(Ttlv::new(
        Tag::ObjectGroup,
        Value::TextString("2019".into()),
    ));
    assert!(matches!(
        guard.decide(&message(vec![create(attributes)])),
        Verdict::Refuse(_)
    ));

    let mistakes = [
        (
            "field: Cryptographic Length\n    allow: [256, abc]",
            "Cryptographic Length is a number, not \"abc\"",
        ),
        (
            "field: Rotate Automatic\n    allow: True",
            "Rotate Automatic is true or false, not \"True\"",
        ),
        (
            "field: Object Group\n    allow: {at_least: 1}",
            "Object Group is not a number",
        ),
        (
            "field: Cryptographic Length\n    allow: {at_least: 300, at_most: 100}",
            "nothing is in it",
        ),
        (
            "operations: []\n    field: Name\n    require: true",
            "an empty list",
        ),
        (
            "field: Cryptographic Algorithm\n    deny: []",
            "at least one value",
        ),
    ];
    for (rule, expected) in mistakes {
        let text = format!("format: 1\nname: x\nrules:\n  - rule: a\n    {rule}\n");
        let problem = invalid(&text);
        assert!(problem.contains(expected), "{rule}\n  gave: {problem}");
    }
}

#[test]
fn a_recipe_makes_what_create_makes_and_sets_what_the_program_may() {
    let recipe = |body: &str| format!("format: 1\nname: x\nrecipes:\n  k:\n{body}");
    let mistakes = [
        (
            "    object_type: Private Key\n",
            "a recipe makes a \"Symmetric Key\"",
        ),
        (
            "    object_type: Symmetric Key\n    attributes:\n      State: Active\n",
            "the server sets the state",
        ),
        (
            "    object_type: Symmetric Key\n    attributes:\n      Cryptographic Usage Mask: []\n",
            "at least one value",
        ),
    ];
    for (body, expected) in mistakes {
        let problem = invalid(&recipe(body));
        assert!(problem.contains(expected), "{body}\n  gave: {problem}");
    }
}

#[test]
fn a_recipe_is_checked_as_the_request_it_makes() {
    // What a recipe leaves out and a rule requires.
    let problem = invalid(
        "format: 1\nname: x\nrecipes:\n  k:\n    object_type: Symmetric Key\n    attributes:\n      Cryptographic Algorithm: AES\nrules:\n  - rule: usage\n    operations: [Create]\n    field: Cryptographic Usage Mask\n    require: true\n",
    );
    assert!(
        problem.contains("rule \"usage\": Cryptographic Usage Mask is required"),
        "{problem}"
    );
    // What a rule fills in and another refuses.
    let problem = invalid(
        "format: 1\nname: x\nrecipes:\n  k:\n    object_type: Symmetric Key\n    attributes:\n      Cryptographic Algorithm: AES\nrules:\n  - rule: short\n    field: Cryptographic Length\n    fill: 128\n  - rule: long\n    field: Cryptographic Length\n    allow: {at_least: 256}\n",
    );
    assert!(problem.contains("rule \"long\""), "{problem}");
    // A rule on the name is the request's: the program names the key.
    Policy::from_yaml(
        "format: 1\nname: x\nrecipes:\n  k:\n    object_type: Symmetric Key\n    attributes:\n      Cryptographic Algorithm: AES\nrules:\n  - rule: prefix\n    field: Name\n    allow: payments-*\n",
    )
    .unwrap();
}

#[test]
fn a_rule_for_one_key_of_a_pair_looks_at_that_key_only() {
    Policy::from_yaml(
        "
format: 1
name: x
recipes:
  signing:
    object_type: Key Pair
    attributes:
      Cryptographic Algorithm: ECDSA
      Cryptographic Length: 256
    private_key_attributes:
      Cryptographic Usage Mask: Sign
    public_key_attributes:
      Cryptographic Usage Mask: Verify
rules:
  - rule: public-usage
    object_types: [Public Key]
    field: Cryptographic Usage Mask
    allow: [Verify, Encrypt]
  - rule: private-usage
    object_types: [Private Key]
    field: Cryptographic Usage Mask
    allow: [Sign, Decrypt]
",
    )
    .unwrap_or_else(|error| panic!("{error}"));
}

#[test]
fn the_limits_of_the_yaml_hold() {
    let big = format!("format: 1\nname: x\n# {}\n", "a".repeat(256 * 1024));
    assert!(invalid(&big).contains("at most 262144"));
    let deep = "format: 1\nname: x\nrules:\n  - rule: a\n    when:\n      Name:\n        - [x]\n";
    assert!(
        invalid(deep).contains("nested too deep"),
        "{}",
        invalid(deep)
    );
    let long = format!(
        "format: 1\nname: x\nrules:\n  - rule: a\n    field: Name\n    deny: [{}]\n",
        vec!["x"; 1025].join(", ")
    );
    assert!(invalid(&long).contains("at most 1024 items"));
    assert!(invalid("format: 1\nname: !!str x\n").contains("tags"));
    assert!(invalid("format: 1\nname: &n x\nrules: *n\n").contains("not allowed"));
}

#[test]
fn the_error_shown_in_the_format_is_the_one_given() {
    let format = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/agility/policy-format.md"
    ))
    .unwrap();
    let format = format.replace("\r\n", "\n");
    let problem = invalid(
        "format: 1\nname: x\nrules:\n  - rule: modes\n    field: Block Cipher Mode\n    deny: [ECB, ECD]\n",
    );
    assert!(format.contains(&format!("\n{problem}\n")), "{problem}");
}

#[test]
fn a_rule_on_a_rotate_name_reads_its_text_in_every_version() {
    // A structure up to KMIP 2.1, whose text is its Rotate Name Value.
    let guard = rules("  - rule: rotated\n    field: Rotate Name\n    deny: [legacy-*]\n");
    let rotate_name = |text: &str| {
        Ttlv::structure(
            Tag::RotateName,
            vec![
                Ttlv::new(Tag::RotateNameValue, Value::TextString(text.into())),
                enumeration(Tag::RotateNameType, 1),
            ],
        )
    };
    let request = create_in(Version::V2_1, vec![rotate_name("legacy-1")]);
    assert!(matches!(guard.decide(&request), Verdict::Refuse(_)));
    let request = create_in(Version::V2_1, vec![rotate_name("new-1")]);
    assert_eq!(guard.decide(&request), Verdict::Send);
    let text = Ttlv::new(Tag::RotateName, Value::TextString("legacy-2".into()));
    let request = create_in(Version::V3_0, vec![text]);
    assert!(matches!(guard.decide(&request), Verdict::Refuse(_)));
}

#[test]
fn a_field_of_no_known_type_takes_values_of_one_type_and_no_range() {
    // Application Data, in Application Specific Information: its type is
    // not known alone. A number is compared with a text as it is written.
    let guard = rules("  - rule: data\n    field: Application Data\n    deny: [\"1234\"]\n");
    let information = |data: &str| {
        Ttlv::structure(
            Tag::ApplicationSpecificInformation,
            vec![
                Ttlv::new(Tag::ApplicationNamespace, Value::TextString("app".into())),
                Ttlv::new(Tag::ApplicationData, Value::TextString(data.into())),
            ],
        )
    };
    let request = message(vec![create(vec![information("1234")])]);
    assert!(matches!(guard.decide(&request), Verdict::Refuse(_)));
    let request = message(vec![create(vec![information("12345")])]);
    assert_eq!(guard.decide(&request), Verdict::Send);
    // As it is written: with its zeros.
    let guard = rules("  - rule: data\n    field: Application Data\n    allow: [\"007\", 8]\n");
    for (data, allowed) in [("007", true), ("7", false), ("8", true)] {
        let request = message(vec![create(vec![information(data)])]);
        assert_eq!(guard.decide(&request) == Verdict::Send, allowed, "{data}");
    }

    let mistakes = [
        (
            "field: Application Data\n    deny: [4, abc]",
            "\"abc\" is not of the type of \"4\"",
        ),
        (
            "field: Application Data\n    allow: {at_least: 1}",
            "the library does not know the type of Application Data",
        ),
        // Tag Length is read inside Cryptographic Parameters: a number.
        (
            "field: Tag Length\n    deny: [4, 8b]",
            "Tag Length is a number, not \"8b\"",
        ),
    ];
    for (rule, expected) in mistakes {
        let text = format!("format: 1\nname: x\nrules:\n  - rule: a\n    {rule}\n");
        let problem = invalid(&text);
        assert!(problem.contains(expected), "{rule}\n  gave: {problem}");
    }
    rules("  - rule: tag\n    field: Tag Length\n    allow: {at_least: 12}\n");
}

#[test]
fn a_fill_for_one_key_of_a_pair_goes_in_that_key_s_attributes() {
    let guard = rules(
        "  - rule: private-sign\n    object_types: [Private Key]\n    field: Cryptographic Usage Mask\n    fill: [Sign]\n",
    );
    let usage = |bits: i32| Ttlv::new(Tag::CryptographicUsageMask, Value::Integer(bits));
    let pair = RequestBatchItem::new(
        Operation::CreateKeyPair,
        vec![
            Ttlv::structure(Tag::CommonAttributes, Vec::new()),
            Ttlv::structure(Tag::PrivateKeyAttributes, Vec::new()),
            // Verify, on the public key only: not the private key's.
            Ttlv::structure(Tag::PublicKeyAttributes, vec![usage(2)]),
        ],
    );
    let Verdict::Fill(filled) = guard.decide(&message(vec![pair])) else {
        panic!("expected the private key's usage to be filled in");
    };
    let of = |tag| {
        filled.batch_items[0]
            .payload
            .iter()
            .find(|item| item.tag.known() == Some(tag))
            .map(|item| match &item.value {
                Value::Structure(children) => children.clone(),
                _ => Vec::new(),
            })
            .unwrap()
    };
    // Sign is the bit 1.
    assert_eq!(of(Tag::PrivateKeyAttributes), [usage(1)]);
    assert!(of(Tag::CommonAttributes).is_empty());
    assert_eq!(of(Tag::PublicKeyAttributes), [usage(2)]);
}

#[test]
fn a_policy_has_a_name_and_so_does_a_recipe() {
    let recipe = "format: 1\nname: x\nrecipes:\n  \"\":\n    object_type: Symmetric Key\n";
    assert!(invalid(recipe).contains("a recipe has a name"));
    assert!(invalid("format: 1\nname: \"\"\n").contains("a policy has a name"));
}

/// C cannot hold it: two names would be one there.
#[test]
fn a_name_has_no_zero_character() {
    let policy = |name: &str, recipe: &str, rule: &str| {
        format!(
            "format: 1
name: {name}
recipes:
  {recipe}:
    object_type: Symmetric Key
rules:
  - {{rule: {rule}, field: Cryptographic Algorithm, deny: DES}}
"
        )
    };
    Policy::from_yaml(&policy("a", "b", "c")).unwrap();
    for (text, key, line) in [
        (policy(r#""a\0b""#, "b", "c"), "name", 2),
        (policy("a", r#""a\u0000b""#, "c"), "recipes", 4),
        (policy("a", "b", r#""c\x00""#), "rules[0].rule", 7),
    ] {
        let Err(PolicyError::Invalid(problem)) = Policy::from_yaml(&text) else {
            panic!("{text}")
        };
        assert_eq!(
            (problem.key.as_str(), problem.line),
            (key, line),
            "{problem}"
        );
        assert!(problem.message.contains("zero character"), "{problem}");
    }
}

#[test]
fn a_deprecated_policy_given_to_a_guard_is_not_applied() {
    let deprecated = Policy::from_yaml(&PAYMENTS.replace(
        "name: payments\n",
        "name: payments\nserial: 2\ndeprecated: true\n",
    ))
    .unwrap();
    let des = || {
        let mut attributes = aes(256, "payments-1");
        attributes[0] = enumeration(
            Tag::CryptographicAlgorithm,
            CryptographicAlgorithm::Des.value(),
        );
        message(vec![create(attributes)])
    };
    let check = |guard: &Guard| {
        assert!(guard.policies().is_empty());
        assert_eq!(guard.decide(&des()), Verdict::Send);
    };
    let guard = guard(deprecated.clone(), Mode::Enforce);
    check(&guard);
    let other = rules("  - rule: none\n    field: Object Group\n    deny: [x]\n");
    other.set_policy(deprecated);
    check(&other);
}

#[test]
fn a_rule_on_one_key_of_a_pair_does_not_take_the_name_of_the_other() {
    let text = "format: 1
name: x
rules:
  - rule: private
    object_types: [Private Key]
    names: [secret-*]
    field: Cryptographic Length
    allow: {at_least: 3072}
";
    let guard = guard(Policy::from_yaml(text).unwrap(), Mode::Enforce);
    let pair = |private: &str, public: &str| {
        let length = Ttlv::new(Tag::CryptographicLength, Value::Integer(2048));
        RequestBatchItem::new(
            Operation::CreateKeyPair,
            vec![
                Ttlv::structure(Tag::CommonAttributes, vec![length]),
                Ttlv::structure(Tag::PrivateKeyAttributes, vec![name(private)]),
                Ttlv::structure(Tag::PublicKeyAttributes, vec![name(public)]),
            ],
        )
    };
    let decide = |private, public| guard.decide(&message(vec![pair(private, public)]));
    assert_eq!(decide("plain", "secret-public"), Verdict::Send);
    assert!(refusal(decide("secret-a", "plain")).contains("private"));
}

#[test]
fn a_file_over_the_limit_is_too_long_even_if_it_cuts_a_character() {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("over-the-limit.yaml");
    for start in ["", "a"] {
        std::fs::write(&path, format!("#{start}{}", "\u{f1}".repeat(1024 * 1024))).unwrap();
        match Policy::from_file(&path) {
            Err(PolicyError::Invalid(problem)) => {
                assert!(problem.message.contains("at most"), "{problem}");
            }
            other => panic!("{other:?}"),
        }
    }
}

/// A request of one field, for the rules that look at it.
fn asking(version: Version, operation: Operation, field: Ttlv) -> RequestMessage {
    RequestMessage::new(version, vec![RequestBatchItem::new(operation, vec![field])])
}

#[test]
fn a_rule_on_an_identifier_takes_texts_and_the_names_of_its_enumeration() {
    let of = |field: &str| {
        rules(&format!(
            "  - rule: r\n    field: {field}\n    deny: [root-*, ID Placeholder]\n"
        ))
    };
    let root = |text: &str| Value::Identifier(text.into());
    for (field, tag) in [
        ("Unique Identifier", Tag::UniqueIdentifier),
        ("Public Key Link", Tag::PublicKeyLink),
    ] {
        let decide = |value| {
            let request = asking(Version::V3_0, Operation::Get, Ttlv::new(tag, value));
            of(field).decide(&request)
        };
        assert!(refusal(decide(root("root-1"))).contains("root-1 is denied"));
        let placeholder = refusal(decide(Value::Enumeration(1)));
        assert!(placeholder.contains("ID Placeholder"), "{placeholder}");
        assert_eq!(decide(root("key-1")), Verdict::Send);
    }
    let text = Ttlv::new(Tag::UniqueIdentifier, Value::TextString("root-1".into()));
    let request = asking(Version::V2_1, Operation::Get, text);
    refusal(of("Unique Identifier").decide(&request));
}

#[test]
fn a_rule_on_an_attribute_reference_takes_the_names_of_the_attributes() {
    let reference = |tag: Tag| {
        let field = enumeration(Tag::AttributeReference, tag.value());
        asking(Version::V2_1, Operation::DeleteAttribute, field)
    };
    let deny = rules("  - rule: r\n    field: Attribute Reference\n    deny: [Name]\n");
    assert!(refusal(deny.decide(&reference(Tag::Name))).contains("Attribute Reference Name"));
    assert_eq!(deny.decide(&reference(Tag::Comment)), Verdict::Send);
    let allow = rules("  - rule: r\n    field: Attribute Reference\n    allow: [Name]\n");
    assert_eq!(allow.decide(&reference(Tag::Name)), Verdict::Send);
}

/// A structure up to KMIP 2.1 and a text in 3.0.
#[test]
fn a_rotate_name_is_set_and_filled_in_as_the_version_writes_it() {
    let recipe = "format: 1\nname: x\nrecipes:\n  k:\n    object_type: Symmetric Key\n    attributes: {Cryptographic Algorithm: AES, Rotate Name: payments}\n";
    let guard = guard(Policy::from_yaml(recipe).unwrap(), Mode::Enforce);
    for version in [Version::V2_1, Version::V3_0] {
        let request = guard.key_request("k", "a", version).unwrap();
        let kmipkit_agility::KeyRequest::Object(request) = request else {
            panic!("{request:?}")
        };
        let name = kmipkit::protocol::attributes::RotateName::new("payments");
        let name = kmipkit::protocol::attributes::Attribute::RotateName(name);
        assert!(request.attributes.contains(&name));
        let filling = rules("  - rule: r\n    field: Rotate Name\n    fill: payments\n");
        filling.set_tag(kmipkit_agility::PolicyTag::Off);
        let filled = create_in(version, vec![name.encode(version).unwrap()]);
        assert_eq!(
            filling.decide(&create_in(version, vec![])),
            Verdict::Fill(filled)
        );
    }
    assert!(guard.key_request("k", "a", Version::V2_0).is_err());
    // Object Group is not in 3.0, and 2.1 has both.
    Policy::from_yaml(&recipe.replace("Rotate", "Object Group: g, Rotate")).unwrap();
}

#[test]
fn a_deprecated_policy_takes_no_floor_with_it() {
    let floor = "format: 1\nname: floor\nrules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n    deny: DES\n";
    let floor = Policy::from_yaml(floor).unwrap();
    let outside = Policy::from_yaml("format: 1\nname: payments\ndeprecated: true\n").unwrap();
    let guard = Guard::new(outside.under(&floor).unwrap(), Mode::Enforce);
    assert_eq!(guard.policies()[0].name(), "floor");
    let item = RequestBatchItem::new(
        Operation::Create,
        vec![Ttlv::structure(
            Tag::Attributes,
            vec![Ttlv::new(
                Tag::CryptographicAlgorithm,
                Value::Enumeration(CryptographicAlgorithm::Des.value()),
            )],
        )],
    );
    let message = RequestMessage::new(Version::V2_1, vec![item]);
    assert!(matches!(guard.decide(&message), Verdict::Refuse(_)));
}

#[test]
fn a_password_is_not_said() {
    let text = "format: 1
name: credentials
rules:
  - rule: some
    field: Password
    EFFECT: \"*\"
";
    let payload = vec![Ttlv::structure(
        Tag::CredentialValue,
        vec![Ttlv::new(
            Tag::Password,
            Value::TextString("correct horse".into()),
        )],
    )];
    let item = RequestBatchItem::new(Operation::CreateCredential, payload);
    let message = RequestMessage::new(Version::V3_0, vec![item]);
    for effect in ["warn", "deny"] {
        let policy = Policy::from_yaml(&text.replace("EFFECT", effect)).unwrap();
        let guard = guard(policy, Mode::Enforce);
        let found = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&found);
        guard.on_finding(move |finding| into.lock().unwrap().push(format!("{finding:?}")));
        let verdict = format!("{:?}", guard.decide(&message));
        let said = format!("{verdict} {:?}", found.lock().unwrap());
        assert!(said.contains("Password (hidden)"), "{said}");
        assert!(!said.contains("horse"), "{said}");
    }
}

#[test]
fn a_pair_has_one_algorithm_and_one_length() {
    let text = "format: 1
name: pairs
recipes:
  signing:
    object_type: Key Pair
    private_key_attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
    public_key_attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 2048}
";
    let error = Policy::from_yaml(text).unwrap_err().to_string();
    assert!(error.contains("one Cryptographic Length"), "{error}");
    assert!(Policy::from_yaml(&text.replace("2048", "3072")).is_ok());
}

#[test]
fn a_rule_on_the_text_of_a_name_waits_for_the_name() {
    let text = "format: 1
name: names
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
rules:
  - rule: pay
    field: Name Value
    allow: pay-*
";
    assert!(Policy::from_yaml(text).is_ok());
}

#[test]
fn a_name_has_a_limit() {
    let text = |length| format!("format: 1\nname: {}\n", "n".repeat(length));
    assert!(Policy::from_yaml(&text(1024)).is_ok());
    let error = Policy::from_yaml(&text(1025)).unwrap_err().to_string();
    assert!(error.contains("at most 1024"), "{error}");
}

/// Every form of value, with each effect that takes it: what it lets pass
/// and what it refuses.
#[test]
fn each_form_of_value_is_accepted_and_refused() {
    let algorithm = |value: u32| enumeration(Tag::CryptographicAlgorithm, value);
    let aes = || algorithm(CryptographicAlgorithm::Aes.value());
    let des = || algorithm(CryptographicAlgorithm::Des.value());
    let length = |value| Ttlv::new(Tag::CryptographicLength, Value::Integer(value));
    let usage = |bits| Ttlv::new(Tag::CryptographicUsageMask, Value::Integer(bits));
    let rotate = |flag| Ttlv::new(Tag::RotateAutomatic, Value::Boolean(flag));
    let group = |text: &str| Ttlv::new(Tag::ObjectGroup, Value::TextString(text.into()));
    let interval = |seconds| Ttlv::new(Tag::RotateInterval, Value::Interval(seconds));
    let until = |seconds| Ttlv::new(Tag::ProtectStopDate, Value::DateTime(seconds));
    // The field and effect, the attributes that pass, those that do not and
    // what the refusal says.
    type Fields = Vec<Ttlv>;
    /// A rule, what it lets pass, and what it refuses and why.
    type Case = (&'static str, Vec<Fields>, Vec<(Fields, &'static str)>);
    let cases: Vec<Case> = vec![
        (
            "field: Cryptographic Algorithm\n    allow: [AES, ChaCha20]",
            // Without the field there is nothing to refuse.
            vec![vec![aes()], vec![]],
            vec![
                (vec![des()], "DES is not allowed (allowed: AES, ChaCha20)"),
                // One of two values is enough.
                (vec![aes(), des()], "DES is not allowed"),
                (vec![algorithm(0x8123_4567)], "0x81234567 is not allowed"),
            ],
        ),
        (
            "field: Cryptographic Algorithm\n    deny: DES",
            vec![vec![aes()], vec![]],
            vec![(vec![aes(), des()], "DES is denied")],
        ),
        (
            "field: Cryptographic Usage Mask\n    allow: [Encrypt, Decrypt]",
            vec![vec![usage(4)], vec![usage(4 | 8)], vec![usage(0)]],
            vec![(vec![usage(4 | 1)], "[Sign, Encrypt] is not allowed")],
        ),
        (
            "field: Cryptographic Usage Mask\n    deny: [Sign, Verify]",
            vec![vec![usage(4 | 8)], vec![usage(0)]],
            vec![(vec![usage(4 | 2)], "[Verify, Encrypt] is denied")],
        ),
        (
            "field: Cryptographic Length\n    allow: [128, 256]",
            vec![vec![length(128)], vec![length(256)]],
            vec![(vec![length(192)], "192 is not allowed (allowed: 128, 256)")],
        ),
        (
            "field: Cryptographic Length\n    deny: [128, 192]",
            vec![vec![length(256)]],
            vec![(vec![length(192)], "192 is denied")],
        ),
        (
            "field: Cryptographic Length\n    allow: {at_least: 128, at_most: 256}",
            vec![vec![length(128)], vec![length(256)]],
            vec![
                (
                    vec![length(127)],
                    "127 is not allowed (allowed: from 128 to 256)",
                ),
                (vec![length(257)], "257 is not allowed"),
            ],
        ),
        (
            "field: Cryptographic Length\n    allow: {at_most: 256}",
            vec![vec![length(256)]],
            vec![(
                vec![length(257)],
                "257 is not allowed (allowed: at most 256)",
            )],
        ),
        (
            "field: Cryptographic Length\n    deny: {at_most: 2047}",
            vec![vec![length(2048)]],
            vec![(vec![length(2047)], "2047 is denied")],
        ),
        // A number of another type.
        (
            "field: Rotate Interval\n    allow: {at_most: 86400}",
            vec![vec![interval(86_400)]],
            vec![(vec![interval(86_401)], "86401 is not allowed")],
        ),
        (
            "field: Protect Stop Date\n    deny: {at_least: 5000000000}",
            vec![vec![until(4_999_999_999)]],
            vec![(vec![until(5_000_000_000)], "5000000000 is denied")],
        ),
        (
            "field: Rotate Automatic\n    allow: false",
            vec![vec![rotate(false)]],
            vec![(
                vec![rotate(true)],
                "Rotate Automatic true is not allowed (allowed: false)",
            )],
        ),
        (
            "field: Rotate Automatic\n    deny: [false]",
            vec![vec![rotate(true)]],
            vec![(vec![rotate(false)], "Rotate Automatic false is denied")],
        ),
        (
            "field: Object Group\n    allow: [payments, pay-*]",
            vec![vec![group("payments")], vec![group("pay-1")]],
            vec![(
                vec![group("payments-1")],
                "Object Group payments-1 is not allowed (allowed: payments, pay-*)",
            )],
        ),
        (
            "field: Object Group\n    deny: [test-*]",
            vec![vec![group("a-test-1")]],
            vec![(vec![group("test-1")], "Object Group test-1 is denied")],
        ),
        (
            "field: Object Group\n    require: true",
            vec![vec![group("any")]],
            vec![(vec![aes()], "Object Group is required")],
        ),
    ];
    for (rule, passes, refuses) in cases {
        let guard = rules(&format!("  - rule: r\n    {rule}\n"));
        for attributes in passes {
            let request = message(vec![create(attributes)]);
            assert_eq!(guard.decide(&request), Verdict::Send, "{rule}\n{request:?}");
        }
        for (attributes, says) in refuses {
            let reason = refusal(guard.decide(&message(vec![create(attributes)])));
            assert!(
                reason.contains(says),
                "{rule}\n  gave: {reason}\n  expected: {says}"
            );
        }
    }
}

/// A rule that denies DES everywhere but in its scope: each key of the
/// scope, with a request in it and others out of it.
#[test]
fn each_key_of_the_scope_limits_the_rule() {
    let des = || {
        enumeration(
            Tag::CryptographicAlgorithm,
            CryptographicAlgorithm::Des.value(),
        )
    };
    let usage = |bits| Ttlv::new(Tag::CryptographicUsageMask, Value::Integer(bits));
    let length = |value| Ttlv::new(Tag::CryptographicLength, Value::Integer(value));
    let of = |operation, object_type: Option<ObjectType>, attributes: Vec<Ttlv>| {
        let mut payload: Vec<Ttlv> = object_type
            .map(|object_type| enumeration(Tag::ObjectType, object_type.value()))
            .into_iter()
            .collect();
        payload.push(Ttlv::structure(Tag::Attributes, attributes));
        RequestBatchItem::new(operation, payload)
    };
    let pair = |attributes: Vec<Ttlv>| {
        let common = Ttlv::structure(Tag::CommonAttributes, attributes);
        RequestBatchItem::new(Operation::CreateKeyPair, vec![common])
    };
    let secret = Some(ObjectType::SecretData);
    let symmetric = Some(ObjectType::SymmetricKey);
    let cases: Vec<(&str, RequestBatchItem, Vec<RequestBatchItem>)> = vec![
        (
            "operations: [Register, Create]",
            of(Operation::Create, symmetric, vec![des()]),
            vec![
                of(Operation::Locate, symmetric, vec![des()]),
                pair(vec![des()]),
            ],
        ),
        (
            "object_types: [Public Key, Symmetric Key]",
            of(Operation::Create, symmetric, vec![des()]),
            vec![
                of(Operation::Create, secret, vec![des()]),
                // It does not say its type.
                of(Operation::Create, None, vec![des()]),
            ],
        ),
        // A Create Key Pair makes both, and says neither.
        (
            "object_types: Private Key",
            pair(vec![des()]),
            vec![of(Operation::Create, symmetric, vec![des()])],
        ),
        (
            "names: [x, pay-*]",
            of(Operation::Create, symmetric, vec![des(), name("pay-1")]),
            vec![
                of(Operation::Create, symmetric, vec![des(), name("orders")]),
                of(Operation::Create, symmetric, vec![des()]),
            ],
        ),
        // Every field of `when` must have one of its values.
        (
            "when:\n      Cryptographic Usage Mask: [Encrypt, Sign]\n      Cryptographic Length: {at_most: 64}",
            of(
                Operation::Create,
                symmetric,
                vec![des(), usage(4 | 8), length(56)],
            ),
            vec![
                of(
                    Operation::Create,
                    symmetric,
                    vec![des(), usage(8), length(56)],
                ),
                of(
                    Operation::Create,
                    symmetric,
                    vec![des(), usage(4), length(65)],
                ),
                of(Operation::Create, symmetric, vec![des(), usage(4)]),
            ],
        ),
    ];
    for (scope, inside, outside) in cases {
        let guard = rules(&format!(
            "  - rule: r\n    {scope}\n    field: Cryptographic Algorithm\n    deny: DES\n"
        ));
        refusal(guard.decide(&message(vec![inside])));
        for item in outside {
            let request = message(vec![item]);
            assert_eq!(
                guard.decide(&request),
                Verdict::Send,
                "{scope}\n{request:?}"
            );
        }
    }
}

#[test]
fn a_field_the_version_does_not_have_is_neither_required_nor_filled_in() {
    // Object Group is of KMIP 2.x.
    let require = rules("  - rule: r\n    field: Object Group\n    require: true\n");
    let fill = rules("  - rule: r\n    field: Object Group\n    fill: payments\n");
    for version in [Version::V2_0, Version::V2_1] {
        refusal(require.decide(&create_in(version, vec![])));
        let filled = fill.decide(&create_in(version, vec![]));
        assert!(matches!(filled, Verdict::Fill(_)), "{version}");
    }
    let request = create_in(Version::V3_0, vec![]);
    assert_eq!(require.decide(&request), Verdict::Send);
    assert_eq!(fill.decide(&request), Verdict::Send);
}

#[test]
fn an_attribute_is_required_of_a_re_key_only_by_a_rule_that_names_it() {
    let re_key = || {
        message(vec![RequestBatchItem::new(
            Operation::ReKey,
            vec![Ttlv::new(
                Tag::UniqueIdentifier,
                Value::TextString("1".into()),
            )],
        )])
    };
    let pair = message(vec![RequestBatchItem::new(
        Operation::ReKeyKeyPair,
        Vec::new(),
    )]);
    let any = rules("  - rule: r\n    field: Object Group\n    require: true\n");
    assert_eq!(any.decide(&re_key()), Verdict::Send);
    assert_eq!(any.decide(&pair), Verdict::Send);
    refusal(any.decide(&message(vec![create(vec![])])));
    let named = rules(
        "  - rule: r\n    operations: [Re-key, Re-key Key Pair]\n    field: Object Group\n    require: true\n",
    );
    refusal(named.decide(&re_key()));
    refusal(named.decide(&pair));
}

/// What the request does not say of the object it makes, and KMIP does.
#[test]
fn a_rule_for_an_object_type_applies_to_what_makes_it_without_saying_so() {
    for (operation, object_type) in [
        (Operation::ReKey, "Symmetric Key"),
        (Operation::Certify, "Certificate"),
        (Operation::ReCertify, "Certificate"),
    ] {
        let request = |attributes| {
            let attributes = Ttlv::structure(Tag::Attributes, attributes);
            asking(Version::V2_1, operation, attributes)
        };
        let old = request(vec![Ttlv::new(
            Tag::ObjectGroup,
            Value::TextString("old".into()),
        )]);
        let rule = |kind: &str, effect: &str| {
            rules(&format!(
                "  - rule: r\n    object_types: [{kind}]\n    field: Object Group\n    {effect}\n"
            ))
        };
        refusal(rule(object_type, "deny: old").decide(&old));
        let other = rule("Private Key", "deny: old");
        assert_eq!(other.decide(&old), Verdict::Send, "{operation:?}");
        // Both renewals copy what they do not say.
        let required = rule(object_type, "require: true").decide(&request(vec![]));
        match operation {
            Operation::Certify => drop(refusal(required)),
            _ => assert_eq!(required, Verdict::Send, "{operation:?}"),
        }
    }
    let fill = rules(
        "  - rule: r\n    object_types: [Symmetric Key]\n    field: Object Group\n    fill: payments\n",
    );
    let request = asking(
        Version::V2_1,
        Operation::ReKey,
        Ttlv::structure(Tag::Attributes, vec![]),
    );
    assert!(matches!(fill.decide(&request), Verdict::Fill(_)));
}

#[test]
fn a_field_is_filled_in_every_request_that_makes_an_object() {
    let guard = rules("  - rule: r\n    field: Object Group\n    fill: payments\n");
    let group = Ttlv::new(Tag::ObjectGroup, Value::TextString("payments".into()));
    for (operation, tag) in [
        (Operation::Create, Tag::Attributes),
        (Operation::Register, Tag::Attributes),
        (Operation::DeriveKey, Tag::Attributes),
        (Operation::ReKey, Tag::Attributes),
        (Operation::Import, Tag::Attributes),
        (Operation::CreateKeyPair, Tag::CommonAttributes),
        (Operation::ReKeyKeyPair, Tag::CommonAttributes),
    ] {
        let asking = |attributes| {
            let attributes = Ttlv::structure(tag, attributes);
            asking(Version::V2_1, operation, attributes)
        };
        let filled = asking(vec![group.clone()]);
        assert_eq!(guard.decide(&asking(vec![])), Verdict::Fill(filled));
        // Without attributes there is nowhere to put it.
        let bare = RequestBatchItem::new(operation, Vec::new());
        assert_eq!(guard.decide(&message(vec![bare])), Verdict::Send);
    }
    // Where no object is made, nothing is added.
    let attributes = Ttlv::structure(Tag::Attributes, Vec::new());
    let request = asking(Version::V2_1, Operation::Validate, attributes);
    assert_eq!(guard.decide(&request), Verdict::Send);
}

#[test]
fn the_rules_are_applied_in_order_and_fills_first() {
    let guard = rules(
        "  - rule: length\n    field: Cryptographic Length\n    allow: {at_least: 256}\n  - rule: first\n    field: Cryptographic Length\n    fill: 128\n  - rule: second\n    field: Cryptographic Length\n    fill: 256\n  - rule: last\n    field: Cryptographic Length\n    deny: 128\n",
    );
    // The first fill is the one that stays, and `length`, written before
    // it, sees what it added; `last` is not reached.
    let reason = refusal(guard.decide(&message(vec![create(vec![])])));
    assert!(reason.contains("rule \"length\""), "{reason}");
    assert!(reason.contains("128 is not allowed"), "{reason}");
}

#[test]
fn a_warning_has_its_reason_and_only_for_the_values_it_lists() {
    let guard = rules(
        "  - rule: short\n    field: Cryptographic Length\n    warn: {at_most: 128}\n    reason: 128 bits are being retired\n",
    );
    let found = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&found);
    guard.on_finding(move |finding| kept.lock().unwrap().push(finding.clone()));
    let request = |length| message(vec![create(aes(length, "x"))]);
    assert_eq!(guard.decide(&request(256)), Verdict::Send);
    assert!(found.lock().unwrap().is_empty());
    assert_eq!(guard.decide(&request(128)), Verdict::Send);
    let found = found.lock().unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].policy, "test");
    assert_eq!(
        found[0].message,
        "Cryptographic Length 128 is discouraged: 128 bits are being retired"
    );
}

/// Each mistake `every_mistake_is_refused_with_where_it_is` does not have,
/// with the whole place: the line, the column and the key.
#[test]
fn a_mistake_says_its_line_its_column_and_its_key() {
    let head = "format: 1\nname: x\n";
    let rule = |body: &str| format!("{head}rules:\n  - rule: a\n    {body}\n");
    let recipe = |body: &str| format!("{head}recipes:\n  k:\n    {body}\n");
    let cases = [
        // The document.
        (String::new(), (0, 0, ""), "the policy is empty"),
        (
            "---\n...\n".into(),
            (2, 1, ""),
            "a policy is a mapping of keys",
        ),
        ("format: [1\n".into(), (2, 1, ""), "not YAML: "),
        ("- x\n".into(), (1, 1, ""), "a policy is a mapping of keys"),
        ("[x]: y\n".into(), (1, 1, ""), "a key is a text"),
        (format!("{head}rules: *r\n"), (3, 8, ""), "not YAML: "),
        ("format: [1]\n".into(), (1, 9, "format"), "a text"),
        (
            format!("{head}serial: -1\n"),
            (3, 9, "serial"),
            "a whole number, 0 or more",
        ),
        (
            format!("{head}serial: 1.5\n"),
            (3, 9, "serial"),
            "a whole number, 0 or more",
        ),
        (
            format!("{head}deprecated: yes\n"),
            (3, 13, "deprecated"),
            "true or false",
        ),
        (
            format!("{head}recipes: [k]\n"),
            (3, 10, "recipes"),
            "a mapping of recipes by name",
        ),
        (
            format!("{head}rules: {{a: b}}\n"),
            (3, 8, "rules"),
            "a list of rules",
        ),
        (
            format!("{head}rules:\n  - x\n"),
            (4, 5, "rules[0]"),
            "a rule is a mapping of keys",
        ),
        // A rule.
        (
            rule("object_types: [Symetric Key]\n    field: Name\n    require: true"),
            (5, 20, "rules[0].object_types"),
            "\"Symetric Key\" is not an Object Type of the specification",
        ),
        (
            rule("names: [[x]]\n    field: Name\n    require: true"),
            (5, 13, "rules[0].names"),
            "a list of texts",
        ),
        (
            rule("names: {a: b}\n    field: Name\n    require: true"),
            (5, 12, "rules[0].names"),
            "a text or a list of texts",
        ),
        (
            rule("when: RSA\n    field: Name\n    require: true"),
            (5, 11, "rules[0].when"),
            "a mapping of fields to their values",
        ),
        (
            rule("when: {Algorithm: RSA}\n    field: Name\n    require: true"),
            (5, 12, "rules[0].when.Algorithm"),
            "\"Algorithm\" is not a field",
        ),
        (
            rule("when: {Cryptographic Length: long}\n    field: Name\n    require: true"),
            (5, 34, "rules[0].when.Cryptographic Length"),
            "Cryptographic Length is a number, not \"long\"",
        ),
        (
            rule("field: Name\n    require: false"),
            (6, 14, "rules[0].require"),
            "require: true",
        ),
        (
            rule("field: Name\n    require: true\n    because: x"),
            (7, 5, "rules[0].because"),
            "the format has no such key",
        ),
        (
            rule("field: Cryptographic Length\n    allow: {at_least: many}"),
            (6, 23, "rules[0].allow.at_least"),
            "a whole number",
        ),
        (
            rule("field: Cryptographic Length\n    allow: {over: 1}"),
            (6, 13, "rules[0].allow.over"),
            "the format has no such key",
        ),
        (
            rule("field: Cryptographic Length\n    allow: {}"),
            (6, 12, "rules[0].allow"),
            "a range has at_least, at_most or both",
        ),
        (
            rule("field: Cryptographic Usage Mask\n    deny: [Encrypt, Encript]"),
            (6, 21, "rules[0].deny"),
            "\"Encript\" is not a value of Cryptographic Usage Mask",
        ),
        (
            rule("field: Cryptographic Algorithm\n    fill: [AES, RSA]"),
            (6, 5, "rules[0].fill"),
            "an enumeration takes one value",
        ),
        (
            rule("field: Object Group\n    fill: [a, b]"),
            (6, 5, "rules[0].fill"),
            "this field takes one value",
        ),
        (
            rule("field: Cryptographic Length\n    fill: long"),
            (6, 5, "rules[0].fill"),
            "not a value of its type",
        ),
        // A recipe.
        (
            recipe("attributes: {}"),
            (5, 5, "recipes.k.object_type"),
            "required",
        ),
        (
            recipe("object_type: Symmetric Key\n    attributes: [AES]"),
            (6, 17, "recipes.k.attributes"),
            "a mapping of attributes",
        ),
        (
            recipe("object_type: Symmetric Key\n    attributes: {Name: a}"),
            (6, 18, "recipes.k.attributes.Name"),
            "a recipe does not name the key",
        ),
        // A date, and a structure.
        (
            recipe("object_type: Symmetric Key\n    attributes: {Activation Date: 1}"),
            (6, 18, "recipes.k.attributes.Activation Date"),
            "not an attribute a policy can set",
        ),
        (
            recipe("object_type: Symmetric Key\n    attributes: {Cryptographic Parameters: x}"),
            (6, 18, "recipes.k.attributes.Cryptographic Parameters"),
            "not an attribute a policy can set",
        ),
        // Object Group is of 2.x and ML-KEM-768 of 3.0.
        (
            recipe(
                "object_type: Key Pair\n    attributes: {Cryptographic Algorithm: ML-KEM-768, Object Group: g}",
            ),
            (4, 3, "recipes.k"),
            "no version of KMIP has all its attributes",
        ),
    ];
    for (text, (line, column, key), says) in cases {
        let Err(PolicyError::Invalid(problem)) = Policy::from_yaml(&text) else {
            panic!("read as valid:\n{text}");
        };
        assert_eq!(
            (problem.line, problem.column, &problem.key[..]),
            (line, column, key),
            "{text}\n  gave: {problem}"
        );
        assert!(
            problem.message.contains(says),
            "{text}\n  gave: {problem}\n  expected: {says}"
        );
    }
}

#[test]
fn a_policy_under_a_floor_keeps_both() {
    let floor = Policy::from_yaml(
        "format: 1\nname: floor\nrules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n    deny: DES\n",
    )
    .unwrap();
    let guard = guard(policy().under(&floor).unwrap(), Mode::Enforce);
    let hash = |algorithm| {
        let field = enumeration(Tag::CryptographicAlgorithm, algorithm);
        asking(Version::V2_1, Operation::Locate, field)
    };
    // The floor's rule, where the policy's own does not apply.
    let reason = refusal(guard.decide(&hash(CryptographicAlgorithm::Des.value())));
    assert!(reason.contains("rule \"floor/no-des\""), "{reason}");
    let request = message(vec![create(aes(128, "x"))]);
    assert!(refusal(guard.decide(&request)).contains("rule \"aes-256\""));
    assert!(guard.policies()[0].recipe("payments-dek").is_some());

    // A recipe below the floor, and a rule with a name of the floor's.
    let weak = "format: 1\nname: weak\nrecipes:\n  k:\n    object_type: Symmetric Key\n    attributes: {Cryptographic Algorithm: DES}\n";
    let problem = Policy::from_yaml(weak).unwrap().under(&floor).unwrap_err();
    assert_eq!(problem.key, "recipes.k");
    assert!(
        problem
            .message
            .starts_with("below the local floor \"floor\": ")
            && problem.message.contains("floor/no-des"),
        "{problem}"
    );
    let named =
        "format: 1\nname: x\nrules:\n  - rule: floor/a\n    field: Name\n    require: true\n";
    let problem = Policy::from_yaml(named).unwrap().under(&floor).unwrap_err();
    assert_eq!(problem.key, "rules");
    assert!(problem.message.contains("floor/a"), "{problem}");
}

#[test]
fn a_file_that_is_not_text_is_an_error_of_reading_with_its_cause() {
    use std::error::Error as _;
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("not-text.yaml");
    std::fs::write(&path, b"format: 1\nname: \xff\n").unwrap();
    let error = Policy::from_file(&path).unwrap_err();
    let PolicyError::Io(cause) = &error else {
        panic!("{error:?}");
    };
    assert_eq!(cause.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.source().is_some());
    let invalid = Policy::from_yaml("format: 2\n").unwrap_err();
    assert!(invalid.source().unwrap().to_string().contains("format"));
}

/// A field that KMIP writes in bytes, or as a large number, is compared too: a
/// rule on it is never passed over.
#[test]
fn a_rule_on_bytes_and_on_a_large_number_is_applied() {
    let register = |modulus: &[u8], exponent: &[u8]| {
        let number = |tag, bytes: &[u8]| Ttlv::new(tag, Value::BigInteger(bytes.to_vec()));
        let material = Ttlv::structure(
            Tag::KeyMaterial,
            vec![
                number(Tag::Modulus, modulus),
                number(Tag::PublicExponent, exponent),
            ],
        );
        let item = RequestBatchItem::new(Operation::Register, vec![material]);
        message(vec![item])
    };
    let guard = rules(
        "  - {rule: three, field: Public Exponent, deny: 3}
  - {rule: seventeen, field: Public Exponent, deny: 0x11}
",
    );
    for (exponent, refused) in [(3, true), (17, true), (1, false), (0x13, false)] {
        let verdict = guard.decide(&register(&[7], &[0, 0, 0, 0, 0, 0, 0, exponent]));
        assert_eq!(matches!(verdict, Verdict::Refuse(_)), refused, "{exponent}");
    }
    let guard = rules("  - {rule: only, field: Public Exponent, allow: 65537}\n");
    assert_eq!(guard.decide(&register(&[7], &[1, 0, 1])), Verdict::Send);
    refusal(guard.decide(&register(&[7], &[3])));

    let encrypt = |bytes: &[u8]| {
        let iv = Ttlv::new(Tag::IvCounterNonce, Value::ByteString(bytes.to_vec()));
        message(vec![RequestBatchItem::new(Operation::Encrypt, vec![iv])])
    };
    let guard = rules("  - {rule: zeros, field: IV/Counter/Nonce, deny: 0x0000}\n");
    let why = refusal(guard.decide(&encrypt(&[0, 0])));
    assert!(why.contains("(hidden) is denied"), "{why}");
    assert_eq!(guard.decide(&encrypt(&[0, 1])), Verdict::Send);
}

/// Each recipe is put through each rule when a policy is read, and again when
/// it is put with others: neither takes long, whatever the policy.
#[test]
fn a_policy_has_so_many_recipes_for_so_many_rules() {
    let policy = |recipes: usize, rules: usize| {
        let mut text = String::from("format: 1\nname: many\nrecipes:\n");
        for number in 0..recipes {
            text += &format!(
                "  r{number}: {{object_type: Symmetric Key, attributes: {{Cryptographic Length: 1}}}}\n"
            );
        }
        text += "rules:\n";
        for number in 0..rules {
            text += &format!(
                "  - {{rule: r{number}, field: Cryptographic Length, warn: {{at_least: 0}}}}\n"
            );
        }
        text
    };
    Policy::from_yaml(&policy(64, 1024)).unwrap();
    let why = invalid(&policy(65, 1024));
    assert!(why.contains("65 recipes and 1024 rules"), "{why}");
}

/// What a request or a policy says is no line of its own, in what the guard
/// tells nor in an error.
#[test]
fn what_a_text_says_stays_on_one_line() {
    let guard = rules("  - {rule: named, field: Name, deny: \"a*\", reason: \"x\\ny\"}\n");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    guard.on_finding(move |finding| sink.lock().unwrap().push(finding.message.clone()));
    let text = "a\r\nanother line\u{1b}[2K\u{2028}";
    let verdict = guard.decide(&message(vec![create(vec![name(text)])]));
    let expected = "Name a\\r\\nanother line\\u{1b}[2K\\u{2028} is denied: x\\ny";
    assert_eq!(*seen.lock().unwrap(), [expected]);
    assert!(refusal(verdict).ends_with(expected));

    for text in [
        "\"a\\n\\e[2K\": 1\n\"a\\n\\e[2K\": 1\n",
        "format: 1\nname: x\n\"a\\n\\e[2K\": 1\n",
        "format: 1\nname: x\nrecipes: {\"a\\n\\e[2K\": {object_type: Key Pair, other: 1}}\n",
    ] {
        let Err(PolicyError::Invalid(problem)) = Policy::from_yaml(text) else {
            panic!("{text}");
        };
        assert!(problem.key.contains("a\\n\\u{1b}[2K"), "{problem:?}");
        assert!(!problem.to_string().contains(char::is_control), "{problem}");
    }
}

/// Bytes and Big Integers are written with digits alone or with letters too: a
/// list has both.
#[test]
fn a_list_of_bytes_may_look_like_numbers() {
    let guard = rules(
        "  - {rule: weak, field: IV/Counter/Nonce, deny: [\"0000000000000001\", \"000000000000000a\", 0x02]}
  - {rule: small, field: Public Exponent, deny: [3, \"0x11\"]}
",
    );
    let encrypt = |bytes: &[u8]| {
        let iv = Ttlv::new(Tag::IvCounterNonce, Value::ByteString(bytes.to_vec()));
        message(vec![RequestBatchItem::new(Operation::Encrypt, vec![iv])])
    };
    for (bytes, refused) in [
        (&[0, 0, 0, 0, 0, 0, 0, 1][..], true),
        (&[0, 0, 0, 0, 0, 0, 0, 10], true),
        (&[2], true),
        (&[1], false),
        (&[0, 0, 0, 0, 0, 0, 0, 11], false),
    ] {
        let verdict = guard.decide(&encrypt(bytes));
        assert_eq!(matches!(verdict, Verdict::Refuse(_)), refused, "{bytes:?}");
    }
    let register = |exponent: u8| {
        let exponent = Ttlv::new(Tag::PublicExponent, Value::BigInteger(vec![exponent]));
        let material = Ttlv::structure(Tag::KeyMaterial, vec![exponent]);
        message(vec![RequestBatchItem::new(
            Operation::Register,
            vec![material],
        )])
    };
    for (exponent, refused) in [(3, true), (17, true), (5, false)] {
        let verdict = guard.decide(&register(exponent));
        assert_eq!(matches!(verdict, Verdict::Refuse(_)), refused, "{exponent}");
    }
}

/// KMIP 3.0 names the attributes to wrap with a key as texts, in the field where
/// other requests name them by their tag.
#[test]
fn a_rule_on_the_attributes_named_sees_them_in_each_form() {
    use kmipkit::protocol::operations::{GetAttributesRequest, Payload};
    let export = |name: &str| {
        let specification = Ttlv::structure(
            Tag::KeyWrappingSpecification,
            vec![
                enumeration(Tag::WrappingMethod, 1),
                Ttlv::new(Tag::AttributeReference, Value::TextString(name.into())),
            ],
        );
        let item = RequestBatchItem::new(Operation::Export, vec![specification]);
        RequestMessage::new(Version::V3_0, vec![item])
    };
    let read = |tag: Tag| {
        let request = GetAttributesRequest::default().with(|made| {
            made.unique_identifier = Some("1".into());
            made.attribute_references = vec![tag.into()];
        });
        let payload = request.encode(Version::V3_0).unwrap();
        let item = RequestBatchItem::new(Operation::GetAttributes, payload);
        RequestMessage::new(Version::V3_0, vec![item])
    };
    let denies = rules("  - {rule: names, field: Attribute Reference, deny: [Name]}\n");
    let allows = rules("  - {rule: names, field: Attribute Reference, allow: [State]}\n");
    for guard in [denies, allows] {
        for (named, other) in [
            (export("Name"), export("State")),
            (read(Tag::Name), read(Tag::State)),
        ] {
            assert!(refusal(guard.decide(&named)).contains("Name"));
            assert_eq!(guard.decide(&other), Verdict::Send);
        }
    }
}
