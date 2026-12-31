//! The mark a guard leaves on each object made under its policies: what it
//! says, where it goes, and where it does not (decision 0037).

#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;

use fake::Shared;
use kmipkit::protocol::attributes::WithAttributes;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{CryptographicAlgorithm, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Version};
use kmipkit_agility::{Guard, Mode, Policy, PolicyTag, TAG_NAMESPACE};

fn policy(name: &str, serial: u64) -> String {
    format!(
        "format: 1
name: {name}
serial: {serial}
recipes:
  {name}-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
rules:
  - rule: no-des
    field: Cryptographic Algorithm
    deny: [DES]
"
    )
}

fn client(guard: &Guard) -> (Client, Shared) {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    client.set_request_hook(guard.hook());
    (client, shared)
}

fn text(item: &Ttlv, tag: Tag) -> Option<String> {
    let Value::Structure(children) = &item.value else {
        return None;
    };
    children.iter().find_map(|child| match &child.value {
        Value::TextString(text) if child.tag.known() == Some(tag) => Some(text.clone()),
        _ => None,
    })
}

/// The marks the server was asked to write, in the last request: the
/// *Application Data* of each instance of our namespace.
fn marks(shared: &Shared) -> Vec<String> {
    let server = shared.0.lock().unwrap();
    let payload = &server.received.last().unwrap().batch_items[0].payload;
    let mut found = Vec::new();
    for part in payload {
        if let Value::Structure(children) = &part.value {
            for child in children {
                if child.tag.known() == Some(Tag::ApplicationSpecificInformation)
                    && text(child, Tag::ApplicationNamespace).as_deref() == Some(TAG_NAMESPACE)
                {
                    found.push(text(child, Tag::ApplicationData).unwrap());
                }
            }
        }
    }
    found
}

#[test]
fn an_object_made_says_the_policies_in_force_and_the_recipe() {
    let a = Policy::from_yaml(&policy("payments", 7)).unwrap();
    let version = a.version().to_string();
    assert_eq!(version.len(), 16);
    let guard = Guard::new(a, Mode::Enforce);
    let (mut client, shared) = client(&guard);

    // Through the hook: the policies, without a recipe.
    client
        .create_symmetric_key(CryptographicAlgorithm::Aes, 256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(
        marks(&shared),
        [format!(
            "{{\"policies\":[{{\"name\":\"payments\",\"version\":\"{version}\",\"serial\":7}}]}}"
        )]
    );

    // By recipe: with it, and once, though the hook sees the request too.
    guard.create_key(&mut client, "payments-dek", "k").unwrap();
    assert_eq!(
        marks(&shared),
        [format!(
            "{{\"policies\":[{{\"name\":\"payments\",\"version\":\"{version}\",\"serial\":7}}],\"recipe\":\"payments-dek\"}}"
        )]
    );

    // A Locate is not narrowed by it.
    client.locate().send().unwrap();
    assert!(marks(&shared).is_empty());
    let located = last(&shared);
    assert!(!located.contains(TAG_NAMESPACE), "{located}");
}

#[test]
fn the_program_s_own_mark_is_left_and_warn_mode_writes_none() {
    let guard = Guard::new(
        Policy::from_yaml(&policy("payments", 1)).unwrap(),
        Mode::Enforce,
    );
    let (mut client, shared) = client(&guard);
    client
        .create_symmetric_key(CryptographicAlgorithm::Aes, 256, KeyPurpose::Encrypt)
        .unwrap()
        .application_specific_information(
            kmipkit::protocol::attributes::ApplicationSpecificInformation {
                namespace: TAG_NAMESPACE.to_string(),
                data: Some("the program's".to_string()),
            },
        )
        .send()
        .unwrap();
    assert_eq!(marks(&shared), ["the program's"]);

    // In warn mode the policies were not applied: the hook says nothing.
    guard.set_mode(Mode::Warn);
    client
        .create_symmetric_key(CryptographicAlgorithm::Aes, 256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    assert!(marks(&shared).is_empty());
    // A key by recipe was made as the recipe says, whatever the mode.
    guard.create_key(&mut client, "payments-dek", "k").unwrap();
    assert_eq!(marks(&shared).len(), 1);

    // Off: nothing.
    guard.set_mode(Mode::Enforce);
    guard.set_tag(PolicyTag::Off);
    guard.create_key(&mut client, "payments-dek", "k2").unwrap();
    assert!(marks(&shared).is_empty());
}

#[test]
fn a_rule_on_the_attribute_does_not_see_the_mark() {
    // Only the program's own namespaces: the guard's mark is not refused.
    let strict = "format: 1
name: strict
recipes:
  strict-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
rules:
  - rule: namespaces
    field: Application Namespace
    allow: [billing]
";
    let guard = Guard::new(Policy::from_yaml(strict).unwrap(), Mode::Enforce);
    let (mut client, shared) = client(&guard);
    // create_key's mark is in the request before the rules look at it.
    guard.create_key(&mut client, "strict-dek", "k").unwrap();
    assert_eq!(marks(&shared).len(), 1);
    // The rule still applies to the program's.
    let refused = client
        .create_symmetric_key(CryptographicAlgorithm::Aes, 256, KeyPurpose::Encrypt)
        .unwrap()
        .application_specific_information(
            kmipkit::protocol::attributes::ApplicationSpecificInformation {
                namespace: "ledger".to_string(),
                data: Some("x".to_string()),
            },
        )
        .send()
        .unwrap_err();
    assert!(refused.to_string().contains("namespaces"), "{refused}");
}

/// The last request received, with everything in it.
fn last(shared: &Shared) -> String {
    let shared = shared.0.lock().unwrap();
    format!("{:?}", shared.received.last().unwrap().encode().unwrap())
}

#[test]
fn the_other_places_write_the_same_text() {
    let guard = Guard::new(
        Policy::from_yaml(&policy("payments", 2)).unwrap(),
        Mode::Enforce,
    );
    let (mut client, shared) = client(&guard);
    guard.set_tag(PolicyTag::Description);
    guard.create_key(&mut client, "payments-dek", "k").unwrap();
    let sent = last(&shared);
    assert!(
        sent.contains("Description: TextString(\"{\\\"policies\\\""),
        "{sent}"
    );
    // A description of the program's is not replaced.
    client
        .create_symmetric_key(CryptographicAlgorithm::Aes, 256, KeyPurpose::Encrypt)
        .unwrap()
        .description("mine")
        .send()
        .unwrap();
    let sent = last(&shared);
    assert!(!sent.contains("policies"), "{sent}");

    guard.set_tag(PolicyTag::VendorAttribute);
    guard.create_key(&mut client, "payments-dek", "k2").unwrap();
    let sent = last(&shared);
    assert!(
        sent.contains("VendorIdentification: TextString(\"kmipkit\")")
            && sent.contains("agility-policy")
            && sent.matches("policies").count() == 1,
        "{sent}"
    );
}

#[test]
fn the_hook_writes_the_same_text_in_each_place_and_nothing_when_off() {
    let guard = Guard::new(
        Policy::from_yaml(&policy("payments", 2)).unwrap(),
        Mode::Enforce,
    );
    let (mut client, shared) = client(&guard);
    let sent = |client: &mut Client| {
        client
            .create_symmetric_key(CryptographicAlgorithm::Aes, 256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap();
        last(&shared)
    };
    sent(&mut client);
    let [expected] = <[String; 1]>::try_from(marks(&shared)).unwrap();
    let written = format!("TextString({expected:?})");

    guard.set_tag(PolicyTag::Description);
    let description = sent(&mut client);
    assert!(
        description.contains(&format!("Description: {written}")),
        "{description}"
    );

    guard.set_tag(PolicyTag::VendorAttribute);
    let vendor = sent(&mut client);
    assert!(
        vendor.contains(&written) && vendor.contains("TextString(\"agility-policy\")"),
        "{vendor}"
    );

    guard.set_tag(PolicyTag::Off);
    let off = sent(&mut client);
    assert!(!off.contains("policies"), "{off}");
}

#[test]
fn a_mark_of_the_program_s_on_one_key_of_a_pair_is_not_doubled() {
    let guard = Guard::new(
        Policy::from_yaml(&policy("payments", 1)).unwrap(),
        Mode::Enforce,
    );
    let (mut client, shared) = client(&guard);
    client
        .create_key_pair(CryptographicAlgorithm::Rsa, 2048, KeyPurpose::Sign)
        .unwrap()
        .private_key_attribute(
            kmipkit::protocol::attributes::Attribute::ApplicationSpecificInformation(
                kmipkit::protocol::attributes::ApplicationSpecificInformation {
                    namespace: TAG_NAMESPACE.to_string(),
                    data: Some("the program's".to_string()),
                },
            ),
        )
        .send()
        // The fake server does not make key pairs; what it received is enough.
        .unwrap_err();
    assert_eq!(marks(&shared), ["the program's"]);
}

#[test]
fn a_description_that_only_looks_like_a_mark_is_the_program_s() {
    // A rule on Description sees it: it is not a mark.
    let strict = "format: 1
name: strict
rules:
  - rule: descriptions
    field: Description
    deny: ['{\"policies\":[\"mine\"]}']
";
    let guard = Guard::new(Policy::from_yaml(strict).unwrap(), Mode::Enforce);
    let (mut client, _shared) = client(&guard);
    let refused = client
        .create_symmetric_key(CryptographicAlgorithm::Aes, 256, KeyPurpose::Encrypt)
        .unwrap()
        .description("{\"policies\":[\"mine\"]}")
        .send()
        .unwrap_err();
    assert!(refused.to_string().contains("descriptions"), "{refused}");
}

#[test]
fn an_attribute_the_program_wrote_where_the_mark_goes_is_left_unmarked_and_reported() {
    use kmipkit::protocol::attributes::{ApplicationSpecificInformation, VendorAttribute};
    use kmipkit_agility::FindingKind;
    use std::sync::{Arc, Mutex};

    let guard = Guard::new(
        Policy::from_yaml(&policy("payments", 1)).unwrap(),
        Mode::Enforce,
    );
    let findings = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&findings);
    guard.on_finding(move |finding| kept.lock().unwrap().push(finding.clone()));
    let (mut client, shared) = client(&guard);
    // The hook may not add a second of a field the program wrote: the
    // request is sent unmarked rather than refused.
    client
        .create_symmetric_key(CryptographicAlgorithm::Aes, 256, KeyPurpose::Encrypt)
        .unwrap()
        .application_specific_information(ApplicationSpecificInformation {
            namespace: "billing".to_string(),
            data: Some("acct-42".to_string()),
        })
        .send()
        .unwrap();
    assert!(marks(&shared).is_empty());
    let not_marked = |findings: &[kmipkit_agility::Finding]| {
        findings
            .iter()
            .filter(|finding| finding.kind == FindingKind::NotMarked)
            .map(|finding| finding.message.clone())
            .collect::<Vec<_>>()
    };
    let [message] = <[String; 1]>::try_from(not_marked(&findings.lock().unwrap())).unwrap();
    assert!(
        message.contains("its own Application Specific Information"),
        "{message}"
    );

    guard.set_tag(PolicyTag::VendorAttribute);
    client
        .create_symmetric_key(CryptographicAlgorithm::Aes, 256, KeyPurpose::Encrypt)
        .unwrap()
        .attribute(kmipkit::protocol::attributes::Attribute::Vendor(
            VendorAttribute {
                vendor_identification: "acme".to_string(),
                attribute_name: "x-owner".to_string(),
                attribute_value: Some(Value::TextString("billing".into())),
            },
        ))
        .send()
        .unwrap();
    let sent = last(&shared);
    assert!(!sent.contains("agility-policy"), "{sent}");
    assert_eq!(not_marked(&findings.lock().unwrap()).len(), 2);

    // Each request of a batch is told of, with its own operation.
    use kmipkit::spec::Operation;
    let sent = shared.0.lock().unwrap().received.last().unwrap().clone();
    let mut batch = sent.clone();
    batch.batch_items.push(sent.batch_items[0].clone());
    batch.batch_items[1].operation = Operation::Register.into();
    findings.lock().unwrap().clear();
    guard.decide(&batch);
    let found = findings.lock().unwrap();
    let found = found
        .iter()
        .filter(|one| one.kind == FindingKind::NotMarked);
    assert_eq!(
        found.map(|one| one.operation).collect::<Vec<_>>(),
        [Some(Operation::Create), Some(Operation::Register)]
    );
}

#[test]
fn a_description_is_not_filled_in_beside_the_mark() {
    let text = format!(
        "{}  - rule: describe\n    operations: [Create]\n    field: Description\n    fill: ours\n",
        policy("payments", 1)
    );
    let guard = Guard::new(Policy::from_yaml(&text).unwrap(), Mode::Enforce);
    guard.set_tag(PolicyTag::Description);
    let (mut client, shared) = client(&guard);
    guard.create_key(&mut client, "payments-dek", "k").unwrap();
    let sent = last(&shared);
    assert!(
        sent.contains("payments-dek") && !sent.contains("ours"),
        "{sent}"
    );
}

#[test]
fn a_description_mark_does_not_keep_the_vendor_mark_out() {
    let guard = Guard::new(
        Policy::from_yaml(&policy("payments", 1)).unwrap(),
        Mode::Enforce,
    );
    guard.set_tag(PolicyTag::VendorAttribute);
    let (mut client, shared) = client(&guard);
    let description = kmipkit_agility::Policy::from_yaml(&policy("payments", 1)).unwrap();
    let mark = format!(
        "{{\"policies\":[{{\"name\":\"payments\",\"version\":\"{}\",\"serial\":1}}]}}",
        description.version()
    );
    client
        .create_symmetric_key(CryptographicAlgorithm::Aes, 256, KeyPurpose::Encrypt)
        .unwrap()
        .description(mark)
        .send()
        .unwrap();
    let sent = last(&shared);
    assert!(sent.contains("agility-policy"), "{sent}");
}

/// In any of its places, a mark is what a guard writes: another text there is the
/// program's, and the rules see it.
#[test]
fn what_is_not_a_mark_is_the_program_s_wherever_it_is() {
    use kmipkit::protocol::attributes::{
        ApplicationSpecificInformation, Attribute, VendorAttribute,
    };
    use kmipkit_agility::FindingKind;
    use std::sync::{Arc, Mutex};
    let mark = r#"{"policies":[{"name":"p","version":"00","serial":1}]}"#;
    let information = |data: &str| {
        Attribute::ApplicationSpecificInformation(ApplicationSpecificInformation {
            namespace: TAG_NAMESPACE.to_string(),
            data: Some(data.to_string()),
        })
    };
    let vendor = |data: &str| {
        Attribute::Vendor(VendorAttribute {
            vendor_identification: "kmipkit".to_string(),
            attribute_name: "agility-policy".to_string(),
            attribute_value: Some(Value::TextString(data.to_string())),
        })
    };
    for (place, field, attribute) in [
        (
            PolicyTag::ApplicationSpecificInformation,
            "Application Data",
            &information as &dyn Fn(&str) -> Attribute,
        ),
        (PolicyTag::VendorAttribute, "Attribute Value", &vendor),
    ] {
        let text = format!(
            "format: 1\nname: strict\nrules:\n  - rule: data\n    field: {field}\n    deny: [forbidden, \"*policies*\"]\n"
        );
        let guard = Guard::new(Policy::from_yaml(&text).unwrap(), Mode::Enforce);
        guard.set_tag(place);
        let not_marked = Arc::new(Mutex::new(0));
        let count = Arc::clone(&not_marked);
        guard.on_finding(move |finding| {
            *count.lock().unwrap() += usize::from(finding.kind == FindingKind::NotMarked);
        });
        let (mut client, _) = client(&guard);
        let mut create = |data: &str| {
            let request = client
                .create_symmetric_key(CryptographicAlgorithm::Aes, 256, KeyPurpose::Encrypt)
                .unwrap();
            request.attribute(attribute(data)).send().map(drop)
        };
        let refused = create("forbidden").unwrap_err().to_string();
        assert!(refused.contains("\"data\""), "{refused}");
        // One of the program's that is: the rules do not see it.
        create(mark).unwrap();
        *not_marked.lock().unwrap() = 0;
        create("another text").unwrap();
        assert_eq!(*not_marked.lock().unwrap(), 1);
    }
}
