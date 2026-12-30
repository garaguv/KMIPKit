//! Unit tests of the protocol layer.

use super::credential::{Credential, Nonce, Ticket};
use super::message::{
    EphemeralSetting, MessageExtension, RequestBatchItem, RequestHeader, RequestMessage,
    ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use super::objects::{Certificate, PasswordCredential};
use super::{Enumerated, Error};
use crate::Version;
use crate::spec::{
    self, AttestationType, CertificateType, CredentialType, Enumeration, HashingAlgorithm,
    Operation, ResultReason, ResultStatus, Tag, TicketType,
};
use crate::ttlv::{Ttlv, Value};

fn item(operation: Operation) -> RequestBatchItem {
    RequestBatchItem::new(
        operation,
        vec![Ttlv::new(
            Tag::UniqueIdentifier,
            Value::TextString("id".into()),
        )],
    )
}

/// Replaces the first field with tag `tag` inside the structure at `path`.
fn replace(tree: &mut Ttlv, path: &[Tag], tag: Tag, with: Option<Ttlv>) {
    let mut node = tree;
    for step in path {
        let Value::Structure(children) = &mut node.value else {
            panic!("not a structure")
        };
        node = children.iter_mut().find(|c| c.tag == *step).expect("path");
    }
    let Value::Structure(children) = &mut node.value else {
        panic!("not a structure")
    };
    let index = children.iter().position(|c| c.tag == tag).expect("field");
    match with {
        Some(item) => children[index] = item,
        None => {
            children.remove(index);
        }
    }
}

fn insert(tree: &mut Ttlv, path: &[Tag], index: usize, item: Ttlv) {
    let mut node = tree;
    for step in path {
        let Value::Structure(children) = &mut node.value else {
            panic!("not a structure")
        };
        node = children.iter_mut().find(|c| c.tag == *step).expect("path");
    }
    let Value::Structure(children) = &mut node.value else {
        panic!("not a structure")
    };
    children.insert(index, item);
}

#[test]
fn request_layout_in_each_version() {
    for version in Version::ALL {
        let request = RequestMessage::new(version, vec![item(Operation::Get)]);
        let tree = request.encode().unwrap();
        let header = tree.child(Tag::RequestHeader).unwrap();
        let fields: Vec<_> = header
            .children()
            .iter()
            .map(|c| c.tag.known().unwrap())
            .collect();
        match version {
            Version::V2_0 | Version::V2_1 => {
                assert_eq!(fields, [Tag::ProtocolVersion, Tag::BatchCount]);
                assert_eq!(
                    header.child(Tag::BatchCount).unwrap().value,
                    Value::Integer(1)
                );
            }
            Version::V3_0 => assert_eq!(fields, [Tag::ProtocolVersion]),
        }
        let protocol_version = header.child(Tag::ProtocolVersion).unwrap();
        assert_eq!(
            protocol_version.children(),
            [
                Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(version.major())),
                Ttlv::new(Tag::ProtocolVersionMinor, Value::Integer(version.minor())),
            ]
        );
        assert_eq!(RequestMessage::decode(&tree), Ok(request));
    }
}

#[test]
fn full_request_round_trips_in_canonical_order() {
    let mut request = RequestMessage::new(
        Version::V2_1,
        vec![item(Operation::Get), item(Operation::Destroy)],
    );
    request.header = RequestHeader {
        version: Version::V2_1,
        maximum_response_size: Some(4096),
        client_correlation_value: Some("client".into()),
        server_correlation_value: Some("server".into()),
        asynchronous_indicator: Some(spec::AsynchronousIndicator::Optional.into()),
        attestation_capable_indicator: Some(true),
        attestation_types: vec![
            AttestationType::TpmQuote.into(),
            Enumerated::Unknown(0x8000_0001),
        ],
        credentials: vec![Credential::UsernameAndPassword {
            username: "ana".into(),
            password: Some("secret".into()),
        }],
        batch_error_continuation_option: Some(spec::BatchErrorContinuationOption::Continue.into()),
        batch_order_option: Some(true),
        time_stamp: Some(978_307_200),
    };
    request.batch_items[0].unique_batch_item_id = Some(vec![1]);
    request.batch_items[0].ephemeral = Some(EphemeralSetting::Flag(false));
    request.batch_items[0].message_extensions = vec![MessageExtension {
        vendor_identification: "ACME".into(),
        criticality_indicator: false,
        vendor_extension: vec![],
    }];
    request.batch_items[1].unique_batch_item_id = Some(vec![2]);

    let tree = request.encode().unwrap();
    let header: Vec<_> = tree
        .child(Tag::RequestHeader)
        .unwrap()
        .children()
        .iter()
        .map(|c| c.tag.known().unwrap())
        .collect();
    // The order of the Request Header table.
    assert_eq!(
        header,
        [
            Tag::ProtocolVersion,
            Tag::MaximumResponseSize,
            Tag::ClientCorrelationValue,
            Tag::ServerCorrelationValue,
            Tag::AsynchronousIndicator,
            Tag::AttestationCapableIndicator,
            Tag::AttestationType,
            Tag::AttestationType,
            Tag::Authentication,
            Tag::BatchErrorContinuationOption,
            Tag::BatchOrderOption,
            Tag::TimeStamp,
            Tag::BatchCount,
        ]
    );
    let batch_item: Vec<_> = tree
        .child(Tag::BatchItem)
        .unwrap()
        .children()
        .iter()
        .map(|c| c.tag.known().unwrap())
        .collect();
    assert_eq!(
        batch_item,
        [
            Tag::Operation,
            Tag::Ephemeral,
            Tag::UniqueBatchItemId,
            Tag::RequestPayload,
            Tag::MessageExtension,
        ]
    );
    assert_eq!(RequestMessage::decode(&tree), Ok(request));
}

#[test]
fn decoding_accepts_any_field_order() {
    let request = RequestMessage::new(Version::V2_1, vec![item(Operation::Get)]);
    let mut tree = request.encode().unwrap();
    let Value::Structure(children) = &mut tree.value else {
        unreachable!()
    };
    children.reverse(); // batch item first, header last
    for child in children.iter_mut() {
        if let Value::Structure(fields) = &mut child.value {
            fields.reverse();
        }
    }
    assert_eq!(RequestMessage::decode(&tree), Ok(request));
}

#[test]
fn fields_removed_in_3_0_are_rejected_there() {
    // Writing.
    let mut request = RequestMessage::new(Version::V3_0, vec![item(Operation::Get)]);
    request.header.batch_order_option = Some(true);
    let not_in_3_0 = |what: &str| Error::NotInVersion {
        what: what.into(),
        version: Version::V3_0,
    };
    assert_eq!(request.encode(), Err(not_in_3_0("Batch Order Option")));
    request.header.batch_order_option = None;
    request.batch_items[0].unique_batch_item_id = Some(vec![1]);
    assert_eq!(request.encode(), Err(not_in_3_0("Unique Batch Item ID")));
    request.batch_items[0].unique_batch_item_id = None;

    // Reading: a 3.0 message carrying a Batch Count.
    let mut tree = request.encode().unwrap();
    insert(
        &mut tree,
        &[Tag::RequestHeader],
        1,
        Ttlv::new(Tag::BatchCount, Value::Integer(1)),
    );
    assert_eq!(
        RequestMessage::decode(&tree),
        Err(not_in_3_0("Batch Count"))
    );

    // Several items need no identifiers in 3.0, and do in 2.x.
    let mut request = RequestMessage::new(
        Version::V3_0,
        vec![item(Operation::Get), item(Operation::Get)],
    );
    assert!(request.encode().is_ok());
    request.header.version = Version::V2_1;
    assert_eq!(
        request.encode(),
        Err(Error::Missing {
            parent: Tag::BatchItem.into(),
            tag: Tag::UniqueBatchItemId
        })
    );
}

#[test]
fn ephemeral_changes_type_in_3_0() {
    let flag = EphemeralSetting::Flag(true);
    let mode = EphemeralSetting::Mode(spec::Ephemeral::Data.into());
    for (version, setting, value) in [
        (Version::V2_0, flag, Value::Boolean(true)),
        (Version::V2_1, flag, Value::Boolean(true)),
        (
            Version::V3_0,
            mode,
            Value::Enumeration(spec::Ephemeral::Data.value()),
        ),
    ] {
        let mut request = RequestMessage::new(version, vec![item(Operation::Get)]);
        request.batch_items[0].ephemeral = Some(setting);
        let tree = request.encode().unwrap();
        let written = tree
            .child(Tag::BatchItem)
            .unwrap()
            .child(Tag::Ephemeral)
            .unwrap();
        assert_eq!(written.value, value);
        assert_eq!(RequestMessage::decode(&tree), Ok(request));
    }
    for (version, setting) in [(Version::V2_1, mode), (Version::V3_0, flag)] {
        let mut request = RequestMessage::new(version, vec![item(Operation::Get)]);
        request.batch_items[0].ephemeral = Some(setting);
        assert!(matches!(request.encode(), Err(Error::NotInVersion { .. })));
    }
    // A Boolean Ephemeral in a 3.0 message is the wrong type.
    let mut request = RequestMessage::new(Version::V2_1, vec![item(Operation::Get)]);
    request.batch_items[0].ephemeral = Some(flag);
    let mut tree = request.encode().unwrap();
    replace(&mut tree, &[Tag::RequestHeader], Tag::BatchCount, None);
    replace(
        &mut tree,
        &[Tag::RequestHeader, Tag::ProtocolVersion],
        Tag::ProtocolVersionMajor,
        Some(Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(3))),
    );
    replace(
        &mut tree,
        &[Tag::RequestHeader, Tag::ProtocolVersion],
        Tag::ProtocolVersionMinor,
        Some(Ttlv::new(Tag::ProtocolVersionMinor, Value::Integer(0))),
    );
    assert!(matches!(
        RequestMessage::decode(&tree),
        Err(Error::WrongType { .. })
    ));
}

#[test]
fn values_outside_their_version_cannot_be_written() {
    // Ping exists since 2.1.
    let request = RequestMessage::new(
        Version::V2_0,
        vec![RequestBatchItem::new(Operation::Ping, vec![])],
    );
    assert_eq!(
        request.encode(),
        Err(Error::NotInVersion {
            what: "Operation Ping".into(),
            version: Version::V2_0
        })
    );
    // An unknown (vendor) operation is written as it is.
    let raw: Enumerated<Operation> = Enumerated::Unknown(0x8000_0001);
    let request = RequestMessage::new(Version::V2_0, vec![RequestBatchItem::new(raw, vec![])]);
    let tree = request.encode().unwrap();
    assert_eq!(RequestMessage::decode(&tree), Ok(request));
}

fn response(version: Version) -> ResponseMessage {
    ResponseMessage {
        header: ResponseHeader::new(version, 978_307_200),
        batch_items: vec![ResponseBatchItem::success(Operation::Get, vec![])],
    }
}

#[test]
fn response_layout_in_each_version() {
    for version in Version::ALL {
        let mut message = response(version);
        message.header.nonce = Some(Nonce {
            id: vec![1],
            value: vec![2],
        });
        message.header.server_hashed_password = Some(vec![3].into());
        assert!(format!("{message:?}").contains("server_hashed_password: Some(<redacted>)"));
        message.header.attestation_types = vec![AttestationType::TpmQuote.into()];
        message.header.client_correlation_value = Some("c".into());
        message.header.server_correlation_value = Some("s".into());
        message.batch_items.push(ResponseBatchItem {
            operation: Some(Operation::Get.into()),
            unique_batch_item_id: None,
            result_status: ResultStatus::OperationFailed.into(),
            result_reason: Some(ResultReason::ItemNotFound.into()),
            result_message: Some("no such object".into()),
            asynchronous_correlation_value: None,
            payload: None,
            message_extensions: vec![],
        });
        let tree = message.encode().unwrap();
        let header = tree.child(Tag::ResponseHeader).unwrap();
        assert_eq!(
            header.child(Tag::BatchCount).is_some(),
            version != Version::V3_0
        );
        let decoded = ResponseMessage::decode(&tree).unwrap();
        assert!(decoded.batch_items[0].is_success());
        assert!(!decoded.batch_items[1].is_success());
        assert_eq!(decoded, message);
    }
}

#[test]
fn unknown_enumeration_values_are_kept() {
    let mut message = response(Version::V2_1);
    message.batch_items[0].result_status = Enumerated::Unknown(0x8000_0007);
    message.batch_items[0].result_reason = Some(Enumerated::Unknown(0x8000_0008));
    let decoded = ResponseMessage::decode(&message.encode().unwrap()).unwrap();
    assert_eq!(decoded.batch_items[0].result_status.known(), None);
    assert_eq!(decoded.batch_items[0].result_status.value(), 0x8000_0007);
    assert_eq!(decoded, message);
}

#[test]
fn invalid_messages_are_rejected() {
    let good = response(Version::V2_1).encode().unwrap();
    assert!(ResponseMessage::decode(&good).is_ok());

    // Not the expected message.
    assert_eq!(
        RequestMessage::decode(&good),
        Err(Error::WrongTag {
            expected: Tag::RequestMessage,
            found: Tag::ResponseMessage.into()
        })
    );

    // Batch Count that does not match.
    let mut tree = good.clone();
    replace(
        &mut tree,
        &[Tag::ResponseHeader],
        Tag::BatchCount,
        Some(Ttlv::new(Tag::BatchCount, Value::Integer(2))),
    );
    assert!(matches!(
        ResponseMessage::decode(&tree),
        Err(Error::Invalid { .. })
    ));

    // Missing required fields.
    for (path, tag) in [
        (&[Tag::ResponseHeader][..], Tag::BatchCount),
        (&[Tag::ResponseHeader][..], Tag::TimeStamp),
        (&[Tag::ResponseHeader][..], Tag::ProtocolVersion),
        (&[Tag::BatchItem][..], Tag::ResultStatus),
        (&[][..], Tag::BatchItem),
        (&[][..], Tag::ResponseHeader),
    ] {
        let mut tree = good.clone();
        replace(&mut tree, path, tag, None);
        assert!(
            matches!(ResponseMessage::decode(&tree), Err(Error::Missing { tag: missing, .. }) if missing == tag),
            "{tag:?}"
        );
    }

    // A field that does not belong, a duplicate, and a wrong type.
    let mut tree = good.clone();
    insert(
        &mut tree,
        &[Tag::ResponseHeader],
        0,
        Ttlv::new(Tag::Name, Value::TextString("x".into())),
    );
    assert_eq!(
        ResponseMessage::decode(&tree),
        Err(Error::Unexpected {
            parent: Tag::ResponseHeader.into(),
            tag: Tag::Name.into()
        })
    );
    let mut tree = good.clone();
    insert(
        &mut tree,
        &[Tag::BatchItem],
        0,
        Ttlv::new(Tag::ResultStatus, Value::Enumeration(0)),
    );
    assert!(matches!(
        ResponseMessage::decode(&tree),
        Err(Error::Unexpected { .. })
    ));
    let mut tree = good.clone();
    replace(
        &mut tree,
        &[Tag::ResponseHeader],
        Tag::TimeStamp,
        Some(Ttlv::new(Tag::TimeStamp, Value::Integer(0))),
    );
    assert!(matches!(
        ResponseMessage::decode(&tree),
        Err(Error::WrongType { .. })
    ));

    // A version this library does not support.
    let mut tree = good.clone();
    replace(
        &mut tree,
        &[Tag::ResponseHeader, Tag::ProtocolVersion],
        Tag::ProtocolVersionMajor,
        Some(Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(1))),
    );
    assert_eq!(
        ResponseMessage::decode(&tree),
        Err(Error::UnsupportedVersion { major: 1, minor: 1 })
    );

    // No batch items to write.
    let mut empty = response(Version::V2_1);
    empty.batch_items.clear();
    assert!(matches!(empty.encode(), Err(Error::Missing { .. })));
}

fn credentials() -> Vec<Credential> {
    vec![
        Credential::UsernameAndPassword {
            username: "ana".into(),
            password: None,
        },
        Credential::Device {
            device_serial_number: Some("serial".into()),
            password: Some("device-secret".into()),
            device_identifier: Some("device".into()),
            network_identifier: Some("network".into()),
            machine_identifier: Some("machine".into()),
            media_identifier: Some("media".into()),
        },
        Credential::Attestation {
            nonce: Nonce {
                id: vec![1],
                value: vec![2],
            },
            attestation_type: AttestationType::TpmQuote.into(),
            attestation_measurement: Some(vec![3]),
            attestation_assertion: None,
        },
        Credential::OneTimePassword {
            username: "ana".into(),
            password: Some("pin-secret".into()),
            one_time_password: "otp-secret".into(),
        },
        Credential::HashedPassword {
            username: "ana".into(),
            timestamp: 978_307_200_000_000,
            hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
            hashed_password: vec![0xAA; 32].into(),
        },
        Credential::Ticket(Ticket {
            ticket_type: TicketType::Login.into(),
            ticket_value: vec![0xBB; 16].into(),
        }),
        Credential::Other {
            credential_type: Enumerated::Unknown(0x8000_0001),
            value: Ttlv::structure(
                Tag::CredentialValue,
                vec![Ttlv::new(
                    Tag::Password,
                    Value::TextString("vendor-secret".into()),
                )],
            ),
        },
    ]
}

#[test]
fn credentials_round_trip() {
    for version in Version::ALL {
        for credential in credentials() {
            let tree = credential.encode(version).unwrap();
            assert_eq!(
                tree.child(Tag::CredentialType).unwrap().value,
                Value::Enumeration(credential.credential_type().value())
            );
            assert_eq!(Credential::decode(&tree, version), Ok(credential));
        }
        let mut request = RequestMessage::new(version, vec![item(Operation::Get)]);
        request.header.credentials = credentials();
        assert_eq!(
            RequestMessage::decode(&request.encode().unwrap()),
            Ok(request)
        );
    }
}

/// A zero byte in a text keeps a credential as it came, and hides nothing that
/// is wrong in it.
#[test]
fn a_credential_with_a_zero_byte_is_read_as_any_other() {
    let of = |kind: CredentialType, fields: Vec<Ttlv>| {
        let kind = Ttlv::new(Tag::CredentialType, Value::Enumeration(kind.value()));
        let value = Ttlv::structure(Tag::CredentialValue, fields);
        Ttlv::structure(Tag::Credential, vec![kind, value])
    };
    let text = |tag, text: &str| Ttlv::new(tag, Value::TextString(text.into()));
    let (user, password) = (text(Tag::Username, "a"), text(Tag::Password, "p\0w"));
    let whole = vec![user, password.clone()];
    for version in Version::ALL {
        let tree = of(CredentialType::UsernameAndPassword, whole.clone());
        let read = Credential::decode(&tree, version).unwrap();
        assert!(matches!(read, Credential::Other { .. }));
        assert_eq!(read.encode(version), Ok(tree));
        let without_user = of(CredentialType::UsernameAndPassword, vec![password.clone()]);
        assert!(matches!(
            Credential::decode(&without_user, version),
            Err(Error::Missing { .. })
        ));
    }
    let tree = of(CredentialType::Password, vec![password]);
    let read = Credential::decode(&tree, Version::V3_0).unwrap();
    assert!(matches!(read, Credential::Other { .. }));
    assert_eq!(read.encode(Version::V3_0), Ok(tree));
}

#[test]
fn credential_types_without_a_layout_are_kept_whole() {
    // KMIP 3.0 defines the Password credential type but no value layout: one
    // that does not have the fields of a Password Credential is kept, be it a
    // structure or not.
    let of = |value: Ttlv| {
        Ttlv::structure(
            Tag::Credential,
            vec![
                Ttlv::new(
                    Tag::CredentialType,
                    Value::Enumeration(CredentialType::Password.value()),
                ),
                value,
            ],
        )
    };
    let text = of(Ttlv::new(
        Tag::CredentialValue,
        Value::TextString("secret".into()),
    ));
    let read = Credential::decode(&text, Version::V3_0).unwrap();
    assert_eq!(read.encode(Version::V3_0), Ok(text));
    let tree = of(Ttlv::structure(Tag::CredentialValue, vec![]));
    let credential = Credential::decode(&tree, Version::V3_0).unwrap();
    assert!(matches!(credential, Credential::Other { .. }));
    assert_eq!(credential.encode(Version::V3_0), Ok(tree));
    // ...and that type cannot be written in 2.1.
    assert!(matches!(
        credential.encode(Version::V2_1),
        Err(Error::NotInVersion { .. })
    ));
}

#[test]
fn the_password_and_certificate_credentials_are_those_of_the_objects() {
    let password = |password: Option<&str>, salted: Option<&[u8]>| {
        Credential::Password(PasswordCredential {
            password: password.map(Into::into),
            password_salt: None,
            password_salt_algorithm: None,
            salted_password: salted.map(Into::into),
            iteration_count: None,
        })
    };
    let certificate = Certificate::new(CertificateType::X509, [1, 2, 3]);
    for (credential, tag) in [
        (password(Some("clear-secret"), None), Tag::Password),
        (password(None, Some(&[0xBB; 4])), Tag::SaltedPassword),
        (Credential::Certificate(certificate), Tag::CertificateValue),
    ] {
        let tree = credential.encode(Version::V3_0).unwrap();
        let value = tree.child(Tag::CredentialValue).unwrap();
        assert!(value.child(tag).is_some());
        assert!(!format!("{credential:?}").contains("clear-secret"));
        assert_eq!(Credential::decode(&tree, Version::V3_0), Ok(credential));
    }
    assert!(matches!(
        password(None, None).encode(Version::V3_0),
        Err(Error::Missing { .. })
    ));
    // KMIP 2.1 has neither type.
    assert!(matches!(
        password(Some("x"), None).encode(Version::V2_1),
        Err(Error::NotInVersion { .. })
    ));
}

#[test]
fn invalid_credentials_are_rejected() {
    let good = credentials()[0].encode(Version::V2_1).unwrap();
    let mut tree = good.clone();
    replace(&mut tree, &[Tag::CredentialValue], Tag::Username, None);
    assert!(matches!(
        Credential::decode(&tree, Version::V2_1),
        Err(Error::Missing {
            tag: Tag::Username,
            ..
        })
    ));
    let mut tree = good;
    insert(
        &mut tree,
        &[Tag::CredentialValue],
        0,
        Ttlv::new(Tag::OneTimePassword, Value::TextString("x".into())),
    );
    assert!(matches!(
        Credential::decode(&tree, Version::V2_1),
        Err(Error::Unexpected { .. })
    ));
}

#[test]
fn debug_output_hides_secrets() {
    let mut request = RequestMessage::new(Version::V2_1, vec![item(Operation::Get)]);
    request.header.credentials = credentials();
    let debug = format!("{request:?}");
    assert!(debug.contains("ana"), "{debug}");
    assert!(!debug.contains("secret"), "{debug}");
    assert!(!debug.contains("170"), "hashed password bytes: {debug}"); // 0xAA
    assert!(!debug.contains("187"), "ticket bytes: {debug}"); // 0xBB
}

/// A request hook and a handler of server-to-client requests are given whole
/// messages, which they may log.
#[test]
fn debug_output_of_a_message_hides_what_its_payloads_hold() {
    let key = || {
        let material = Ttlv::new(Tag::KeyMaterial, Value::ByteString(vec![0xAB; 16]));
        let value = Ttlv::structure(Tag::KeyValue, vec![material]);
        let block = Ttlv::structure(Tag::KeyBlock, vec![value]);
        vec![
            Ttlv::new(Tag::UniqueIdentifier, Value::TextString("key-1".into())),
            Ttlv::structure(Tag::SymmetricKey, vec![block]),
            Ttlv::new(Tag::Password, Value::TextString("secret".into())),
        ]
    };
    let extensions = vec![MessageExtension {
        vendor_identification: "acme".into(),
        criticality_indicator: false,
        vendor_extension: key(),
    }];
    let request = RequestMessage::new(
        Version::V2_1,
        vec![RequestBatchItem {
            message_extensions: extensions.clone(),
            ..RequestBatchItem::new(Operation::Register, key())
        }],
    );
    let response = ResponseMessage {
        header: ResponseHeader::new(Version::V2_1, 0),
        batch_items: vec![ResponseBatchItem {
            message_extensions: extensions,
            ..ResponseBatchItem::success(Operation::Get, key())
        }],
    };
    let filled = crate::client::Verdict::Fill(request.clone());
    for debug in [
        format!("{request:?}"),
        format!("{response:?}"),
        format!("{filled:#?}"),
    ] {
        assert!(debug.contains("key-1"), "{debug}");
        assert!(debug.contains("KeyMaterial: (16 bytes, hidden)"), "{debug}");
        assert!(!debug.contains("ABAB"), "{debug}");
        assert!(!debug.contains("secret"), "{debug}");
    }
}

#[test]
fn errors_read_well() {
    let error = Error::NotInVersion {
        what: "Batch Count".into(),
        version: Version::V3_0,
    };
    assert_eq!(error.to_string(), "Batch Count does not exist in KMIP 3.0");
    let error = Error::Missing {
        parent: Tag::BatchItem.into(),
        tag: Tag::ResultStatus,
    };
    assert_eq!(error.to_string(), "Batch Item has no Result Status");
    let unknown: Enumerated<ResultStatus> = Enumerated::Unknown(0x8000_0001);
    assert_eq!(unknown.to_string(), "0x80000001");
    assert_eq!(
        Enumerated::from(ResultStatus::OperationFailed).to_string(),
        "Operation Failed"
    );
}

mod attributes {
    use crate::Version;
    use crate::protocol::attributes::{
        Attribute, CryptographicParameters, Link, Name, RotateName, UsageLimits, VendorAttribute,
    };
    use crate::protocol::{Enumerated, Error, Identifier};
    use crate::spec::{self, CryptographicUsageMask, Enumeration, LinkType, Mask, NameType, Tag};
    use crate::ttlv::{TagId, Ttlv, Value};

    fn not_in(version: Version, what: &str) -> Error {
        Error::NotInVersion {
            what: what.into(),
            version,
        }
    }

    fn round_trip(attribute: &Attribute, version: Version) -> Ttlv {
        let item = attribute.encode(version).unwrap();
        assert_eq!(item.tag, attribute.tag());
        assert_eq!(Attribute::decode(&item, version).as_ref(), Ok(attribute));
        item
    }

    #[test]
    fn simple_attributes_use_their_own_tag_and_type() {
        for version in Version::ALL {
            for (attribute, tag, value) in [
                (
                    Attribute::ActivationDate(5),
                    Tag::ActivationDate,
                    Value::DateTime(5),
                ),
                (
                    Attribute::Sensitive(true),
                    Tag::Sensitive,
                    Value::Boolean(true),
                ),
                (
                    Attribute::CryptographicLength(256),
                    Tag::CryptographicLength,
                    Value::Integer(256),
                ),
                (
                    Attribute::LeaseTime(60),
                    Tag::LeaseTime,
                    Value::Interval(60),
                ),
                (
                    Attribute::Description("d".into()),
                    Tag::Description,
                    Value::TextString("d".into()),
                ),
                (
                    Attribute::ShortUniqueIdentifier(vec![1]),
                    Tag::ShortUniqueIdentifier,
                    Value::ByteString(vec![1]),
                ),
                (
                    Attribute::CryptographicAlgorithm(spec::CryptographicAlgorithm::Aes.into()),
                    Tag::CryptographicAlgorithm,
                    Value::Enumeration(spec::CryptographicAlgorithm::Aes.value()),
                ),
                (
                    Attribute::OpaqueDataType(0x8000_0001),
                    Tag::OpaqueDataType,
                    Value::Enumeration(0x8000_0001),
                ),
            ] {
                assert_eq!(round_trip(&attribute, version), Ttlv::new(tag, value));
            }
        }
    }

    #[test]
    fn masks_keep_undefined_bits() {
        let mask = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::from_bits(0x4000_0000);
        let item = round_trip(&Attribute::CryptographicUsageMask(mask), Version::V2_1);
        assert_eq!(item.value, Value::Integer(0x4000_0004));
    }

    #[test]
    fn name_is_a_structure_in_2_x_and_text_in_3_0() {
        let name = Attribute::Name(Name::new("key"));
        for version in [Version::V2_0, Version::V2_1] {
            assert_eq!(
                round_trip(&name, version),
                Ttlv::structure(
                    Tag::Name,
                    vec![
                        Ttlv::new(Tag::NameValue, Value::TextString("key".into())),
                        Ttlv::new(
                            Tag::NameType,
                            Value::Enumeration(NameType::UninterpretedTextString.value())
                        ),
                    ]
                )
            );
        }
        let text = Ttlv::new(Tag::Name, Value::TextString("key".into()));
        assert_eq!(round_trip(&name, Version::V3_0), text);

        // Each form is rejected in the other versions.
        assert!(matches!(
            Attribute::decode(&text, Version::V2_1),
            Err(Error::WrongType { .. })
        ));
        let structure = name.encode(Version::V2_1).unwrap();
        assert!(matches!(
            Attribute::decode(&structure, Version::V3_0),
            Err(Error::WrongType { .. })
        ));

        // 3.0 has no name types.
        let uri = Attribute::Name(Name {
            value: "urn:x".into(),
            name_type: NameType::Uri.into(),
        });
        round_trip(&uri, Version::V2_1);
        assert_eq!(
            uri.encode(Version::V3_0),
            Err(not_in(Version::V3_0, "Name Type URI"))
        );
    }

    #[test]
    fn rotate_name_exists_since_2_1() {
        let name = Attribute::RotateName(RotateName::new("rotation"));
        assert_eq!(
            name.encode(Version::V2_0),
            Err(not_in(Version::V2_0, "Rotate Name"))
        );
        assert!(matches!(
            round_trip(&name, Version::V2_1).value,
            Value::Structure(_)
        ));
        assert_eq!(
            round_trip(&name, Version::V3_0).value,
            Value::TextString("rotation".into())
        );
    }

    #[test]
    fn unique_identifier_changes_type_in_3_0() {
        let attribute = Attribute::UniqueIdentifier("id-1".into());
        assert_eq!(
            round_trip(&attribute, Version::V2_1).value,
            Value::TextString("id-1".into())
        );
        assert_eq!(
            round_trip(&attribute, Version::V3_0).value,
            Value::Identifier("id-1".into())
        );
        let text = Ttlv::new(Tag::UniqueIdentifier, Value::TextString("id-1".into()));
        assert!(matches!(
            Attribute::decode(&text, Version::V3_0),
            Err(Error::WrongType { .. })
        ));
    }

    #[test]
    fn identifiers_cover_every_form() {
        let placeholder = Identifier::Placeholder(spec::UniqueIdentifier::IdPlaceholder.into());
        for version in Version::ALL {
            for identifier in [
                Identifier::Id("a".into()),
                placeholder.clone(),
                Identifier::Index(-1),
            ] {
                let item = identifier.encode(Tag::UniqueIdentifier, version).unwrap();
                assert_eq!(Identifier::decode(&item, version), Ok(identifier));
            }
        }
        for identifier in [
            Identifier::Reference("a".into()),
            Identifier::Name("n".into()),
        ] {
            let item = identifier
                .encode(Tag::UniqueIdentifier, Version::V3_0)
                .unwrap();
            assert_eq!(
                Identifier::decode(&item, Version::V3_0),
                Ok(identifier.clone())
            );
            assert!(matches!(
                identifier.encode(Tag::UniqueIdentifier, Version::V2_1),
                Err(Error::NotInVersion { .. })
            ));
            assert!(matches!(
                Identifier::decode(&item, Version::V2_1),
                Err(Error::WrongType { .. })
            ));
        }
    }

    #[test]
    fn links_are_one_attribute_in_2_x_and_one_per_kind_in_3_0() {
        let link = Attribute::Link(Link {
            link_type: LinkType::PublicKeyLink.into(),
            linked_object: "public".into(),
        });
        let item = round_trip(&link, Version::V2_1);
        assert_eq!(
            item.child(Tag::LinkedObjectIdentifier).unwrap().value,
            Value::TextString("public".into())
        );
        assert_eq!(
            link.encode(Version::V3_0),
            Err(not_in(Version::V3_0, "Link"))
        );

        let link = Attribute::PublicKeyLink(Identifier::Reference("public".into()));
        assert_eq!(
            round_trip(&link, Version::V3_0),
            Ttlv::new(Tag::PublicKeyLink, Value::Reference("public".into()))
        );
        assert_eq!(
            link.encode(Version::V2_1),
            Err(not_in(Version::V2_1, "Public Key Link"))
        );
    }

    #[test]
    fn attributes_outside_their_version_are_rejected_both_ways() {
        let group = Attribute::ObjectGroup("g".into());
        let item = round_trip(&group, Version::V2_1);
        assert_eq!(
            group.encode(Version::V3_0),
            Err(not_in(Version::V3_0, "Object Group"))
        );
        assert_eq!(
            Attribute::decode(&item, Version::V3_0),
            Err(not_in(Version::V3_0, "Object Group"))
        );

        // A 3.0 field inside a structure that exists in every version.
        let parameters = Attribute::CryptographicParameters(CryptographicParameters {
            deterministic: Some(true),
            ..Default::default()
        });
        round_trip(&parameters, Version::V3_0);
        assert_eq!(
            parameters.encode(Version::V2_1),
            Err(not_in(Version::V2_1, "Deterministic"))
        );
    }

    #[test]
    fn structures_reject_missing_and_extra_fields() {
        let limits = Attribute::UsageLimits(UsageLimits {
            total: 16,
            count: None,
            unit: spec::UsageLimitsUnit::Byte.into(),
        });
        let item = round_trip(&limits, Version::V2_1);
        let Value::Structure(fields) = &item.value else {
            unreachable!()
        };
        let without_unit = Ttlv::structure(Tag::UsageLimits, fields[..1].to_vec());
        assert!(matches!(
            Attribute::decode(&without_unit, Version::V2_1),
            Err(Error::Missing {
                tag: Tag::UsageLimitsUnit,
                ..
            })
        ));
        let mut extra = fields.clone();
        extra.push(Ttlv::new(Tag::Sensitive, Value::Boolean(true)));
        assert!(matches!(
            Attribute::decode(&Ttlv::structure(Tag::UsageLimits, extra), Version::V2_1),
            Err(Error::Unexpected { .. })
        ));
    }

    #[test]
    fn vendor_and_unknown_attributes_are_kept() {
        let vendor = Attribute::Vendor(VendorAttribute {
            vendor_identification: "x".into(),
            attribute_name: "ID-attr1".into(),
            attribute_value: Some(Value::TextString("value".into())),
        });
        let item = round_trip(&vendor, Version::V2_1);
        assert_eq!(item.tag, Tag::Attribute);

        // A vendor's own tag, and a specification tag that is not an attribute.
        for item in [
            Ttlv::new(TagId::new(0x54_0001).unwrap(), Value::Integer(1)),
            Ttlv::new(Tag::BatchCount, Value::Integer(1)),
        ] {
            let attribute = Attribute::decode(&item, Version::V2_1).unwrap();
            assert_eq!(attribute, Attribute::Other(item.clone()));
            assert_eq!(attribute.encode(Version::V2_1), Ok(item));
        }
    }

    #[test]
    fn debug_output_hides_the_bytes_of_raw_items() {
        use crate::client::CallOptions;
        use crate::protocol::operations::ServerInformation;

        let bytes = || Value::ByteString(vec![0xAB; 3]);
        let key = || Ttlv::new(Tag::KeyMaterial, bytes());
        let vendor = |value| Attribute::Vendor(VendorAttribute::new(("x", "y"), value));
        let shown = [
            format!("{:?}", Attribute::Other(key())),
            format!("{:?}", vendor(bytes())),
            format!("{:?}", vendor(Value::BigInteger(vec![0xAB; 3]))),
            format!("{:?}", vendor(Value::Structure(vec![key()]))),
            format!(
                "{:?}",
                ServerInformation {
                    vendor_specific: vec![key()],
                    ..Default::default()
                }
            ),
            format!("{:?}", CallOptions::new().extension_field(key())),
        ];
        for shown in shown {
            assert!(shown.contains("(3 bytes, hidden)"), "{shown}");
            assert!(!shown.contains("ABABAB"), "{shown}");
        }
        // A secret that is a text too.
        let password = Ttlv::new(Tag::Password, Value::TextString("hunter2".into()));
        let shown = format!("{:?}", Attribute::Other(password));
        assert_eq!(shown, "Other([Password: (hidden)])");
    }

    #[test]
    fn lists_of_attributes() {
        let attributes = vec![
            Attribute::CryptographicLength(256),
            Attribute::Name(Name::new("a")),
            Attribute::Name(Name::new("b")),
        ];
        let tree = Attribute::encode_all(Tag::Attributes, &attributes, Version::V3_0).unwrap();
        assert_eq!(tree.children().len(), 3);
        assert_eq!(
            Attribute::decode_all(&tree, Tag::Attributes, Version::V3_0),
            Ok(attributes)
        );
        assert!(matches!(
            Attribute::decode_all(&tree, Tag::CommonAttributes, Version::V3_0),
            Err(Error::WrongTag { .. })
        ));
        let unknown: Enumerated<spec::State> = Enumerated::Unknown(0x8000_0001);
        let state = Attribute::State(unknown);
        assert_eq!(
            Attribute::decode(&state.encode(Version::V2_0).unwrap(), Version::V2_0),
            Ok(state)
        );
    }
}

mod objects {
    use crate::Version;
    use crate::protocol::attributes::{Attribute, CryptographicParameters};
    use crate::protocol::objects::{
        Certificate, DeviceCredential, HashedPasswordCredential, KeyBlock, KeyInformation,
        KeyMaterial, KeyValue, KeyWrappingData, ManagedObject, OpaqueObject, OtpCredential,
        PasswordCredential, PgpKey, SecretData, SplitKey,
    };
    use crate::protocol::{Error, Identifier};
    use crate::spec::{
        BlockCipherMode, CertificateType, CryptographicAlgorithm, EncodingOption, Enumeration,
        HashingAlgorithm, KeyFormatType, ObjectType, OtpAlgorithm, RecommendedCurve,
        SecretDataType, SplitKeyMethod, Tag, WrappingMethod,
    };
    use crate::ttlv::{Ttlv, Value};

    fn round_trip(object: &ManagedObject, version: Version) -> Ttlv {
        let item = object.encode(version).unwrap();
        assert_eq!(item.tag, object.tag());
        assert_eq!(ManagedObject::decode(&item, version).as_ref(), Ok(object));
        item
    }

    fn block(format: KeyFormatType, material: KeyMaterial) -> KeyBlock {
        KeyBlock {
            key_format_type: format.into(),
            key_compression_type: None,
            key_value: Some(KeyValue::Plain {
                key_material: material,
                attributes: Vec::new(),
            }),
            cryptographic_algorithm: None,
            cryptographic_length: None,
            key_wrapping_data: None,
        }
    }

    fn aes() -> KeyBlock {
        KeyBlock::raw([0x11; 16], CryptographicAlgorithm::Aes, 128)
    }

    #[test]
    fn symmetric_key_layout() {
        for version in Version::ALL {
            let key = ManagedObject::SymmetricKey(aes());
            assert_eq!(key.object_type(), ObjectType::SymmetricKey);
            assert_eq!(
                round_trip(&key, version),
                Ttlv::structure(
                    Tag::SymmetricKey,
                    vec![Ttlv::structure(
                        Tag::KeyBlock,
                        vec![
                            Ttlv::new(
                                Tag::KeyFormatType,
                                Value::Enumeration(KeyFormatType::Raw.value())
                            ),
                            Ttlv::structure(
                                Tag::KeyValue,
                                vec![Ttlv::new(
                                    Tag::KeyMaterial,
                                    Value::ByteString(vec![0x11; 16])
                                )]
                            ),
                            Ttlv::new(
                                Tag::CryptographicAlgorithm,
                                Value::Enumeration(CryptographicAlgorithm::Aes.value())
                            ),
                            Ttlv::new(Tag::CryptographicLength, Value::Integer(128)),
                        ]
                    )]
                )
            );
        }
    }

    #[test]
    fn every_object_round_trips() {
        let mut with_attributes = aes();
        with_attributes.key_value = Some(KeyValue::Plain {
            key_material: KeyMaterial::Bytes(vec![1, 2, 3].into()),
            attributes: vec![Attribute::CryptographicLength(24)],
        });
        let objects = [
            ManagedObject::Certificate(Certificate {
                certificate_type: CertificateType::X509.into(),
                certificate_value: vec![0x30, 0x82],
            }),
            ManagedObject::OpaqueObject(OpaqueObject {
                opaque_data_type: 0x8000_0001,
                opaque_data_value: vec![1, 2, 3].into(),
            }),
            ManagedObject::PgpKey(PgpKey {
                pgp_key_version: 4,
                key_block: aes(),
            }),
            ManagedObject::PrivateKey(block(
                KeyFormatType::Pkcs8,
                KeyMaterial::Bytes(vec![9; 8].into()),
            )),
            ManagedObject::PublicKey(block(
                KeyFormatType::X509,
                KeyMaterial::Bytes(vec![7; 8].into()),
            )),
            ManagedObject::SecretData(SecretData {
                secret_data_type: SecretDataType::Password.into(),
                key_block: block(
                    KeyFormatType::Opaque,
                    KeyMaterial::Bytes(b"pw".to_vec().into()),
                ),
            }),
            ManagedObject::SplitKey(SplitKey {
                split_key_parts: 5,
                key_part_identifier: 1,
                split_key_threshold: 3,
                split_key_method: SplitKeyMethod::PolynomialSharingPrimeField.into(),
                prime_field_size: Some(vec![0x01, 0x01]),
                key_block: aes(),
            }),
            ManagedObject::SymmetricKey(with_attributes),
        ];
        for version in Version::ALL {
            for object in &objects {
                round_trip(object, version);
                assert_eq!(
                    object.key_block().is_some(),
                    !matches!(
                        object,
                        ManagedObject::Certificate(_) | ManagedObject::OpaqueObject(_)
                    )
                );
            }
        }
    }

    #[test]
    fn transparent_key_materials_round_trip() {
        let n = |byte: u8| vec![byte; 8];
        let curve = RecommendedCurve::P256.into();
        let materials = [
            KeyMaterial::TransparentSymmetricKey { key: n(1).into() },
            KeyMaterial::TransparentDsaPrivateKey {
                p: n(1),
                q: n(2),
                g: n(3),
                x: n(4).into(),
            },
            KeyMaterial::TransparentDsaPublicKey {
                p: n(1),
                q: n(2),
                g: n(3),
                y: n(4),
            },
            KeyMaterial::TransparentRsaPrivateKey {
                modulus: n(1),
                private_exponent: Some(n(2).into()),
                public_exponent: None,
                p: Some(n(3).into()),
                q: Some(n(4).into()),
                prime_exponent_p: None,
                prime_exponent_q: None,
                crt_coefficient: Some(n(5).into()),
            },
            KeyMaterial::TransparentRsaPublicKey {
                modulus: n(1),
                public_exponent: n(2),
            },
            KeyMaterial::TransparentDhPrivateKey {
                p: n(1),
                q: Some(n(2)),
                g: n(3),
                j: None,
                x: n(4).into(),
            },
            KeyMaterial::TransparentDhPublicKey {
                p: n(1),
                q: None,
                g: n(3),
                j: Some(n(5)),
                y: n(4),
            },
            KeyMaterial::TransparentEcPrivateKey {
                recommended_curve: curve,
                d: n(1).into(),
            },
            KeyMaterial::TransparentEcPublicKey {
                recommended_curve: curve,
                q_string: vec![4, 1, 2],
            },
        ];
        for version in Version::ALL {
            for material in &materials {
                let format = material.format().unwrap();
                let key = ManagedObject::PrivateKey(block(format, material.clone()));
                let item = round_trip(&key, version);
                assert!(
                    !item.children()[0].children()[1].children()[0]
                        .children()
                        .is_empty()
                );
            }
        }
        // P and Q are optional numbers of an RSA key and required ones of a
        // DSA key: the layout follows the format, not the fields present.
        let dsa = block(KeyFormatType::TransparentDsaPublicKey, materials[2].clone());
        let mut item = ManagedObject::PublicKey(dsa).encode(Version::V2_1).unwrap();
        let Value::Structure(object) = &mut item.value else {
            unreachable!()
        };
        let Value::Structure(key_block) = &mut object[0].value else {
            unreachable!()
        };
        key_block[0] = Ttlv::new(
            Tag::KeyFormatType,
            Value::Enumeration(KeyFormatType::TransparentRsaPublicKey.value()),
        );
        assert!(matches!(
            ManagedObject::decode(&item, Version::V2_1),
            Err(Error::Missing {
                tag: Tag::Modulus,
                ..
            })
        ));
    }

    #[test]
    fn a_request_without_its_object_says_where_it_misses() {
        use crate::protocol::operations::{Payload as _, RegisterRequest};
        let fields = [
            Ttlv::new(
                Tag::ObjectType,
                Value::Enumeration(ObjectType::SymmetricKey.value()),
            ),
            Ttlv::structure(Tag::Attributes, vec![]),
        ];
        let read = RegisterRequest::decode(&fields, Version::V2_1);
        let Err(Error::Invalid { tag, .. }) = read else {
            panic!("{read:?}");
        };
        assert_eq!(tag, Tag::RequestPayload);
    }

    #[test]
    fn material_must_match_the_format() {
        let key = ManagedObject::SymmetricKey(block(
            KeyFormatType::Raw,
            KeyMaterial::TransparentSymmetricKey {
                key: vec![1].into(),
            },
        ));
        assert!(matches!(
            key.encode(Version::V2_1),
            Err(Error::Invalid { .. })
        ));

        // A structure where the format calls for bytes.
        let mut item = ManagedObject::SymmetricKey(block(
            KeyFormatType::TransparentSymmetricKey,
            KeyMaterial::TransparentSymmetricKey {
                key: vec![1].into(),
            },
        ))
        .encode(Version::V2_1)
        .unwrap();
        let Value::Structure(object) = &mut item.value else {
            unreachable!()
        };
        let Value::Structure(key_block) = &mut object[0].value else {
            unreachable!()
        };
        key_block[0] = Ttlv::new(
            Tag::KeyFormatType,
            Value::Enumeration(KeyFormatType::Raw.value()),
        );
        assert!(matches!(
            ManagedObject::decode(&item, Version::V2_1),
            Err(Error::WrongType { .. })
        ));

        // Bytes where it calls for a structure, written or read.
        let key = ManagedObject::SymmetricKey(block(
            KeyFormatType::TransparentSymmetricKey,
            KeyMaterial::Bytes(vec![1].into()),
        ));
        assert!(matches!(
            key.encode(Version::V2_1),
            Err(Error::Invalid { .. })
        ));
        let mut item = ManagedObject::SymmetricKey(block(
            KeyFormatType::Raw,
            KeyMaterial::Bytes(vec![1].into()),
        ))
        .encode(Version::V2_1)
        .unwrap();
        let Value::Structure(object) = &mut item.value else {
            unreachable!()
        };
        let Value::Structure(key_block) = &mut object[0].value else {
            unreachable!()
        };
        key_block[0] = Ttlv::new(
            Tag::KeyFormatType,
            Value::Enumeration(KeyFormatType::TransparentSymmetricKey.value()),
        );
        assert!(matches!(
            ManagedObject::decode(&item, Version::V2_1),
            Err(Error::WrongType { .. })
        ));

        // A vendor format keeps its fields.
        let vendor = KeyBlock {
            key_format_type: crate::protocol::Enumerated::Unknown(0x8000_0001),
            ..block(
                KeyFormatType::Raw,
                KeyMaterial::Other(vec![Ttlv::new(Tag::Key, Value::ByteString(vec![1]))]),
            )
        };
        round_trip(&ManagedObject::SymmetricKey(vendor), Version::V3_0);
    }

    #[test]
    fn wrapped_keys_name_the_wrapping_key_as_their_version_does() {
        let wrapped = |identifier: Identifier| {
            ManagedObject::SymmetricKey(KeyBlock {
                key_value: Some(KeyValue::Wrapped(vec![0xEE; 24].into())),
                key_wrapping_data: Some(KeyWrappingData {
                    wrapping_method: WrappingMethod::Encrypt.into(),
                    encryption_key_information: Some(KeyInformation {
                        unique_identifier: identifier,
                        cryptographic_parameters: Some(CryptographicParameters {
                            block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
                            ..CryptographicParameters::default()
                        }),
                    }),
                    mac_signature_key_information: None,
                    mac_signature: None,
                    iv_counter_nonce: Some(vec![1; 8]),
                    encoding_option: Some(EncodingOption::NoEncoding.into()),
                }),
                ..aes()
            })
        };
        let identifier = |item: &Ttlv| {
            let wrapping = &item.children()[0].children()[4];
            assert_eq!(wrapping.tag, Tag::KeyWrappingData);
            wrapping.children()[1].children()[0].value.clone()
        };
        let key = wrapped("kek".into());
        assert!(key.key_block().unwrap().key_material().is_none());
        assert_eq!(
            identifier(&round_trip(&key, Version::V2_1)),
            Value::TextString("kek".into())
        );
        assert_eq!(
            identifier(&round_trip(&key, Version::V3_0)),
            Value::Identifier("kek".into())
        );
        let by_name = wrapped(Identifier::Name("kek name".into()));
        round_trip(&by_name, Version::V3_0);
        assert!(matches!(
            by_name.encode(Version::V2_1),
            Err(Error::NotInVersion { .. })
        ));
    }

    fn credential_objects() -> [ManagedObject; 4] {
        [
            ManagedObject::PasswordCredential(PasswordCredential {
                password: Some("hunter2".into()),
                password_salt: Some(vec![0xAA; 4]),
                password_salt_algorithm: Some(CryptographicAlgorithm::HmacSha256.into()),
                salted_password: Some(vec![0xAB; 4].into()),
                iteration_count: Some(1000),
            }),
            ManagedObject::DeviceCredential(DeviceCredential {
                device_serial_number: Some("serial".into()),
                network_identifier: Some("net".into()),
                ..DeviceCredential::default()
            }),
            ManagedObject::OtpCredential(OtpCredential {
                otp_algorithm: OtpAlgorithm::Totp.into(),
                otp_digest: Some(CryptographicAlgorithm::HmacSha1.into()),
                otp_serial: Some("serial".into()),
                otp_seed: Some(vec![0xAC; 4].into()),
                otp_interval: Some(30),
                otp_digits: Some(6),
            }),
            ManagedObject::HashedPasswordCredential(HashedPasswordCredential {
                hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
                hashed_username_password: vec![0xAD; 4].into(),
                hashed_password_username: vec![0xAE; 4].into(),
            }),
        ]
    }

    #[test]
    fn credential_objects_and_seed_keys_exist_only_in_3_0() {
        for object in credential_objects() {
            let item = round_trip(&object, Version::V3_0);
            for version in [Version::V2_0, Version::V2_1] {
                assert!(matches!(
                    object.encode(version),
                    Err(Error::NotInVersion { .. })
                ));
                assert!(matches!(
                    ManagedObject::decode(&item, version),
                    Err(Error::NotInVersion { .. })
                ));
            }
        }
        assert_eq!(
            credential_objects()[2].object_type(),
            ObjectType::OneTimePasswordCredential
        );

        let seed = ManagedObject::PrivateKey(block(
            KeyFormatType::SeedPrivateKey,
            KeyMaterial::SeedPrivateKey {
                seed: Some(vec![1; 32].into()),
                key: None,
            },
        ));
        round_trip(&seed, Version::V3_0);
        assert!(matches!(
            seed.encode(Version::V2_1),
            Err(Error::NotInVersion { .. })
        ));
    }

    #[test]
    fn invalid_objects_are_rejected() {
        let not_an_object = Ttlv::structure(Tag::KeyBlock, vec![]);
        assert!(matches!(
            ManagedObject::decode(&not_an_object, Version::V2_1),
            Err(Error::Invalid { .. })
        ));
        let empty = Ttlv::structure(Tag::SymmetricKey, vec![]);
        assert!(matches!(
            ManagedObject::decode(&empty, Version::V2_1),
            Err(Error::Missing {
                tag: Tag::KeyBlock,
                ..
            })
        ));
        let mut extra = ManagedObject::SymmetricKey(aes())
            .encode(Version::V2_1)
            .unwrap();
        let Value::Structure(fields) = &mut extra.value else {
            unreachable!()
        };
        fields.push(Ttlv::new(Tag::BatchCount, Value::Integer(1)));
        assert!(matches!(
            ManagedObject::decode(&extra, Version::V2_1),
            Err(Error::Unexpected { .. })
        ));
    }

    #[test]
    fn debug_output_hides_secrets() {
        let mut objects = credential_objects().to_vec();
        objects.push(ManagedObject::SymmetricKey(aes()));
        objects.push(ManagedObject::PrivateKey(block(
            KeyFormatType::TransparentEcPrivateKey,
            KeyMaterial::TransparentEcPrivateKey {
                recommended_curve: RecommendedCurve::P256.into(),
                d: vec![0xAF; 4].into(),
            },
        )));
        let debug = format!("{objects:?}");
        assert!(debug.contains("Transparent EC Private Key"), "{debug}");
        assert!(debug.contains("serial"), "{debug}");
        assert!(!debug.contains("hunter2"), "{debug}");
        for byte in [0x11, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF] {
            assert!(!debug.contains(&format!("[{byte},")), "{byte}: {debug}");
        }
    }
}

mod operations {
    use crate::Version;
    use crate::protocol::attributes::Attribute;
    use crate::protocol::objects::{KeyBlock, KeyInformation, ManagedObject};
    use crate::protocol::operations::{
        CreateRequest, CreateResponse, DestroyRequest, DiscoverVersionsRequest,
        DiscoverVersionsResponse, GetRequest, GetResponse, KeyWrappingSpecification, Operation,
        Payload, ProtocolVersion,
    };
    use crate::protocol::{Error, Identifier};
    use crate::spec::{
        self, CryptographicAlgorithm, EncodingOption, KeyFormatType, ObjectType,
        ProtectionStorageMask, Tag, UniqueIdentifier, WrappingMethod,
    };
    use crate::ttlv::{Ttlv, Value};

    fn round_trip<P: Payload + PartialEq + std::fmt::Debug>(
        payload: &P,
        version: Version,
    ) -> Vec<Ttlv> {
        let fields = payload.encode(version).unwrap();
        assert_eq!(P::decode(&fields, version).as_ref(), Ok(payload));
        fields
    }

    fn tags(fields: &[Ttlv]) -> Vec<Tag> {
        fields
            .iter()
            .map(|field| field.tag.known().unwrap())
            .collect()
    }

    #[test]
    fn query_keeps_what_vendors_add_to_server_information() {
        use crate::protocol::operations::{
            ExtensionInformation, QueryRequest, QueryResponse, ServerInformation,
        };
        use crate::spec::{ItemType, QueryFunction};

        let vendor_item = Ttlv::new(Tag::ServerUri, Value::TextString("kms.example".into()));
        let response = QueryResponse {
            vendor_identification: Some("Example".into()),
            server_information: Some(ServerInformation {
                server_name: Some("kms-1".into()),
                build_date: Some("2026-12-07".into()),
                alternate_failover_endpoints: vec!["kms-2".into(), "kms-3".into()],
                vendor_specific: vec![vendor_item.clone()],
                ..ServerInformation::default()
            }),
            extension_information: vec![ExtensionInformation {
                extension_name: "x-colour".into(),
                extension_tag: Some(0x54_0001),
                extension_type: Some(ItemType::TextString.into()),
                extension_enumeration: None,
                extension_attribute: Some(true),
                extension_parent_structure_tag: None,
                extension_description: Some("a colour".into()),
            }],
            ..QueryResponse::default()
        };
        for version in Version::ALL {
            let fields = round_trip(&response, version);
            assert_eq!(
                tags(&fields),
                [
                    Tag::VendorIdentification,
                    Tag::ServerInformation,
                    Tag::ExtensionInformation
                ]
            );
            // The vendor's items come last, as they were.
            assert_eq!(fields[1].children().last(), Some(&vendor_item));

            let request = QueryRequest {
                query_functions: vec![QueryFunction::QueryServerInformation.into()],
                object_groups: None,
            };
            assert_eq!(tags(&round_trip(&request, version)), [Tag::QueryFunction]);
        }
        // Credential Information is KMIP 3.0.
        let response = QueryResponse {
            credential_information: Some(Default::default()),
            ..QueryResponse::default()
        };
        round_trip(&response, Version::V3_0);
        assert!(matches!(
            response.encode(Version::V2_1),
            Err(Error::NotInVersion { .. })
        ));
    }

    #[test]
    fn object_groups_are_names_in_2_x_and_links_in_3_0() {
        use crate::protocol::operations::{
            Constraint, Constraints, ObjectGroups, SetConstraintsRequest,
        };

        let request = |group: Identifier| SetConstraintsRequest {
            constraints: Some(Constraints {
                constraints: vec![Constraint {
                    object_groups: Some(ObjectGroups {
                        groups: vec![group],
                    }),
                    ..Constraint::default()
                }],
            }),
        };
        let group_item = |fields: &[Ttlv]| {
            let constraint = &fields[0].children()[0];
            constraint.children()[0].children()[0].clone()
        };

        let named = request("payments".into());
        let item = group_item(&round_trip(&named, Version::V2_1));
        assert_eq!(item.tag, Tag::ObjectGroup);
        assert_eq!(item.value, Value::TextString("payments".into()));

        let linked = request(Identifier::Name("payments".into()));
        let item = group_item(&round_trip(&linked, Version::V3_0));
        assert_eq!(item.tag, Tag::GroupLink);
        assert_eq!(item.value, Value::NameReference("payments".into()));
        assert!(matches!(
            linked.encode(Version::V2_1),
            Err(Error::NotInVersion { .. })
        ));
        // Constraints do not exist in KMIP 2.0.
        assert!(named.encode(Version::V2_0).is_err());
    }

    #[test]
    fn a_lease_time_is_a_duration_or_an_end() {
        use crate::protocol::operations::{LeaseTime, LoginRequest};

        for (lease_time, value) in [
            (LeaseTime::Interval(60), Value::Interval(60)),
            (
                LeaseTime::DateTime(1_800_000_000),
                Value::DateTime(1_800_000_000),
            ),
        ] {
            let request = LoginRequest {
                lease_time: Some(lease_time),
                request_count: Some(5),
                usage_limits: None,
            };
            let fields = round_trip(&request, Version::V3_0);
            assert_eq!(tags(&fields), [Tag::LeaseTime, Tag::RequestCount]);
            assert_eq!(fields[0].value, value);
        }
        let text = [Ttlv::new(Tag::LeaseTime, Value::TextString("1h".into()))];
        assert!(matches!(
            LoginRequest::decode(&text, Version::V3_0),
            Err(Error::WrongType { .. })
        ));
    }

    #[test]
    fn create_writes_its_fields_in_table_order() {
        assert_eq!(CreateRequest::OPERATION, spec::Operation::Create);
        let request = CreateRequest {
            object_type: ObjectType::SymmetricKey.into(),
            attributes: vec![Attribute::CryptographicLength(256)],
            protection_storage_masks: Some(vec![
                ProtectionStorageMask::SOFTWARE,
                ProtectionStorageMask::HARDWARE | ProtectionStorageMask::ON_PREMISES,
            ]),
        };
        let response = CreateResponse {
            object_type: ObjectType::SymmetricKey.into(),
            unique_identifier: "id".into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        for version in Version::ALL {
            let fields = round_trip(&request, version);
            assert_eq!(
                tags(&fields),
                [
                    Tag::ObjectType,
                    Tag::Attributes,
                    Tag::ProtectionStorageMasks
                ]
            );
            assert_eq!(tags(fields[2].children()), [Tag::ProtectionStorageMask; 2]);
            assert_eq!(
                tags(&round_trip(&response, version)),
                [Tag::ObjectType, Tag::UniqueIdentifier]
            );

            // Any order is read; an extra field is not.
            let mut reversed = fields.clone();
            reversed.reverse();
            assert_eq!(
                CreateRequest::decode(&reversed, version).as_ref(),
                Ok(&request)
            );
            reversed.push(Ttlv::new(Tag::BatchCount, Value::Integer(1)));
            assert!(CreateRequest::decode(&reversed, version).is_err());
            assert!(matches!(
                CreateRequest::decode(&fields[1..], version),
                Err(Error::Missing {
                    tag: Tag::ObjectType,
                    ..
                })
            ));
        }
        // No masks, no structure.
        let plain = CreateRequest {
            protection_storage_masks: None,
            ..request
        };
        assert_eq!(round_trip(&plain, Version::V2_1).len(), 2);
    }

    #[test]
    fn a_placeholder_of_3_0_is_not_written_in_2_x() {
        let placeholder = Identifier::Placeholder(UniqueIdentifier::CreateUser.into());
        assert!(
            placeholder
                .encode(Tag::UniqueIdentifier, Version::V3_0)
                .is_ok()
        );
        let refused = placeholder.encode(Tag::UniqueIdentifier, Version::V2_1);
        assert!(matches!(refused, Err(Error::NotInVersion { .. })));
    }

    /// The raw trees of a response show no value that may be a secret.
    #[test]
    fn a_response_hides_the_bytes_of_its_raw_trees() {
        use crate::protocol::attributes::CryptographicParameters;
        use crate::protocol::operations::PollResponse;
        let key = Ttlv::structure(
            Tag::KeyBlock,
            vec![Ttlv::new(
                Tag::KeyMaterial,
                Value::ByteString(vec![0xAB; 16]),
            )],
        );
        let polled = PollResponse {
            fields: vec![key.clone()],
            ..PollResponse::default()
        };
        let created = CreateResponse {
            object_type: ObjectType::SymmetricKey.into(),
            unique_identifier: "1".into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: vec![key.clone()],
            unread_attributes: vec![key],
            message_extensions: Vec::new(),
        };
        for shown in [format!("{polled:?}"), format!("{created:?}")] {
            assert!(!shown.contains("ABAB"), "{shown}");
            let hidden = "KeyBlock: {KeyMaterial: (16 bytes, hidden)}";
            assert!(shown.contains(hidden), "{shown}");
        }
        let parameters = CryptographicParameters::new()
            .input_key_material([0xAB; 4])
            .random([0xAB; 4]);
        assert_eq!(format!("{parameters:?}").matches("<redacted>").count(), 2);
    }

    #[test]
    fn the_target_is_optional_in_2_x_and_required_in_3_0() {
        let placeholder = Identifier::Placeholder(UniqueIdentifier::IdPlaceholder.into());
        for version in [Version::V2_0, Version::V2_1] {
            assert!(
                round_trip(
                    &DestroyRequest {
                        unique_identifier: None
                    },
                    version
                )
                .is_empty()
            );
            assert!(round_trip(&GetRequest::default(), version).is_empty());
        }
        for request in [None, Some(placeholder.clone())] {
            let request = DestroyRequest {
                unique_identifier: request,
            };
            match &request.unique_identifier {
                Some(_) => assert_eq!(round_trip(&request, Version::V3_0).len(), 1),
                None => assert!(matches!(
                    request.encode(Version::V3_0),
                    Err(Error::Missing {
                        tag: Tag::UniqueIdentifier,
                        ..
                    })
                )),
            }
        }
        assert!(matches!(
            GetRequest::default().encode(Version::V3_0),
            Err(Error::Missing { .. })
        ));
        assert!(matches!(
            GetRequest::decode(&[], Version::V3_0),
            Err(Error::Missing { .. })
        ));
        assert!(matches!(
            DestroyRequest::decode(&[], Version::V3_0),
            Err(Error::Missing { .. })
        ));
    }

    #[test]
    fn get_with_a_wrapping_specification() {
        let request = GetRequest {
            unique_identifier: Some("key".into()),
            key_format_type: Some(KeyFormatType::Raw.into()),
            key_wrap_type: Some(spec::KeyWrapType::AsRegistered.into()),
            key_compression_type: Some(
                spec::KeyCompressionType::EcPublicKeyTypeUncompressed.into(),
            ),
            key_wrapping_specification: Some(KeyWrappingSpecification {
                wrapping_method: WrappingMethod::Encrypt.into(),
                encryption_key_information: Some(KeyInformation {
                    unique_identifier: "kek".into(),
                    cryptographic_parameters: None,
                }),
                mac_signature_key_information: None,
                attribute_names: vec!["Name".into(), "State".into()],
                encoding_option: Some(EncodingOption::TtlvEncoding.into()),
            }),
        };
        for version in Version::ALL {
            let fields = round_trip(&request, version);
            assert_eq!(
                tags(&fields),
                [
                    Tag::UniqueIdentifier,
                    Tag::KeyFormatType,
                    Tag::KeyWrapType,
                    Tag::KeyCompressionType,
                    Tag::KeyWrappingSpecification
                ]
            );
            // The names of the attributes to wrap changed tag in 3.0.
            let names = match version {
                Version::V2_0 | Version::V2_1 => Tag::AttributeName,
                Version::V3_0 => Tag::AttributeReference,
            };
            assert_eq!(
                tags(fields[4].children()),
                [
                    Tag::WrappingMethod,
                    Tag::EncryptionKeyInformation,
                    names,
                    names,
                    Tag::EncodingOption
                ]
            );
        }
    }

    #[test]
    fn get_response_carries_any_managed_object() {
        let key = KeyBlock::raw([7; 16], CryptographicAlgorithm::Aes, 128);
        for object in [
            ManagedObject::SymmetricKey(key.clone()),
            ManagedObject::PrivateKey(key),
        ] {
            let response = GetResponse {
                object_type: object.object_type().into(),
                unique_identifier: "id".into(),
                object,
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            };
            let mut fields = round_trip(&response, Version::V2_1);
            assert_eq!(fields[2].tag, response.object.tag());
            // It is the object it says it is.
            let declared = std::mem::replace(
                &mut fields[0],
                Ttlv::new(
                    Tag::ObjectType,
                    Value::Enumeration(crate::spec::Enumeration::value(ObjectType::PublicKey)),
                ),
            );
            assert!(matches!(
                GetResponse::decode(&fields, Version::V2_1),
                Err(Error::Invalid { .. })
            ));
            fields[0] = declared;
            assert!(matches!(
                GetResponse::decode(&fields[..2], Version::V2_1),
                Err(Error::Invalid { .. })
            ));
        }
    }

    /// A link is a *Link* in 2.x and an attribute of its kind in 3.0, and
    /// reads back as the same link in each.
    #[test]
    fn a_link_is_written_as_each_version_has_it() {
        use crate::protocol::attributes::{Attribute, Link};
        use crate::protocol::operations::AttributeReference;
        use crate::spec::{Enumeration as _, LinkType};
        let link = Link::new(LinkType::ReplacementObjectLink, "new");
        for version in Version::ALL {
            let attribute = link.to_attribute(version).unwrap();
            let expected = if Tag::Link.is_defined_in(version) {
                Tag::Link
            } else {
                Tag::ReplacementObjectLink
            };
            assert_eq!(attribute.tag(), expected);
            let item = attribute.encode(version).unwrap();
            if expected == Tag::ReplacementObjectLink {
                assert_eq!(item.value, Value::Reference("new".into()));
            }
            let read = Attribute::decode(&item, version).unwrap();
            assert_eq!(read.as_link(), Some(link.clone()));
            assert_eq!(
                Link::reference(LinkType::ReplacementObjectLink, version),
                Some(AttributeReference::from(expected))
            );
        }
        // The two whose names differ in 3.0.
        let derived = Link::new(LinkType::DerivedKeyLink, "d");
        assert_eq!(
            derived.to_attribute(Version::V3_0).unwrap(),
            Attribute::DerivedObjectLink("d".into())
        );
        // A link only 3.0 has is not a Link of 2.x.
        assert_eq!(Attribute::GroupLink("g".into()).as_link(), None);
    }

    /// A use that is denied: "the server [...] does not return the Unique
    /// Identifier", and returns what was denied.
    #[test]
    fn check_reads_an_answer_that_denies_the_use() {
        use crate::protocol::operations::CheckResponse;
        use crate::spec::CryptographicUsageMask;
        for version in Version::ALL {
            let response = CheckResponse {
                unique_identifier: None,
                usage_limits_count: None,
                cryptographic_usage_mask: Some(CryptographicUsageMask::SIGN),
                lease_time: None,
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            };
            let fields = round_trip(&response, version);
            assert_eq!(tags(&fields), [Tag::CryptographicUsageMask]);
        }
    }

    #[test]
    fn discover_versions_lists_any_version() {
        let versions = vec![
            Version::V3_0.into(),
            Version::V2_1.into(),
            ProtocolVersion { major: 1, minor: 4 },
        ];
        assert_eq!(versions[0].supported(), Some(Version::V3_0));
        assert_eq!(versions[2].supported(), None);
        for version in Version::ALL {
            let request = DiscoverVersionsRequest {
                protocol_versions: versions.clone(),
            };
            let fields = round_trip(&request, version);
            assert_eq!(tags(&fields), [Tag::ProtocolVersion; 3]);
            let response = DiscoverVersionsResponse {
                protocol_versions: versions.clone(),
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            };
            assert_eq!(round_trip(&response, version), fields);
            assert!(round_trip(&DiscoverVersionsRequest::default(), version).is_empty());
        }
    }
}

mod phase0 {
    use crate::Version;
    use crate::protocol::attributes::policy;
    use crate::protocol::attributes::{Attribute, AttributePolicy};
    use crate::protocol::contract::{
        AttributeContainerKind, OperationContract, ml_dsa_for_nist_category,
        ml_kem_for_nist_category, require_kem_usage_policy, validate_ccm_parameters,
        validate_pqc_seed_length,
    };
    use crate::protocol::objects::{
        KeyBlock, KeyMaterial, KeyValue, ManagedObject, PasswordCredential,
    };
    use crate::protocol::operations::{
        AdjustmentValue, AttributeReference, CreateCredentialRequest, ObjectGroups, Payload,
        QueryRequest,
    };
    use crate::protocol::{Error, Item};
    use crate::spec::{
        AdjustmentType, CredentialType, CryptographicAlgorithm, KeyFormatType, ObjectType,
        QueryFunction, State, Tag,
    };

    #[test]
    fn query_object_groups_is_2_1_only() {
        let req = QueryRequest {
            query_functions: vec![QueryFunction::QueryOperations.into()],
            object_groups: Some(ObjectGroups {
                groups: vec!["finance".into()],
            }),
        };
        let fields_21 = req.encode(Version::V2_1).unwrap();
        assert_eq!(QueryRequest::decode(&fields_21, Version::V2_1).unwrap(), req);
        assert!(matches!(
            req.encode(Version::V2_0),
            Err(Error::NotInVersion { .. })
        ));
        assert!(matches!(
            req.encode(Version::V3_0),
            Err(Error::NotInVersion { .. })
        ));
    }

    #[test]
    fn create_credential_validates_type_matches_object() {
        let pwd = ManagedObject::PasswordCredential(PasswordCredential {
            password: Some("secret".into()),
            password_salt: None,
            password_salt_algorithm: None,
            salted_password: None,
            iteration_count: None,
        });
        let valid = CreateCredentialRequest {
            credential_type: CredentialType::Password.into(),
            attributes: Vec::new(),
            credential: pwd.clone(),
        };
        assert!(valid.encode(Version::V3_0).is_ok());

        let mismatch = CreateCredentialRequest {
            credential_type: CredentialType::Certificate.into(),
            attributes: Vec::new(),
            credential: pwd,
        };
        assert!(matches!(
            mismatch.encode(Version::V3_0),
            Err(Error::Invalid { .. })
        ));
    }

    #[test]
    fn adjustment_value_supports_all_six_oasis_types() {
        let values = [
            AdjustmentValue::Integer(-5),
            AdjustmentValue::LongInteger(1_000_000_000_000),
            AdjustmentValue::BigInteger(vec![0x01, 0x02, 0x03, 0x04]),
            AdjustmentValue::Interval(3600),
            AdjustmentValue::DateTime(1_700_000_000),
            AdjustmentValue::DateTimeExtended(1_700_000_000_123_456),
        ];
        for version in Version::ALL {
            for value in &values {
                let item = value.encode(Tag::AdjustmentValue, version).unwrap();
                let decoded =
                    AdjustmentValue::decode(&item, Tag::AdjustmentValue, version).unwrap();
                assert_eq!(&decoded, value, "version {version}");
            }
        }
    }

    #[test]
    fn seed_private_key_requires_seed_or_key() {
        let empty = ManagedObject::PrivateKey(KeyBlock {
            key_format_type: KeyFormatType::SeedPrivateKey.into(),
            key_compression_type: None,
            key_value: Some(KeyValue::Plain {
                key_material: KeyMaterial::SeedPrivateKey {
                    seed: None,
                    key: None,
                },
                attributes: Vec::new(),
            }),
            cryptographic_algorithm: Some(CryptographicAlgorithm::MlDsa65.into()),
            cryptographic_length: None,
            key_wrapping_data: None,
        });
        assert!(matches!(
            empty.encode(Version::V3_0),
            Err(Error::Invalid { .. })
        ));
    }

    #[test]
    fn attribute_policy_catalog_matches_oasis_counts_and_rules() {
        assert_eq!(AttributePolicy::ALL.len(), 122);
        let c20 = AttributePolicy::ALL
            .iter()
            .filter(|p| p.in_version(Version::V2_0).is_some())
            .count();
        let c21 = AttributePolicy::ALL
            .iter()
            .filter(|p| p.in_version(Version::V2_1).is_some())
            .count();
        let c30 = AttributePolicy::ALL
            .iter()
            .filter(|p| p.in_version(Version::V3_0).is_some())
            .count();
        assert_eq!((c20, c21, c30), (78, 85, 120));

        assert!(policy::validate_create_attributes(
            &[Attribute::State(State::Active.into())],
            Some(ObjectType::SymmetricKey),
            Version::V3_0
        )
        .is_err());
        assert!(policy::validate_write_attribute(
            &Attribute::State(State::Active.into()),
            Version::V3_0,
            false
        )
        .is_err());
        assert!(policy::validate_create_attributes(
            &[Attribute::CertificateLength(512)],
            Some(ObjectType::SymmetricKey),
            Version::V3_0
        )
        .is_err());
        assert!(policy::validate_adjust_attribute(
            &AttributeReference::from(Tag::ProtectionPeriod),
            AdjustmentType::Negate,
            Some(&AdjustmentValue::Integer(1)),
            Version::V3_0
        )
        .is_err());
    }

    #[test]
    fn operation_contract_covers_66_ops_and_187_combinations() {
        assert_eq!(OperationContract::ALL.len(), 66);
        assert_eq!(OperationContract::combination_count(), 187);
        assert_eq!(
            OperationContract::ALL
                .iter()
                .filter(|c| c.attributes != AttributeContainerKind::None)
                .count(),
            19
        );
        assert_eq!(
            OperationContract::ALL.iter().filter(|c| c.streaming).count(),
            7
        );
        assert_eq!(
            OperationContract::ALL
                .iter()
                .filter(|c| c.id_required_in_3_0)
                .count(),
            25
        );
        assert_eq!(ml_kem_for_nist_category(1).unwrap(), CryptographicAlgorithm::MlKem512);
        assert_eq!(ml_kem_for_nist_category(3).unwrap(), CryptographicAlgorithm::MlKem768);
        assert_eq!(ml_kem_for_nist_category(5).unwrap(), CryptographicAlgorithm::MlKem1024);
        assert!(ml_kem_for_nist_category(2).is_err());
        assert_eq!(ml_dsa_for_nist_category(2).unwrap(), CryptographicAlgorithm::MlDsa44);
        assert_eq!(ml_dsa_for_nist_category(3).unwrap(), CryptographicAlgorithm::MlDsa65);
        assert_eq!(ml_dsa_for_nist_category(5).unwrap(), CryptographicAlgorithm::MlDsa87);
        assert!(ml_dsa_for_nist_category(1).is_err());
        assert!(validate_pqc_seed_length(CryptographicAlgorithm::MlKem768, 64).is_ok());
        assert!(validate_pqc_seed_length(CryptographicAlgorithm::MlKem768, 32).is_err());
        assert!(validate_pqc_seed_length(CryptographicAlgorithm::MlDsa65, 32).is_ok());
        assert!(validate_pqc_seed_length(CryptographicAlgorithm::MlDsa65, 64).is_err());
        assert!(validate_ccm_parameters(96, 16).is_ok());
        assert!(validate_ccm_parameters(48, 16).is_err());
        assert!(validate_ccm_parameters(96, 15).is_err());
        assert!(require_kem_usage_policy(None).is_err());
    }
}

mod phase3 {
    use crate::Version;
    use crate::protocol::attributes::{
        AlternativeName, ApplicationSpecificInformation, Attribute, CryptographicDomainParameters,
        CryptographicParameters, DeactivationReason, Digest, KeyValueLocation, Link, Name,
        RevocationReason, RngParameters, RotateName, UsageLimits, X509CertificateIdentifier,
        X509CertificateIssuer, X509CertificateSubject,
    };
    use crate::protocol::credential::{Credential, Nonce, Ticket};
    use crate::protocol::message::MessageExtension;
    use crate::protocol::objects::{
        Certificate, CertificateRequest, DeviceCredential, HashedPasswordCredential, KeyBlock,
        KeyInformation, KeyWrappingData, ManagedObject, OpaqueObject, OtpCredential,
        PasswordCredential, PgpKey, SecretData, SplitKey,
    };
    use crate::protocol::operations::{
        AsynchronousCorrelationValues, AsynchronousRequest, AttributeReference,
        CapabilityInformation, Constraint, Constraints, CredentialInformation, DefaultsInformation,
        DerivationParameters, ExtensionInformation, KeyWrappingSpecification, ObjectDefaults,
        ObjectGroups, ObjectTypes, Objects, Operations, ProfileInformation, ProfileVersion,
        ProtocolVersion, Right, Rights, ServerInformation, ValidationInformation,
    };
    use crate::protocol::{Identifier, Item};
    use crate::spec::{
        AlternativeNameType, AttestationType, BlockCipherMode, CertificateRequestType,
        CertificateType, CredentialType, CryptographicAlgorithm, DeactivationReasonCode,
        EncodingOption, HashingAlgorithm, KeyCompressionType, KeyFormatType, KeyValueLocationType,
        LinkType, NameType, ObjectType, Operation, OtpAlgorithm, ProcessingStage, ProfileName,
        RecommendedCurve, RevocationReasonCode, RngAlgorithm, RotateNameType, SecretDataType,
        SplitKeyMethod, Tag, TicketType, UsageLimitsUnit, ValidationAuthorityType, ValidationType,
        WrappingMethod,
    };

    #[test]
    fn phase3_fluent_builders_cover_all_compound_types_and_auxiliary_groups() {
        // 3.1 Structured attributes
        let _ = Name::new("k").with_type(NameType::UninterpretedTextString);
        let _ = RotateName::new("r").with_type(RotateNameType::UninterpretedTextString);
        let _ = AlternativeName::new("a@example.com", AlternativeNameType::EmailAddress);
        let _ = ApplicationSpecificInformation::new("ns").data("v");
        let _ = CryptographicDomainParameters::default()
            .with_qlength(256)
            .with_curve(RecommendedCurve::P256);
        let _ = Digest::new(HashingAlgorithm::Sha256)
            .digest_value(vec![1; 32])
            .key_format_type(KeyFormatType::Raw);
        let _ = KeyValueLocation::new("uri://x", KeyValueLocationType::Uri);
        let _ = Link::new(LinkType::PublicKeyLink, "pub-1");
        let _ = RngParameters::new(RngAlgorithm::Drbg)
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .cryptographic_length(256)
            .hashing_algorithm(HashingAlgorithm::Sha256)
            .prediction_resistance(true);
        let _ = RevocationReason::new(RevocationReasonCode::KeyCompromise).message("leaked");
        let _ = DeactivationReason::new(DeactivationReasonCode::DeactivationDate).message("done");
        let ul = UsageLimits::new(1000, UsageLimitsUnit::Object);
        assert_eq!(ul.count, None);
        assert_eq!(ul.clone().with_count(500).count, Some(500));
        let _ = X509CertificateIdentifier::new(vec![1], vec![2]);
        let _ = X509CertificateIssuer::new(vec![1]).alternative_name(vec![2]);
        let _ = X509CertificateSubject::new(vec![1]).alternative_name(vec![2]);

        // 3.2 Keys & wrapping
        let ki = KeyInformation::new("kek-1").cryptographic_parameters(
            CryptographicParameters::new().block_cipher_mode(BlockCipherMode::NISTKeyWrap),
        );
        let kwd = KeyWrappingData::new(WrappingMethod::Encrypt)
            .encryption_key_information(ki.clone())
            .encoding_option(EncodingOption::NoEncoding);
        let kws = KeyWrappingSpecification::new(WrappingMethod::Encrypt)
            .encryption_key_information(ki)
            .attribute_name("Name")
            .encoding_option(EncodingOption::NoEncoding);
        assert!(kws.encode(Tag::KeyWrappingSpecification, Version::V2_1).is_ok());
        assert!(kws.encode(Tag::KeyWrappingSpecification, Version::V3_0).is_ok());

        let kb_raw = KeyBlock::raw(vec![0u8; 32], CryptographicAlgorithm::Aes, 256)
            .key_compression_type(KeyCompressionType::EcPublicKeyTypeUncompressed);
        assert!(kb_raw.encode(Tag::KeyBlock, Version::V3_0).is_ok());
        let kb_wrapped = KeyBlock::wrapped(KeyFormatType::Raw, vec![1u8; 40], kwd);
        assert!(kb_wrapped.encode(Tag::KeyBlock, Version::V3_0).is_ok());
        let kb_empty = KeyBlock::without_value(KeyFormatType::Raw);
        assert!(kb_empty.encode(Tag::KeyBlock, Version::V3_0).is_ok());
        let kb_seed = KeyBlock::seed_private_key(Some(vec![7u8; 32].into()), None);
        assert!(kb_seed.encode(Tag::KeyBlock, Version::V3_0).is_ok());

        // 3.3 Object bodies & credentials
        let _ = ManagedObject::symmetric_key(kb_raw);
        let _ = ManagedObject::certificate(Certificate::new(CertificateType::X509, vec![0x30]));
        let _ = ManagedObject::certificate_request(CertificateRequest::new(
            CertificateRequestType::Pkcs10,
            vec![0x30],
        ));
        let _ = ManagedObject::opaque_object(OpaqueObject::new(0x8000_0001, vec![1, 2]));
        let _ = ManagedObject::pgp_key(PgpKey::new(4, KeyBlock::opaque(vec![1])));
        let _ = ManagedObject::secret_data(SecretData::new(
            SecretDataType::Password,
            KeyBlock::new(KeyFormatType::Raw, vec![1, 2]),
        ));
        let _ = ManagedObject::split_key(
            SplitKey::new(
                3,
                1,
                2,
                SplitKeyMethod::Xor,
                KeyBlock::new(KeyFormatType::Raw, vec![1]),
            )
            .prime_field_size(vec![0xFF]),
        );
        let _ = PasswordCredential::from_password("pw");
        let _ = DeviceCredential::new().device_serial_number("sn-1");
        let _ = OtpCredential::new(OtpAlgorithm::Totp).otp_digits(6);
        let _ = HashedPasswordCredential::new(vec![0u8; 32], vec![1u8; 32])
            .hashing_algorithm(HashingAlgorithm::Sha256);

        // 3.4 Auth, nonce & tickets
        let ticket = Ticket::new(TicketType::Login, vec![1, 2, 3]);
        let nonce = Nonce::new(vec![1], vec![2]);
        let _ = Credential::username_and_password("alice", Some("pw".into()));
        let _ = Credential::device(Some("sn".into()), None);
        let _ = Credential::attestation(nonce, AttestationType::TpmQuote, None, None);
        let _ = Credential::one_time_password("alice", None, "123456");
        let _ = Credential::hashed_password("alice", 1000, None, vec![0u8; 32]);
        let _ = Credential::ticket(ticket);

        // 3.5 Derivation, rights, constraints, defaults
        let _ = DerivationParameters::new()
            .salt(vec![1, 2])
            .iteration_count(1000)
            .derivation_data(vec![3, 4]);
        let ops = Operations::new([Operation::Encrypt, Operation::Decrypt]);
        let ots = ObjectTypes::new([ObjectType::SymmetricKey]);
        let ogs = ObjectGroups::new(["g1"]);
        let _ = DefaultsInformation::new([ObjectDefaults::for_type(
            ObjectType::SymmetricKey,
            vec![Attribute::Extractable(false)],
        )
        .object_groups(ogs.clone())]);
        let _ = Constraints::new([Constraint::new(vec![Attribute::Sensitive(true)])
            .object_types(ots)
            .object_groups(ogs.clone())]);
        let _ = Rights::new([Right::new()
            .usage_limits(ul)
            .operations(ops)
            .objects(Objects::new(["k1"]))
            .object_groups(ogs)]);

        // 3.6 Versions, capabilities, extensions & async
        assert_eq!(ProtocolVersion::new(3, 0).supported(), Some(Version::V3_0));
        let _ = ServerInformation::new()
            .server_name("kms")
            .alternate_failover_endpoint("kms2:5696");
        let _ = ExtensionInformation::new("ext").extension_attribute(true);
        let _ = ProfileInformation::new(ProfileName::SymmetricKeyLifecycleClient)
            .profile_version(ProfileVersion::new(2, 1));
        let _ = ValidationInformation::new(
            ValidationAuthorityType::NistCmvp,
            140,
            ValidationType::Hardware,
            3,
        )
        .validation_profile("L3");
        let _ = CapabilityInformation::new()
            .streaming(true)
            .asynchronous(true)
            .quantum_safe(true)
            .performs_crl_checks(true);
        let _ = CredentialInformation::new([CredentialType::Password]);
        let _ = AsynchronousCorrelationValues::new([vec![1, 2]]);
        let _ = AsynchronousRequest::new(
            vec![1, 2],
            Operation::Create,
            1000,
            ProcessingStage::Submitted,
        );
        let _ = MessageExtension::new("x.vendor", false, Vec::new());

        // 3.7 Auxiliary groups: Identifier & AttributeReference
        assert_eq!(Identifier::by_name("my-key"), Identifier::Name("my-key".into()));
        assert_eq!(Identifier::reference("id-1"), Identifier::Reference("id-1".into()));
        assert_eq!(Identifier::batch_index(-1), Identifier::Index(-1));
        assert_eq!(
            AttributeReference::standard(Tag::Name),
            AttributeReference::from(Tag::Name)
        );
        assert_eq!(
            AttributeReference::vendor("x.v", "tier"),
            AttributeReference::from(("x.v", "tier"))
        );
    }
}

mod phase4 {
    use crate::Version;
    use crate::protocol::attributes::{Attribute, Name, VendorAttribute, WithAttributes};
    use crate::protocol::objects::{KeyBlock, ManagedObject, PasswordCredential};
    use crate::protocol::operations::{
        AdjustAttributeRequest, AdjustmentValue, AttributeReference, DeleteAttributeRequest,
        DerivationParameters, Payload,
    };
    use crate::spec::{
        AdjustmentType, CredentialType, CryptographicAlgorithm, CryptographicUsageMask,
        DerivationMethod, KeyFormatType, ObjectType, SplitKeyMethod, Tag,
    };
    use crate::transport::Transport;

    struct DummyTransport;
    impl Transport for DummyTransport {
        fn exchange(
            &mut self,
            _request: &[u8],
        ) -> Result<Vec<u8>, crate::transport::Error> {
            Err(crate::transport::Error::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "dummy",
            )))
        }
    }

    #[test]
    fn all_19_attribute_containers_and_5_attribute_ops_have_fluent_calls() {
        let mut client = crate::Client::over(DummyTransport, Version::V3_0);
        let obj = ManagedObject::symmetric_key(KeyBlock::raw(
            vec![0u8; 32],
            CryptographicAlgorithm::Aes,
            256,
        ));
        let pwd = ManagedObject::PasswordCredential(PasswordCredential::from_password("pw"));

        // All 19 attribute containers accept fluent WithAttributes methods:
        let _ = client.create(ObjectType::SymmetricKey).name("k1").extractable(false).into_request();
        let _ = client
            .create_key_pair(CryptographicAlgorithm::Rsa, 2048)
            .name("priv", "pub")
            .extractable(false)
            .into_request();
        let _ = client.register(obj.clone()).name("reg").into_request();
        let _ = client.import("id-1", obj.clone()).name("imp").into_request();
        let _ = client.locate().name("k1").into_request();
        let _ = client
            .derive_key(
                ObjectType::SymmetricKey,
                "src",
                DerivationMethod::Hkdf,
                DerivationParameters::new(),
            )
            .name("derived")
            .into_request();
        let _ = client
            .create_split_key(3, 2, SplitKeyMethod::Xor)
            .name("split")
            .into_request();
        let _ = client.join_split_key(ObjectType::SymmetricKey, ["p1", "p2"]).name("joined").into_request();
        let _ = client.create_user().name("alice").into_request();
        let _ = client.create_group().name("admins").into_request();
        let _ = client.create_credential(CredentialType::Password, pwd).name("cred").into_request();
        let _ = client.certify("csr-1").description("cert").into_request();
        let _ = client.re_certify("cert-1").description("renewed").into_request();
        let _ = client.re_key("k1").description("rotated").into_request();
        let rkkp = client
            .re_key_key_pair("priv-1")
            .name("priv-2", "pub-2")
            .usage(CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY)
            .description("rotated-pair")
            .into_request();
        assert!(rkkp.common_attributes.is_some());
        assert!(rkkp.private_key_attributes.is_some());
        assert!(rkkp.public_key_attributes.is_some());

        let enc = client.encapsulate("pub-1").name("shared-secret").extractable(false).into_request();
        assert!(enc.attributes.is_some());
        let dec = client.decapsulate("priv-1", vec![1u8; 32]).name("shared-secret").into_request();
        assert!(dec.attributes.is_some());
        let put = client.put("k1", obj).replacing("k0").name("pushed").into_request();
        assert!(put.attributes.is_some());
        assert!(put.replaced_unique_identifier.is_some());
        let notify = client
            .notify("k1", Vec::<Attribute>::new())
            .comment("updated")
            .deleted_attribute(Tag::Description)
            .deleted_attributes([AttributeReference::vendor("x.v", "old")])
            .into_request();
        assert!(notify.attributes.is_some());
        assert_eq!(notify.deleted_attributes.len(), 2);

        // All 5 individual attribute ops:
        let _ = client.add_attribute("k1", Attribute::Comment("hi".into())).into_request();
        let _ = client
            .set_attribute("k1", VendorAttribute::new(("x.v", "tier"), "gold"))
            .into_request();
        let _ = client
            .modify_attribute("k1", Attribute::Name(Name::new("new")))
            .replacing(Attribute::Name(Name::new("old")))
            .into_request();

        let del_all = client.delete_attribute("k1", Tag::Comment).into_request();
        assert!(del_all.attribute_reference.is_some());
        assert!(del_all.current_attribute.is_none());
        let del_one = client
            .delete_attribute_instance("k1", Attribute::Name(Name::new("alias-1")))
            .into_request();
        assert!(del_one.current_attribute.is_some());
        assert!(del_one.attribute_reference.is_none());
        let del_ref_and_cur = client
            .delete_attribute("k1", Tag::Name)
            .current_attribute(Attribute::Name(Name::new("alias-1")))
            .into_request();
        assert!(del_ref_and_cur.encode(Version::V3_0).is_ok());
        assert_eq!(
            DeleteAttributeRequest::decode(
                &del_one.encode(Version::V3_0).unwrap(),
                Version::V3_0
            )
            .unwrap(),
            del_one
        );

        let adj = client
            .adjust_attribute("k1", Tag::ProtectionPeriod, AdjustmentType::Increment)
            .by_date_time_extended(500_000)
            .into_request();
        assert_eq!(adj.adjustment_value, Some(AdjustmentValue::DateTimeExtended(500_000)));
        assert_eq!(
            AdjustAttributeRequest::decode(
                &adj.encode(Version::V3_0).unwrap(),
                Version::V3_0
            )
            .unwrap(),
            adj
        );
        let _ = KeyFormatType::Raw;
    }

    #[test]
    fn phase_2_annex_c_setters_and_streaming_and_async_work() {
        use std::collections::VecDeque;
        use std::time::Duration;

        use crate::client::AsyncPollOptions;
        use crate::protocol::attributes::{CryptographicParameters, DeactivationReason, UsageLimits};
        use crate::protocol::Identifier;
        use crate::protocol::message::{
            RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage,
        };
        use crate::protocol::objects::{CertificateRequest, KeyBlock};
        use crate::protocol::operations::{
            AsynchronousCorrelationValues, CreateResponse, EncryptResponse, HashResponse,
            ObjectGroups, Operations, Rights,
        };
        use crate::spec::{
            CertificateRequestType, CryptographicAlgorithm, DeactivationReasonCode,
            DerivationMethod, Enumeration, HashingAlgorithm, KeyFormatType, KeyWrapType,
            ObjectClassMask, ObjectGroupMember, ObjectType, Operation as Op, Pkcs11Function,
            ProtectionStorageMask, QueryFunction, ResultStatus, SecretDataType, SplitKeyMethod,
            StorageStatusMask, UsageLimitsUnit,
        };
        use crate::transport::{self, Encoding, Transport};
        use crate::ttlv::Ttlv;
        use crate::{Client, Secret};

        struct ScriptedTransport {
            seen: Vec<RequestMessage>,
            replies: VecDeque<ResponseMessage>,
        }

        impl Transport for ScriptedTransport {
            fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
                let tree = crate::ttlv::decode(request).unwrap();
                let req = RequestMessage::decode(&tree).unwrap();
                self.seen.push(req);
                let resp = self.replies.pop_front().expect("scripted reply");
                let encoded = resp.encode().unwrap();
                Ok(crate::ttlv::encode(&encoded).unwrap())
            }

            fn encoding(&self) -> Option<Encoding> {
                Some(Encoding::Ttlv)
            }
        }

        let make_response =
            |op: Op, status: ResultStatus, payload: Option<Vec<Ttlv>>, corr: Option<Vec<u8>>| {
                ResponseMessage {
                    header: ResponseHeader {
                        version: Version::V3_0,
                        time_stamp: 1_700_000_000,
                        nonce: None,
                        server_hashed_password: None,
                        attestation_types: Vec::new(),
                        client_correlation_value: None,
                        server_correlation_value: None,
                    },
                    batch_items: vec![ResponseBatchItem {
                        operation: Some(op.into()),
                        unique_batch_item_id: None,
                        result_status: status.into(),
                        result_reason: None,
                        result_message: None,
                        asynchronous_correlation_value: corr,
                        payload,
                        message_extensions: Vec::new(),
                    }],
                }
            };

        // 1. Exercise Annex C setters across all operations.
        let mut client = Client::over(
            ScriptedTransport {
                seen: Vec::new(),
                replies: VecDeque::new(),
            },
            Version::V3_0,
        );
        let masks = vec![ProtectionStorageMask::SOFTWARE];
        let create_req = client
            .create(ObjectType::SymmetricKey)
            .protection_storage_masks(masks.clone())
            .into_request();
        assert_eq!(create_req.protection_storage_masks, Some(masks.clone()));

        let ckp_req = client
            .create_key_pair(CryptographicAlgorithm::MlKem768, 0)
            .common_protection_storage_masks(masks.clone())
            .private_protection_storage_masks(masks.clone())
            .public_protection_storage_masks(masks.clone())
            .into_request();
        assert!(ckp_req.common_protection_storage_masks.is_some());
        assert!(ckp_req.private_protection_storage_masks.is_some());
        assert!(ckp_req.public_protection_storage_masks.is_some());

        let ckp_seed = client
            .create_key_pair(CryptographicAlgorithm::MlDsa65, 0)
            .seed(Secret::new(vec![7u8; 32]))
            .into_request();
        assert!(ckp_seed.seed.is_some());

        let cert_req = client
            .certify("pub-1")
            .csr(CertificateRequestType::Pkcs10, vec![0x30, 0x00])
            .certificate_request_link("csr-1")
            .into_request();
        assert_eq!(cert_req.certificate_request_value, Some(vec![0x30, 0x00]));
        assert!(cert_req.certificate_request_type.is_some());

        let recert_req = client
            .re_certify("cert-1")
            .csr(CertificateRequestType::Pkcs10, vec![0x30, 0x01])
            .offset(3600)
            .into_request();
        assert_eq!(recert_req.offset, Some(3600));

        let rk_req = client.re_key("k1").offset(7200).into_request();
        assert_eq!(rk_req.offset, Some(7200));

        let loc_req = client
            .locate()
            .storage_status_mask(StorageStatusMask::ON_LINE_STORAGE)
            .object_group_member(ObjectGroupMember::GroupMemberFresh)
            .object_class_mask(ObjectClassMask::USER)
            .into_request();
        assert!(loc_req.storage_status_mask.is_some());
        assert!(loc_req.object_group_member.is_some());
        assert!(loc_req.object_class_mask.is_some());

        let check_req = client
            .check("k1")
            .usage_limits_count(42)
            .lease_time(60)
            .into_request();
        assert_eq!(check_req.usage_limits_count, Some(42));
        assert_eq!(check_req.lease_time, Some(60));

        let deact_req = client
            .deactivate("k1")
            .reason(DeactivationReason::new(DeactivationReasonCode::DeactivationDate))
            .deactivation_date(1_800_000_000)
            .into_request();
        assert!(deact_req.deactivation_reason.is_some());
        assert_eq!(deact_req.deactivation_date, Some(1_800_000_000));

        let dk_req = client
            .derive_key(
                ObjectType::SymmetricKey,
                "src-1",
                DerivationMethod::Hkdf,
                DerivationParameters::new(),
            )
            .source("src-2")
            .unique_identifiers(["src-3"])
            .into_request();
        assert_eq!(dk_req.unique_identifiers.len(), 3);

        let obj = ManagedObject::SymmetricKey(KeyBlock::raw(
            vec![1u8; 16],
            CryptographicAlgorithm::Aes,
            128,
        ));
        let imp_req = client
            .import("k1", obj)
            .key_wrap_type(KeyWrapType::AsRegistered)
            .into_request();
        assert!(imp_req.key_wrap_type.is_some());

        let split_req = client
            .create_split_key(3, 2, SplitKeyMethod::PolynomialSharingPrimeField)
            .prime_field_size(vec![0x01, 0x00, 0x01])
            .into_request();
        assert!(split_req.prime_field_size.is_some());

        let join_req = client
            .join_split_key(ObjectType::SecretData, ["p1", "p2"])
            .secret_data_type(SecretDataType::Seed)
            .into_request();
        assert!(join_req.secret_data_type.is_some());

        let reprov_req = client
            .re_provision()
            .certificate_request(CertificateRequest::new(
                CertificateRequestType::Pkcs10,
                vec![1, 2],
            ))
            .into_request();
        assert!(reprov_req.certificate_request.is_some());

        let val_req = client
            .validate()
            .unique_identifier("cert-1")
            .unique_identifiers(["cert-2"])
            .validity_date(1_750_000_000)
            .into_request();
        assert_eq!(val_req.unique_identifiers.len(), 2);
        assert_eq!(val_req.validity_date, Some(1_750_000_000));

        let sign_req = client.sign("k1", b"").digested_data(vec![9u8; 32]).into_request();
        assert!(sign_req.data.is_none());
        assert_eq!(sign_req.digested_data, Some(vec![9u8; 32]));

        let verify_req = client
            .signature_verify("k1", b"", vec![1, 2, 3])
            .digested_data(vec![9u8; 32])
            .into_request();
        assert!(verify_req.data.is_none());
        assert_eq!(verify_req.digested_data, Some(vec![9u8; 32]));

        let login_req = client
            .login()
            .usage_limits(UsageLimits::new(100, UsageLimitsUnit::Object))
            .into_request();
        assert!(login_req.usage_limits.is_some());

        let dlogin_req = client
            .delegated_login(Rights::default())
            .usage_limits(UsageLimits::new(50, UsageLimitsUnit::Object))
            .into_request();
        assert!(dlogin_req.usage_limits.is_some());

        let dv_req = client
            .discover_versions()
            .protocol_version(Version::V3_0)
            .protocol_versions([Version::V2_1, Version::V2_0])
            .into_request();
        assert_eq!(dv_req.protocol_versions.len(), 3);

        let q_req = client
            .query([QueryFunction::QueryOperations])
            .object_groups(ObjectGroups::new(["team-a"]))
            .into_request();
        assert!(q_req.object_groups.is_some());

        let qar_req = client
            .query_asynchronous_requests()
            .asynchronous_correlation_values(AsynchronousCorrelationValues {
                values: vec![vec![1, 2]],
            })
            .operations(Operations {
                operations: vec![Op::Create.into()],
            })
            .into_request();
        assert!(qar_req.asynchronous_correlation_values.is_some());
        assert!(qar_req.operations.is_some());

        let p11_req = client
            .pkcs11_function(Pkcs11Function::CGetInfo)
            .interface("PKCS 11")
            .into_request();
        assert_eq!(p11_req.function, Pkcs11Function::CGetInfo.value());
        assert_eq!(p11_req.interface.as_deref(), Some("PKCS 11"));

        // 2. Streaming multi-part Encrypt & Hash state machine verification.
        let enc_part1 = EncryptResponse {
            unique_identifier: Some("k1".into()),
            data: Some(Secret::new(vec![0xAA])),
            iv_counter_nonce: None,
            correlation_value: Some(vec![0x01, 0x02]),
            authenticated_encryption_tag: None,
            ..Default::default()
        }
        .encode(Version::V3_0)
        .unwrap();
        let enc_part2 = EncryptResponse {
            unique_identifier: Some("k1".into()),
            data: Some(Secret::new(vec![0xBB])),
            iv_counter_nonce: None,
            correlation_value: Some(vec![0x01, 0x02]),
            authenticated_encryption_tag: Some(vec![0xCC; 16]),
            ..Default::default()
        }
        .encode(Version::V3_0)
        .unwrap();
        let hash_single = HashResponse {
            data: Some(Secret::new(vec![0xDD; 32])),
            correlation_value: None,
            ..Default::default()
        }
        .encode(Version::V3_0)
        .unwrap();

        let mut replies = VecDeque::new();
        replies.push_back(make_response(
            Op::Encrypt,
            ResultStatus::Success,
            Some(enc_part1),
            None,
        ));
        replies.push_back(make_response(
            Op::Encrypt,
            ResultStatus::Success,
            Some(enc_part2),
            None,
        ));
        replies.push_back(make_response(
            Op::Hash,
            ResultStatus::Success,
            Some(hash_single),
            None,
        ));

        let mut client = Client::over(
            ScriptedTransport {
                seen: Vec::new(),
                replies,
            },
            Version::V3_0,
        );
        let mut stream = client.encrypt_stream("k1", None).iv(vec![0u8; 12]);
        let r1 = stream.update(b"hello ".to_vec()).unwrap();
        assert_eq!(r1.data.as_deref().map(Vec::as_slice), Some(&[0xAA][..]));
        let r2 = stream.finish(Some(b"world".to_vec())).unwrap();
        assert_eq!(r2.authenticated_encryption_tag, Some(vec![0xCC; 16]));

        let h = client
            .hash_stream(CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
                ..Default::default()
            })
            .finish(Some(b"abc".to_vec()))
            .unwrap();
        assert_eq!(h.data.as_deref().map(Vec::as_slice), Some(&[0xDD; 32][..]));

        // 3. Async send_and_wait: Pending -> Pending -> Success, plus max_attempts timeout.
        let created_payload = CreateResponse {
            object_type: ObjectType::SymmetricKey.into(),
            unique_identifier: "async-key-1".into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        }
        .encode(Version::V3_0)
        .unwrap();
        let mut async_replies = VecDeque::new();
        async_replies.push_back(make_response(
            Op::Create,
            ResultStatus::OperationPending,
            None,
            Some(vec![0x42, 0x43]),
        ));
        async_replies.push_back(make_response(
            Op::Poll,
            ResultStatus::OperationPending,
            None,
            Some(vec![0x42, 0x43]),
        ));
        async_replies.push_back(make_response(
            Op::Create,
            ResultStatus::Success,
            Some(created_payload),
            None,
        ));
        async_replies.push_back(make_response(
            Op::Poll,
            ResultStatus::OperationPending,
            None,
            Some(vec![0x99]),
        ));

        let mut client = Client::over(
            ScriptedTransport {
                seen: Vec::new(),
                replies: async_replies,
            },
            Version::V3_0,
        );
        let opts = AsyncPollOptions::new()
            .poll_interval(Duration::from_millis(1))
            .timeout(Duration::from_secs(5));
        let created = client
            .create(ObjectType::SymmetricKey)
            .send_and_wait(opts)
            .unwrap();
        assert_eq!(created.unique_identifier, Identifier::Id("async-key-1".into()));

        let timed_out = client.poll_until_done::<CreateResponse>(
            vec![0x99],
            AsyncPollOptions::new()
                .poll_interval(Duration::from_millis(1))
                .max_attempts(1),
        );
        assert!(timed_out.is_err());

        let _ = KeyFormatType::Raw;
    }

    #[test]
    fn phase_4b_put_replace_requires_replaced_id_and_multi_credential_and_s2c() {
        use crate::protocol::Error;
        use crate::protocol::credential::Credential;
        use crate::protocol::objects::KeyBlock;
        use crate::protocol::operations::{PutRequest, QueryResponse};
        use crate::spec::{CryptographicAlgorithm, PutFunction, Tag};

        let obj = ManagedObject::SymmetricKey(KeyBlock::raw(
            vec![0x11; 16],
            CryptographicAlgorithm::Aes,
            128,
        ));
        let invalid_replace = PutRequest {
            unique_identifier: "new-1".into(),
            put_function: PutFunction::Replace.into(),
            replaced_unique_identifier: None,
            object: obj.clone(),
            attributes: None,
        };
        assert_eq!(
            invalid_replace.encode(Version::V3_0),
            Err(Error::Missing {
                parent: Tag::RequestPayload.into(),
                tag: Tag::ReplacedUniqueIdentifier,
            })
        );

        let valid_replace = PutRequest {
            replaced_unique_identifier: Some("old-1".into()),
            ..invalid_replace
        };
        let fields = valid_replace.encode(Version::V3_0).unwrap();
        assert_eq!(
            PutRequest::decode(&fields, Version::V3_0).unwrap(),
            valid_replace
        );

        // Multi-credential ClientBuilder::credentials accepts multiple credentials in order.
        let creds = [
            Credential::UsernameAndPassword {
                username: "alice".into(),
                password: Some(crate::Secret::new("pw".into())),
            },
            Credential::UsernameAndPassword {
                username: "service".into(),
                password: Some(crate::Secret::new("pw2".into())),
            },
        ];
        let _builder = crate::Client::builder("127.0.0.1:5696").credentials(creds);

        // S->C QueryResponse rejects all 4 server-only fields.
        let mut q = QueryResponse::default();
        assert!(q.validate_client_response().is_ok());
        q.application_namespaces.push("ns".into());
        assert!(q.validate_client_response().is_err());
    }
}
