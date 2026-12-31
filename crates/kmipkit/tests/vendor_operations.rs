//! An operation of a vendor, alone and in a batch, and the fields of the
//! header a program says: what is sent, and what of the answer is given.

mod fake;

use fake::{Shared, VENDOR_OPERATION};
use kmipkit::client::{CallOptions, HeaderFields, TimeStamp};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::RequestMessage;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{KeyPurpose, Payload};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{AttestationType, Enumeration, Operation, ResultReason, Tag};
use kmipkit::ttlv::{TagId, Ttlv, Value};
use kmipkit::{Client, Error, Version};

const VERSIONS: [Version; 3] = [Version::V2_0, Version::V2_1, Version::V3_0];

fn text(tag: Tag, value: &str) -> Ttlv {
    Ttlv::new(tag, Value::TextString(value.into()))
}

/// A client and the server it talks to.
fn connected(version: Version) -> (Client, Shared) {
    let server = Shared::new(&[version]);
    (Client::over(server.clone(), version), server)
}

fn last(server: &Shared) -> RequestMessage {
    server.0.lock().unwrap().received.last().unwrap().clone()
}

fn received(server: &Shared) -> usize {
    server.0.lock().unwrap().received.len()
}

#[test]
fn an_operation_of_a_vendor_is_a_call_as_any_other() {
    for version in VERSIONS {
        let (mut client, server) = connected(version);
        client.add_credential(Credential::UsernameAndPassword {
            username: "ana".into(),
            password: Some("hunter2".to_string().into()),
        });
        let field = text(Tag::UniqueIdentifier, "1");
        let extension = text(Tag::Comment, "after");
        let options = CallOptions::new()
            .extension_field(extension.clone())
            .client_correlation_value("order-1");
        let answer = client
            .send_operation(VENDOR_OPERATION, vec![field.clone()], &options)
            .unwrap();
        assert_eq!(
            answer,
            Ttlv::structure(Tag::ResponsePayload, vec![field, extension])
        );
        let message = last(&server);
        assert_eq!(message.header.version, version);
        assert_eq!(message.header.credentials.len(), 1);
        assert_eq!(
            message.header.client_correlation_value.as_deref(),
            Some("order-1")
        );
        assert_eq!(
            message.batch_items[0].operation,
            Enumerated::Unknown(VENDOR_OPERATION)
        );

        // A refusal is the server's, and says of what.
        let refused = client
            .send_operation(0x8FFF_FFFF, Vec::new(), &CallOptions::new())
            .unwrap_err();
        assert!(
            matches!(&refused, Error::Server { reason: Some(reason), .. }
                if *reason == ResultReason::OperationNotSupported),
            "{refused}"
        );
        assert!(refused.to_string().contains("0x8FFFFFFF"), "{refused}");
    }
}

#[test]
fn a_number_of_no_operation_is_not_sent() {
    let (mut client, server) = connected(Version::V2_1);
    for number in [0, 0x7FFF_FFFF, 0x9000_0000, u32::MAX] {
        let refused = client.send_operation(number, Vec::new(), &CallOptions::new());
        assert!(matches!(refused, Err(Error::InvalidRequest(_))), "{number}");
        let refused = client.batch().add_operation(number, Vec::new());
        assert!(matches!(refused, Err(Error::InvalidRequest(_))), "{number}");
    }
    assert_eq!(received(&server), 0);
}

/// The payload is the program's: the library sends it as it is, with a field
/// *Get* does not have, and reads nothing of the answer.
#[test]
fn an_operation_of_kmip_takes_a_payload_of_the_program() {
    let get = Operation::Get.value();
    for version in VERSIONS {
        let (mut client, server) = connected(version);
        let key = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap()
            .unique_identifier;
        let named = client.get(&key).into_request().encode(version).unwrap();
        let options = CallOptions::new();
        let answer = client.send_operation(get, named.clone(), &options);
        let asked = client.get(&key).into_request();
        assert_eq!(answer.unwrap(), client.send_raw(&asked, &options).unwrap());

        let field = Ttlv::new(TagId::new(0x54_FFFF).unwrap(), Value::Integer(1));
        let own = [&named[..], std::slice::from_ref(&field)].concat();
        let refused = client.send_operation(get, own.clone(), &options);
        // The server of the tests has no such field.
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains("0x54FFFF"), "{refused}");
        assert_eq!(last(&server).batch_items[0].payload, own);

        let mut batch = client.batch();
        let got = batch.add_operation(get, named).unwrap();
        let results = batch.send().unwrap();
        let payload = results.payload(&got).unwrap();
        assert!(payload.child(Tag::SymmetricKey).is_some(), "{version}");
    }

    // One the version of the connection does not have is not sent.
    let (mut client, server) = connected(Version::V2_1);
    let later = Operation::Deactivate.value();
    let refused = client.send_operation(later, Vec::new(), &CallOptions::new());
    assert!(matches!(refused, Err(Error::InvalidRequest(_))));
    let mut batch = client.batch();
    assert!(matches!(
        batch.add_operation(later, Vec::new()),
        Err(Error::InvalidRequest(_))
    ));
    assert!(matches!(batch.send(), Err(Error::InvalidRequest(_))));
    assert_eq!(received(&server), 0);
}

/// Its answer is compared with the object the payload names, as that of the
/// operation's own call.
#[test]
fn an_answer_about_another_object_is_refused_there_too() {
    let version = Version::V2_1;
    let server = Shared::new(&[version]);
    let mut client = Client::over(fake::AboutAnotherObject(server), version);
    let key = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap()
        .unique_identifier;
    let named = client.get(&key).into_request().encode(version).unwrap();
    let get = Operation::Get.value();
    let answer = client.send_operation(get, named.clone(), &CallOptions::new());
    assert!(matches!(answer, Err(Error::IdentifierMismatch { .. })));
    let off = CallOptions::new().identifier_check(kmipkit::client::IdentifierCheck::Off);
    client.send_operation(get, named, &off).unwrap();
}

#[test]
fn a_batch_takes_operations_of_a_vendor_among_the_others() {
    for version in VERSIONS {
        let (mut client, _server) = connected(version);
        let create = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .into_request();
        let get = client.get(Identifier::placeholder()).into_request();
        let mut batch = client
            .batch()
            .on_error(kmipkit::spec::BatchErrorContinuationOption::Continue);
        let created = batch.add(&create).unwrap();
        let field = text(Tag::Comment, "hello");
        let asked = batch
            .add_operation(VENDOR_OPERATION, vec![field.clone()])
            .unwrap();
        let unknown = batch.add_operation(0x8000_0002, Vec::new()).unwrap();
        let got = batch.add(&get).unwrap();
        let results = batch.send().unwrap();

        let id = results.get(&created).unwrap().unique_identifier;
        let object = results.get(&got).unwrap().object;
        assert!(matches!(object, ManagedObject::SymmetricKey(_)));
        assert_eq!(results.payload(&asked).unwrap().children(), [field]);
        let refused = results.payload(&unknown).unwrap_err();
        assert!(matches!(refused, Error::Server { .. }), "{refused}");

        // Any other request has its payload as it came too.
        let raw = results.payload(&created).unwrap();
        assert_eq!(raw.tag, Tag::ResponsePayload);
        let named = raw.children().iter().any(|field| {
            field.tag == Tag::UniqueIdentifier && format!("{field:?}").contains(&id.to_string())
        });
        assert!(named, "{raw:?}");
    }
}

#[test]
fn a_field_of_a_vendor_goes_in_one_request_of_a_batch() {
    for version in VERSIONS {
        let (mut client, server) = connected(version);
        let create = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .into_request();
        let field = |value| Ttlv::new(TagId::new(0x54_FFFF).unwrap(), Value::Integer(value));
        let mut other = client.batch();
        let stray = other.add(&create).unwrap();
        drop(other);

        let mut batch = client
            .batch()
            .on_error(kmipkit::spec::BatchErrorContinuationOption::Continue);
        let first = batch.add(&create).unwrap();
        let second = batch.add(&create).unwrap();
        let own = text(Tag::Comment, "hello");
        let asked = batch
            .add_operation(VENDOR_OPERATION, vec![own.clone()])
            .unwrap();
        batch.extensions(&second, vec![field(1), field(2)]).unwrap();
        // Again: added after those of before, as with a call of its own.
        batch.extensions(&second, vec![field(3)]).unwrap();
        batch.extensions(&asked, vec![field(4)]).unwrap();
        let refused = batch.extensions(&stray, vec![field(5)]).unwrap_err();
        assert!(matches!(refused, Error::InvalidRequest(_)), "{refused}");
        let results = batch.send().unwrap();

        let sent = last(&server).batch_items;
        let fields = [field(1), field(2), field(3)];
        assert_eq!(sent[0].payload, create.encode(version).unwrap());
        assert_eq!(sent[1].payload, [&sent[0].payload[..], &fields].concat());
        assert_eq!(sent[2].payload, [own.clone(), field(4)], "{version}");
        results.get(&first).unwrap();
        // The server of the tests has no such field.
        let refused = results.get(&second).unwrap_err().to_string();
        assert!(refused.contains("0x54FFFF"), "{refused}");
        // The server answers its payload, the field of the vendor too.
        let answer = results.payload(&asked).unwrap();
        assert_eq!(answer.children(), [own, field(4)], "{version}");
    }
}

#[test]
fn the_nearest_that_says_a_field_of_the_header_is_heard() {
    let everywhere = HeaderFields::new()
        .maximum_response_size(10_000)
        .server_correlation_value("connection")
        .attestation_capable(true)
        .attestation_type(AttestationType::TpmQuote)
        .time_stamp(TimeStamp::At(7));
    let pool = Client::builder("localhost")
        .version(Version::V2_1)
        .header_fields(everywhere)
        .pool(1)
        .unwrap();
    let request = Client::over(Shared::new(&[Version::V2_1]), Version::V2_1)
        .get("1")
        .into_request();
    let shown = pool.preview_request(&request, &CallOptions::new()).unwrap();
    for what in ["10000", "connection", "Attestation", "TimeStamp"] {
        assert!(shown.contains(what), "{what}: {shown}");
    }
    let own = HeaderFields::new()
        .maximum_response_size(500)
        .time_stamp(TimeStamp::Omitted);
    let shown = pool
        .preview_request(&request, &CallOptions::new().header_fields(own))
        .unwrap();
    for (what, there) in [
        ("500", true),
        ("connection", true),
        ("10000", false),
        ("TimeStamp", false),
    ] {
        assert_eq!(shown.contains(what), there, "{what}: {shown}");
    }
}

#[test]
fn the_fields_of_a_call_and_of_a_batch_are_in_their_header() {
    for version in VERSIONS {
        let (mut client, server) = connected(version);
        client.query([]).send().unwrap();
        let header = last(&server).header;
        assert_eq!(header.maximum_response_size, None);
        assert_eq!(header.server_correlation_value, None);
        assert_eq!(header.attestation_capable_indicator, None);
        assert!(header.attestation_types.is_empty());
        assert_eq!(header.time_stamp, None);

        let fields = HeaderFields::new()
            .maximum_response_size(65_536)
            .server_correlation_value("server-1")
            .attestation_capable(false)
            .attestation_type(AttestationType::TpmQuote)
            .attestation_type(AttestationType::SamlAssertion)
            .time_stamp(TimeStamp::At(1_000));
        client
            .query([])
            .header_fields(fields.clone())
            .send()
            .unwrap();
        let alone = last(&server).header;
        let query = client.query([]).into_request();
        let mut batch = client.batch().header_fields(fields);
        batch.add(&query).unwrap();
        batch.send().unwrap();
        for header in [alone, last(&server).header] {
            assert_eq!(header.maximum_response_size, Some(65_536));
            assert_eq!(header.server_correlation_value.as_deref(), Some("server-1"));
            assert_eq!(header.attestation_capable_indicator, Some(false));
            let types = [AttestationType::TpmQuote, AttestationType::SamlAssertion];
            assert_eq!(header.attestation_types, types.map(Enumerated::from));
            assert_eq!(header.time_stamp, Some(1_000));
        }
    }
}

#[test]
fn a_response_larger_than_the_client_takes_is_refused_by_the_server() {
    let (mut client, server) = connected(Version::V2_1);
    let id = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap()
        .unique_identifier;
    let small = HeaderFields::new().maximum_response_size(64);
    let refused = client.get(&id).header_fields(small).send().unwrap_err();
    assert!(
        matches!(&refused, Error::Server { reason: Some(reason), .. }
            if *reason == ResultReason::ResponseTooLarge),
        "{refused}"
    );
    let before = received(&server);
    for wrong in [0, -1] {
        let wrong = HeaderFields::new().maximum_response_size(wrong);
        let refused = client.get(&id).header_fields(wrong.clone()).send();
        assert!(matches!(refused, Err(Error::InvalidRequest(_))));
        let get = client.get(&id).into_request();
        let mut batch = client.batch().header_fields(wrong);
        batch.add(&get).unwrap();
        assert!(matches!(batch.send(), Err(Error::InvalidRequest(_))));
    }
    assert_eq!(received(&server), before, "nothing was sent");
}

#[test]
fn a_put_carries_its_time_unless_told_otherwise() {
    let (mut client, server) = connected(Version::V2_1);
    // The fake server refuses it: what matters is what it received.
    let _ = client.notify("1", []).send();
    let stamped = last(&server);
    assert_eq!(stamped.batch_items[0].operation, Operation::Notify);
    assert!(stamped.header.time_stamp.unwrap() > fake::NOW);
    let _ = client
        .notify("1", [])
        .header_fields(HeaderFields::new().time_stamp(TimeStamp::Omitted))
        .send();
    assert_eq!(last(&server).header.time_stamp, None);
}

#[test]
fn a_batch_in_any_order_says_so_where_kmip_can() {
    for version in VERSIONS {
        let (mut client, server) = connected(version);
        let query = client.query([]).into_request();
        let mut batch = client.batch().any_order();
        batch.add(&query).unwrap();
        batch.add(&query).unwrap();
        let sent = batch.send();
        if version == Version::V3_0 {
            assert!(matches!(sent, Err(Error::InvalidRequest(_))), "{sent:?}");
            assert_eq!(received(&server), 0);
        } else {
            sent.unwrap();
            assert_eq!(last(&server).header.batch_order_option, Some(false));
        }
        let mut batch = client.batch();
        batch.add(&query).unwrap();
        batch.send().unwrap();
        assert_eq!(last(&server).header.batch_order_option, None);
    }
}
