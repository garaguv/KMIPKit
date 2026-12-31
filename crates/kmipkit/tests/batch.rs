//! Batches and the asynchronous indicator, against the in-memory fake
//! server (`fake/mod.rs`): several requests in one message, each answered on
//! its own, and what the message header says.

mod fake;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fake::Shared;
use kmipkit::client::{Event, IdentifierCheck, Settings, Verdict};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::{
    MessageExtension, ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use kmipkit::protocol::operations::{CreateResponse, GetRequest, KeyPurpose, Payload};
use kmipkit::spec::{
    AsynchronousIndicator, BatchErrorContinuationOption, Enumeration, ObjectType, Operation,
    ResultReason, ResultStatus, Tag,
};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, ErrorKind, Version, ttlv};

#[test]
fn a_batch_travels_in_one_message_and_each_request_has_its_answer() {
    for &version in Version::ALL {
        let shared = Shared::new(&[version]);
        let mut client = Client::over(shared.clone(), version);
        let create = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .into_request();
        let get = client.get(Identifier::placeholder()).into_request();
        let destroy = client.destroy(Identifier::placeholder()).into_request();

        let mut batch = client.batch();
        let created = batch.add(&create).unwrap();
        let got = batch.add(&get).unwrap();
        let destroyed = batch.add(&destroy).unwrap();
        let results = batch.send().unwrap();

        assert_eq!(results.len(), 3);
        let id = results.get(&created).unwrap().unique_identifier;
        let key = results.get(&got).unwrap();
        assert_eq!(key.unique_identifier, id);
        assert_eq!(key.object.key_bytes().map(<[u8]>::len), Some(32));
        assert_eq!(results.get(&destroyed).unwrap().unique_identifier, id);

        let server = shared.0.lock().unwrap();
        assert_eq!(server.received.len(), 1, "one message in {version}");
        assert_eq!(server.received[0].batch_items.len(), 3);
        assert_eq!(server.stored(), 0);
    }
}

#[test]
fn a_failed_request_stops_the_batch_unless_told_to_continue() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    let create = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let missing = client.get("no-such-object").into_request();

    // By default the server stops at the first failure.
    let mut batch = client.batch();
    let first = batch.add(&create).unwrap();
    let failed = batch.add(&missing).unwrap();
    let never = batch.add(&create).unwrap();
    let results = batch.send().unwrap();
    assert!(results.get(&first).is_ok());
    match results.get(&failed) {
        Err(Error::Server { reason, .. }) => {
            assert_eq!(reason, Some(ResultReason::ItemNotFound.into()));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(results.get(&never), Err(Error::NotPerformed)));
    assert_eq!(shared.0.lock().unwrap().stored(), 1);

    // Told to continue, it performs the rest.
    let mut batch = client
        .batch()
        .on_error(BatchErrorContinuationOption::Continue);
    let failed = batch.add(&missing).unwrap();
    let after = batch.add(&create).unwrap();
    let results = batch.send().unwrap();
    assert!(matches!(results.get(&failed), Err(Error::Server { .. })));
    assert!(results.get(&after).is_ok());
    let server = shared.0.lock().unwrap();
    assert_eq!(server.stored(), 2);
    let header = &server.received[1].header;
    assert_eq!(
        header.batch_error_continuation_option,
        Some(BatchErrorContinuationOption::Continue.into())
    );
}

#[test]
fn a_batch_carries_the_credentials_and_leaves_them_with_the_client() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    let credential = Credential::UsernameAndPassword {
        username: "ana".into(),
        password: Some("secret".into()),
    };
    client.add_credential(credential.clone());
    let create = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();

    let mut batch = client.batch();
    batch.add(&create).unwrap();
    batch.send().unwrap();
    client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();

    let server = shared.0.lock().unwrap();
    for message in &server.received {
        assert_eq!(
            message.header.credentials,
            std::slice::from_ref(&credential)
        );
    }
}

#[test]
fn what_cannot_be_sent_is_an_error_before_anything_travels() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    let get = client.get("x").into_request();

    // An empty batch is not a message.
    assert!(matches!(
        client.batch().send(),
        Err(Error::InvalidRequest(_))
    ));

    // Finding an object by name is KMIP 3.0.
    let by_name = GetRequest {
        unique_identifier: Some(Identifier::Name("backups".into())),
        ..client.get("x").into_request()
    };
    let mut batch = client.batch();
    let kept = batch.add(&get).unwrap();
    assert!(matches!(batch.add(&by_name), Err(Error::InvalidRequest(_))));
    // Obliterate is KMIP 3.0 too.
    let obliterate = Operation::Obliterate.value();
    assert!(matches!(
        batch.add_operation(obliterate, Vec::new()),
        Err(Error::InvalidRequest(_))
    ));
    assert!(shared.0.lock().unwrap().received.is_empty());
    // The batch keeps the others.
    let results = batch.send().unwrap();
    assert_eq!(results.len(), 1);
    assert!(matches!(results.get(&kept), Err(Error::Server { .. })));
}

/// The transport of a program may not find the answer to what it sent.
#[test]
fn a_batch_whose_answer_is_not_found_was_sent() {
    struct LosesTheAnswer(Shared);
    impl Transport for LosesTheAnswer {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            self.0.exchange(request)?;
            Err(std::io::Error::from(std::io::ErrorKind::NotFound).into())
        }
    }
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(LosesTheAnswer(shared.clone()), Version::V2_1);
    let create = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let mut batch = client.batch();
    batch.add(&create).unwrap();
    assert!(!batch.send().unwrap_err().nothing_was_sent());
    let again = batch.send().unwrap_err().to_string();
    assert!(again.contains("was sent already"), "{again}");
    assert_eq!(shared.0.lock().unwrap().stored(), 1);
}

#[test]
fn a_batch_is_sent_once_and_stays_as_it_was_if_nothing_was_sent() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    let refuse = Arc::new(AtomicBool::new(true));
    let asked = Arc::clone(&refuse);
    client.set_request_hook(move |_| {
        if asked.load(Ordering::Relaxed) {
            return Verdict::Refuse("not now".into());
        }
        Verdict::Send
    });
    let create = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let mut batch = client.batch();
    let first = batch.add(&create).unwrap();
    assert!(matches!(batch.send(), Err(Error::Refused(_))));
    let second = batch.add(&create).unwrap();
    refuse.store(false, Ordering::Relaxed);
    let results = batch.send().unwrap();
    assert!(results.get(&first).is_ok() && results.get(&second).is_ok());

    let sent = "the batch was sent already";
    let again = batch.send().unwrap_err();
    assert!(again.nothing_was_sent() && again.to_string().contains(sent));
    assert!(batch.add(&create).unwrap_err().to_string().contains(sent));
    assert!(batch.ephemeral(&first).is_err());
    assert_eq!(shared.0.lock().unwrap().received.len(), 1);

    // What the hook adds is not kept in the batch, or it would add it twice.
    let seen = Arc::new(Mutex::new(Vec::new()));
    let told = Arc::clone(&seen);
    client.set_request_hook(move |request| {
        let mut filled = request.clone();
        told.lock()
            .unwrap()
            .push(filled.batch_items[0].payload.len());
        let group = Value::TextString("added".into());
        filled.batch_items[0]
            .payload
            .push(Ttlv::new(Tag::ObjectGroup, group));
        Verdict::Fill(filled)
    });
    let mut batch = client.batch().timeout(Some(Duration::from_secs(1)));
    batch.add(&create).unwrap();
    for _ in 0..2 {
        // This transport cannot limit an exchange.
        let refused = batch.send().unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::Configuration, "{refused}");
    }
    let seen = seen.lock().unwrap();
    assert!(seen.len() == 2 && seen[0] == seen[1], "{seen:?}");
}

/// A transport that answers every request with the same message.
struct Canned(ResponseMessage);

impl Transport for Canned {
    fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        Ok(ttlv::encode(&self.0.encode().unwrap()).unwrap())
    }
}

fn created(id: &str) -> ResponseBatchItem {
    created_in(Version::V3_0, id)
}

fn created_in(version: Version, id: &str) -> ResponseBatchItem {
    let payload = CreateResponse {
        object_type: ObjectType::SymmetricKey.into(),
        unique_identifier: id.into(),
        raw_ttlv: Default::default(),
        raw_json: Default::default(),
        raw_xml: Default::default(),
        extensions: Vec::new(),
        unread_attributes: Vec::new(),
        message_extensions: Vec::new(),
    };
    let payload = payload.encode(version).unwrap();
    ResponseBatchItem::success(Operation::Create, payload)
}

#[test]
fn answers_without_identifiers_go_by_position_and_strays_are_refused() {
    // KMIP 3.0 has no Unique Batch Item ID: answers come in order.
    let two = ResponseMessage {
        header: ResponseHeader::new(Version::V3_0, 0),
        batch_items: vec![created("a"), created("b")],
    };
    let mut client = Client::over(Canned(two.clone()), Version::V3_0);
    let create = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let mut batch = client.batch();
    let (first, second) = (batch.add(&create).unwrap(), batch.add(&create).unwrap());
    let results = batch.send().unwrap();
    assert_eq!(results.get(&first).unwrap().unique_identifier, "a".into());
    assert_eq!(results.get(&second).unwrap().unique_identifier, "b".into());

    // More answers than requests.
    let mut client = Client::over(Canned(two), Version::V3_0);
    let mut batch = client.batch();
    batch.add(&create).unwrap();
    assert!(matches!(batch.send(), Err(Error::UnexpectedResponse(_))));

    // The trace is told, as of any call that fails.
    let failures = Arc::new(Mutex::new(0));
    let count = Arc::clone(&failures);
    client.set_trace(move |event| {
        *count.lock().unwrap() += u32::from(matches!(event, Event::Failed { .. }));
    });
    let mut batch = client.batch();
    batch.add(&create).unwrap();
    batch.send().unwrap_err();
    assert_eq!(*failures.lock().unwrap(), 1);
}

/// KMIP 2.x: the server must return the Unique Batch Item ID, and without it
/// nobody knows whose of several requests an answer is.
#[test]
fn an_answer_without_its_identifier_is_not_taken_for_one_of_several() {
    let answers = |items: Vec<ResponseBatchItem>| {
        Canned(ResponseMessage {
            header: ResponseHeader::new(Version::V2_1, 0),
            batch_items: items,
        })
    };
    let two = || {
        let item = |id| created_in(Version::V2_1, id);
        answers(vec![item("a"), item("b")])
    };
    let mut client = Client::over(two(), Version::V2_1);
    let create = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let mut batch = client.batch();
    batch.add(&create).unwrap();
    batch.add(&create).unwrap();
    assert!(matches!(batch.send(), Err(Error::UnexpectedResponse(_))));

    // For a server known not to return it.
    let mut client = Client::over(two(), Version::V2_1);
    client.set_settings(Settings::new().identifier_check(IdentifierCheck::Off));
    let mut batch = client.batch();
    batch.add(&create).unwrap();
    let second = batch.add(&create).unwrap();
    let results = batch.send().unwrap();
    assert_eq!(results.get(&second).unwrap().unique_identifier, "b".into());

    // The one answer to a message refused whole still says why.
    let mut refused = created("unused");
    refused.result_status = ResultStatus::OperationFailed.into();
    refused.result_reason = Some(ResultReason::InvalidMessage.into());
    refused.payload = None;
    for any_order in [false, true] {
        let mut client = Client::over(answers(vec![refused.clone()]), Version::V2_1);
        let mut batch = client.batch();
        if any_order {
            batch = batch.any_order();
        }
        let first = batch.add(&create).unwrap();
        batch.add(&create).unwrap();
        let error = batch.send().unwrap().get(&first).unwrap_err();
        assert!(matches!(error, Error::Server { .. }), "{error:?}");
    }

    // Where the server chose the order, the position of an answer says
    // nothing, whatever the setting, and not even of a failure.
    let created = created_in(Version::V2_1, "b");
    for items in [
        vec![created.clone(), created.clone()],
        vec![refused, created.clone()],
        vec![created],
    ] {
        let mut client = Client::over(answers(items), Version::V2_1);
        client.set_settings(Settings::new().identifier_check(IdentifierCheck::Off));
        let mut batch = client.batch().any_order();
        batch.add(&create).unwrap();
        batch.add(&create).unwrap();
        assert!(matches!(batch.send(), Err(Error::UnexpectedResponse(_))));
    }
}

#[test]
fn a_receipt_is_of_its_batch_only_and_debug_shows_no_payload() {
    let message = ResponseMessage {
        header: ResponseHeader::new(Version::V3_0, 0),
        batch_items: vec![created("the-payload")],
    };
    let mut client = Client::over(Canned(message), Version::V3_0);
    let create = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let mut batch = client.batch();
    let other = batch.add(&create).unwrap();
    drop(batch);
    let mut batch = client.batch();
    let own = batch.add(&create).unwrap();
    assert!(batch.ephemeral(&other).is_err());
    let results = batch.send().unwrap();
    assert!(results.get(&own).is_ok());
    assert!(matches!(results.get(&other), Err(Error::InvalidRequest(_))));
    let shown = format!("{results:?}");
    assert!(
        shown.contains("Create") && !shown.contains("the-payload"),
        "{shown}"
    );
}

/// "The receiver SHALL reject the entire message."
#[test]
fn a_critical_extension_of_a_response_rejects_it() {
    for critical in [false, true] {
        let mut item = created_in(Version::V2_1, "a");
        item.message_extensions.push(MessageExtension {
            vendor_identification: "example".into(),
            criticality_indicator: critical,
            vendor_extension: Vec::new(),
        });
        let message = ResponseMessage {
            header: ResponseHeader::new(Version::V2_1, 0),
            batch_items: vec![item],
        };
        let mut client = Client::over(Canned(message), Version::V2_1);
        let answer = client
            .create_aes_key(128, KeyPurpose::Encrypt)
            .unwrap()
            .send();
        assert_eq!(answer.is_err(), critical);
        if let Err(error) = answer {
            assert!(matches!(error, Error::UnexpectedResponse(_)), "{error:?}");
        }
    }
}

#[test]
fn the_asynchronous_indicator_goes_in_the_header_and_pending_is_reported() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .asynchronous(AsynchronousIndicator::Optional)
        .send()
        .unwrap();
    {
        let server = shared.0.lock().unwrap();
        assert_eq!(server.received[0].header.asynchronous_indicator, None);
        assert_eq!(
            server.received[1].header.asynchronous_indicator,
            Some(AsynchronousIndicator::Optional.into())
        );
    }

    // A server that defers the request: in a single call and in a batch.
    let mut pending = created("unused");
    pending.result_status = ResultStatus::OperationPending.into();
    pending.asynchronous_correlation_value = Some(vec![7; 4]);
    pending.payload = None;
    let deferred = ResponseMessage {
        header: ResponseHeader::new(Version::V3_0, 0),
        batch_items: vec![pending],
    };
    let mut client = Client::over(Canned(deferred), Version::V3_0);
    let asked = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .asynchronous(AsynchronousIndicator::Mandatory)
        .send();
    assert!(matches!(asked, Err(Error::Pending(value)) if value == [7; 4]));

    let create = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let mut batch = client
        .batch()
        .asynchronous(AsynchronousIndicator::Mandatory);
    let receipt = batch.add(&create).unwrap();
    let results = batch.send().unwrap();
    assert!(matches!(results.get(&receipt), Err(Error::Pending(value)) if value == [7; 4]));
}

#[test]
fn every_response_keeps_the_message_it_came_in() {
    let message = ResponseMessage {
        header: ResponseHeader::new(Version::V3_0, 0),
        batch_items: vec![created("a"), created("b")],
    };
    let sent = ttlv::encode(&message.encode().unwrap()).unwrap();

    // One request: the whole message, as the server wrote it.
    let one = ResponseMessage {
        batch_items: vec![created("a")],
        ..message.clone()
    };
    let one_sent = ttlv::encode(&one.encode().unwrap()).unwrap();
    let mut client = Client::over(Canned(one), Version::V3_0);
    let response = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(response.raw_ttlv.bytes(), one_sent);
    let tree = ttlv::decode(response.raw_ttlv.bytes()).unwrap();
    assert_eq!(ResponseMessage::decode(&tree).unwrap().batch_items.len(), 1);
    assert!(response.raw_json.is_empty() && response.raw_xml.is_empty());
    assert_eq!(response.raw_ttlv.text(), None);

    // A batch: its responses share the message.
    let mut client = Client::over(Canned(message), Version::V3_0);
    let create = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let mut batch = client.batch();
    let (first, second) = (batch.add(&create).unwrap(), batch.add(&create).unwrap());
    let results = batch.send().unwrap();
    let (first, second) = (results.get(&first).unwrap(), results.get(&second).unwrap());
    assert_eq!(first.raw_ttlv.bytes(), sent);
    assert_eq!(second.raw_ttlv.bytes(), sent);
    assert_eq!(results.raw_ttlv().bytes(), sent);
    assert_eq!(
        first.raw_ttlv.bytes().as_ptr(),
        second.raw_ttlv.bytes().as_ptr()
    );

    // It says where a response came from, not what it says: it does not
    // count in comparisons, is not shown, and is not encoded.
    let built = CreateResponse {
        object_type: ObjectType::SymmetricKey.into(),
        unique_identifier: "a".into(),
        raw_ttlv: Default::default(),
        raw_json: Default::default(),
        raw_xml: Default::default(),
        extensions: Vec::new(),
        unread_attributes: Vec::new(),
        message_extensions: Vec::new(),
    };
    assert!(built.raw_ttlv.is_empty());
    assert_eq!(first, built);
    assert_eq!(
        format!("{:?}", first.raw_ttlv),
        format!("Raw({} bytes)", sent.len())
    );
    assert_eq!(
        first.encode(Version::V3_0).unwrap(),
        built.encode(Version::V3_0).unwrap()
    );
}

/// A key changed under encrypted data in one message: *Decrypt* with the old
/// key, ephemeral, then *Encrypt* with the new one of the output of that
/// *Decrypt*. The plaintext never comes back: the answer to the Decrypt has
/// no Data, in every version, and the new ciphertext opens with the new key.
#[test]
fn an_ephemeral_request_keeps_its_data_on_the_server() {
    use kmipkit::protocol::message::EphemeralSetting;
    use kmipkit::protocol::operations::Data;

    for &version in Version::ALL {
        let shared = Shared::new(&[version]);
        let mut client = Client::over(shared.clone(), version);
        let old = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap()
            .unique_identifier;
        let new = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap()
            .unique_identifier;
        for key in [&old, &new] {
            client.activate(key.clone()).send().unwrap();
        }
        let plaintext = b"the payroll of december".to_vec();
        let ciphertext = client
            .encrypt(old.clone(), plaintext.clone())
            .send()
            .unwrap();
        let ciphertext = ciphertext.data.unwrap().to_vec();

        let decrypt = client.decrypt(old.clone(), ciphertext).into_request();
        let encrypt = client
            .encrypt(
                new.clone(),
                Data::OutputOf(kmipkit::spec::Data::Decrypt.into()),
            )
            .into_request();
        let mut batch = client.batch();
        let decrypted = batch.add(&decrypt).unwrap();
        let encrypted = batch.add(&encrypt).unwrap();
        batch.ephemeral(&decrypted).unwrap();
        let results = batch.send().unwrap();

        assert_eq!(results.get(&decrypted).unwrap().data, None, "{version}");
        let rewrapped = results.get(&encrypted).unwrap().data.unwrap().to_vec();
        let opened = client.decrypt(new.clone(), rewrapped).send().unwrap();
        assert_eq!(opened.data.unwrap().to_vec(), plaintext, "{version}");

        let server = shared.0.lock().unwrap();
        let sent = &server.received[server.received.len() - 2].batch_items;
        let expected = if version == Version::V3_0 {
            EphemeralSetting::Mode(kmipkit::spec::Ephemeral::Data.into())
        } else {
            EphemeralSetting::Flag(true)
        };
        assert_eq!(sent[0].ephemeral, Some(expected), "{version}");
        assert_eq!(sent[1].ephemeral, None, "{version}");
    }
}

#[test]
fn a_receipt_of_another_batch_cannot_be_made_ephemeral() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared, Version::V2_1);
    let create = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let mut larger = client.batch();
    larger.add(&create).unwrap();
    let second = larger.add(&create).unwrap();
    drop(larger);
    let mut smaller = client.batch();
    smaller.add(&create).unwrap();
    assert!(matches!(
        smaller.ephemeral(&second),
        Err(Error::InvalidRequest(_))
    ));
}
