//! A response must be about the object its request named
//! (`IdentifierCheck`), against the in-memory fake server made to answer
//! about another object (`fake::about_another_object`); and the checks a
//! pool makes without a connection.

mod certificates;
mod fake;
mod servers;

use fake::{AboutAnotherObject, Shared, another};
use kmipkit::client::{CallOptions, IdentifierCheck, Settings};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::protocol::message::{RequestMessage, ResponseMessage};
use kmipkit::protocol::operations::{EncryptRequest, KeyPurpose};
use kmipkit::spec::{RevocationReasonCode, Tag};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{self, Value};
use kmipkit::{Client, Error, ErrorKind, Version};

/// A client of a server that answers about another object, and the id of
/// a key made on it (Create is answered as it is).
fn misdirected() -> (Client, Shared, String) {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(AboutAnotherObject(shared.clone()), Version::V2_1);
    let id = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap()
        .unique_identifier;
    (client, shared, id.to_string())
}

fn is_mismatch(error: &Error, id: &str) -> bool {
    matches!(error, Error::IdentifierMismatch { requested, answered }
        if requested == id && *answered == another(id))
}

#[test]
fn a_response_about_another_object_fails_unless_told() {
    let (mut client, shared, id) = misdirected();
    let error = client.get(id.as_str()).send().unwrap_err();
    assert!(is_mismatch(&error, &id), "{error:?}");
    assert_eq!(error.kind(), ErrorKind::InvalidResponse);
    assert!(!error.nothing_was_sent());
    assert!(error.to_string().contains(&another(&id)), "{error}");
    assert!(error.hint().unwrap().contains("identifier_check"));
    // Every operation that acts on one object, and its raw send.
    let activate = client.activate(id.as_str()).send().unwrap_err();
    assert!(is_mismatch(&activate, &id), "{activate:?}");
    let request = client.get_attributes(id.as_str()).into_request();
    let raw = client.send_raw(&request, &CallOptions::new()).unwrap_err();
    assert!(is_mismatch(&raw, &id), "{raw:?}");

    // Told for one call, then for the connection.
    let got = client
        .get(id.as_str())
        .identifier_check(IdentifierCheck::Off)
        .send()
        .unwrap();
    assert_eq!(got.unique_identifier, Identifier::from(another(&id)));
    client.set_settings(Settings::new().identifier_check(IdentifierCheck::Off));
    client.get(id.as_str()).send().unwrap();
    // The call still comes first.
    let checked = client
        .get(id.as_str())
        .identifier_check(IdentifierCheck::Match)
        .send()
        .unwrap_err();
    assert!(is_mismatch(&checked, &id), "{checked:?}");

    // Nothing changes on the wire: a request alone has no batch item id.
    let server = shared.0.lock().unwrap();
    assert!(server.received.len() > 3);
    for message in &server.received {
        assert!(message.batch_items[0].unique_batch_item_id.is_none());
    }
}

#[test]
fn a_response_about_the_same_object_is_read() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared, Version::V2_1);
    let id = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap()
        .unique_identifier;
    client.activate(&id).send().unwrap();
    client.get(&id).send().unwrap();
    // Re-key, Create, Register... name a new object: never compared. The
    // fake server answers Create about the new key.
    let ended = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    client.revoke(&id, ended).send().unwrap();
    client.destroy(&id).send().unwrap();
}

#[test]
fn a_request_of_a_batch_is_compared_with_what_it_named() {
    let (mut client, _, id) = misdirected();
    let get = client.get(id.as_str()).into_request();
    let create = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let by_placeholder = client.get(Identifier::placeholder()).into_request();
    let mut batch = client.batch();
    let named = batch.add(&get).unwrap();
    let created = batch.add(&create).unwrap();
    let placeholder = batch.add(&by_placeholder).unwrap();
    let results = batch.send().unwrap();
    // The one that named its object was answered about another.
    let error = results.get(&named).unwrap_err();
    assert!(is_mismatch(&error, &id), "{error:?}");
    // The one by the placeholder was answered about what Create made.
    let new = results.get(&created).unwrap().unique_identifier;
    assert_eq!(results.get(&placeholder).unwrap().unique_identifier, new);

    // Told not to, for the batch.
    let mut batch = client.batch().identifier_check(IdentifierCheck::Off);
    let named = batch.add(&get).unwrap();
    batch.send().unwrap().get(&named).unwrap();
}

/// A transport that answers the requests of a batch by the placeholder
/// about an object no earlier request was answered with.
struct Elsewhere(Shared);

impl Transport for Elsewhere {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let response = self.0.exchange(request)?;
        let mut answer = ResponseMessage::decode(&ttlv::decode(&response).unwrap()).unwrap();
        let batch = answer.batch_items.len() > 1;
        if let Some(last) = answer.batch_items.last_mut().filter(|_| batch) {
            for field in last.payload.iter_mut().flatten() {
                if field.tag.known() == Some(Tag::UniqueIdentifier) {
                    field.value = Value::TextString("elsewhere".into());
                }
            }
        }
        Ok(ttlv::encode(&answer.encode().unwrap()).unwrap())
    }
}

#[test]
fn a_request_by_the_placeholder_must_be_about_an_earlier_object() {
    let mut client = Client::over(Elsewhere(Shared::new(&[Version::V2_1])), Version::V2_1);
    let create = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let activate = client.activate(Identifier::placeholder()).into_request();
    let mut batch = client.batch();
    let created = batch.add(&create).unwrap();
    let activated = batch.add(&activate).unwrap();
    let results = batch.send().unwrap();
    let new = results.get(&created).unwrap().unique_identifier.to_string();
    let error = results.get(&activated).unwrap_err();
    assert!(
        matches!(&error, Error::IdentifierMismatch { requested, answered }
            if *requested == new && answered == "elsewhere"),
        "{error:?}"
    );
}

/// A server that goes on with multi-part operations: a request with a
/// *Correlation Value* and no identifier is about the key of its stream,
/// here always `key`.
struct Streams {
    server: Shared,
    key: String,
}

impl Transport for Streams {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let mut message = RequestMessage::decode(&ttlv::decode(request).unwrap()).unwrap();
        for item in &mut message.batch_items {
            let has = |tag| {
                item.payload
                    .iter()
                    .any(|field| field.tag.known() == Some(tag))
            };
            if has(Tag::CorrelationValue) && !has(Tag::UniqueIdentifier) {
                let id = Value::TextString(self.key.clone());
                item.payload
                    .insert(0, ttlv::Ttlv::new(Tag::UniqueIdentifier, id));
            }
        }
        self.server
            .exchange(&ttlv::encode(&message.encode().unwrap()).unwrap())
    }
}

#[test]
fn a_multi_part_operation_goes_on_with_its_own_key_in_a_batch() {
    let server = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(server.clone(), Version::V2_1);
    let key = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap()
        .unique_identifier;
    client.activate(&key).send().unwrap();
    let mut client = Client::over(
        Streams {
            server,
            key: key.to_string(),
        },
        Version::V2_1,
    );
    // A Create, then the next part of an Encrypt begun on `key` earlier.
    let create = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let next_part = EncryptRequest::default().with(|made| {
        made.data = Some(b"more".to_vec().into());
        made.correlation_value = Some(vec![7; 8]);
    });
    let mut batch = client.batch();
    let created = batch.add(&create).unwrap();
    let encrypted = batch.add(&next_part).unwrap();
    let results = batch.send().unwrap();
    let new = results.get(&created).unwrap().unique_identifier;
    let part = results.get(&encrypted).unwrap();
    // About the stream's key, not the one Create made: not a mismatch.
    assert_eq!(part.unique_identifier, Some(key));
    assert_ne!(part.unique_identifier, Some(new));
}

#[test]
fn a_pool_checks_and_previews_a_request_without_a_connection() {
    // Nothing listens there: a connection would fail.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let pool = Client::builder("127.0.0.1")
        .port(port)
        .version(Version::V2_1)
        .pool(1)
        .unwrap();
    let shared = Shared::new(&[Version::V2_1]);
    let request = Client::over(shared, Version::V2_1)
        .get("an-id")
        .into_request();
    let options = CallOptions::new();
    pool.validate_request(&request, &options).unwrap();
    let preview = pool.preview_request(&request, &options).unwrap();
    assert!(preview.contains("an-id"), "{preview}");
    assert_eq!(pool.idle(), 0);
    // Checked for the version the pool speaks: 2.1 has no Reference.
    let reference = Identifier::Reference("an-id".into());
    let shared = Shared::new(&[Version::V3_0]);
    let request = Client::over(shared, Version::V3_0)
        .get(reference)
        .into_request();
    let refused = pool.validate_request(&request, &options).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::InvalidRequest, "{refused:?}");
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_asynchronous_client_and_pool_do_the_same() {
    let certificates = certificates::Certificates::new();
    let server = servers::serve_other_identifier(&certificates);
    let builder = || {
        Client::builder("localhost")
            .port(server.port)
            .tls(certificates.config())
            .version(Version::V2_1)
    };
    let mut client = builder().connect_async().await.unwrap();
    let id = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap();
    let id = id.unique_identifier.to_string();
    let error = client.get(id.as_str()).send().await.unwrap_err();
    assert!(is_mismatch(&error, &id), "{error:?}");
    client
        .get(id.as_str())
        .identifier_check(IdentifierCheck::Off)
        .send()
        .await
        .unwrap();

    // The pool checks a request without taking its one connection.
    let pool = builder().pool_async(1).await.unwrap();
    let mut held = pool.acquire().await.unwrap();
    let request = held.get(id.as_str()).into_request();
    pool.validate_request(&request, &CallOptions::new())
        .unwrap();
    let preview = pool.preview_request(&request, &CallOptions::new()).unwrap();
    assert!(preview.contains(&id), "{preview}");
}
