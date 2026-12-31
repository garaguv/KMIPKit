//! The request hook (`ClientBuilder::request_hook`): a function that sees
//! every request message before it leaves, and says to send it, to refuse
//! it, or to send it with fields added.

mod certificates;
mod fake;
mod servers;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use certificates::Certificates;
use fake::{AboutAnotherObject, Shared};
use kmipkit::client::{ClientBuilder, Verdict};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::RequestMessage;
use kmipkit::protocol::operations::{GetRequest, KeyPurpose};
use kmipkit::spec::{Enumeration, KeyFormatType, Operation, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, ErrorKind, Version};
use servers::{Server, serve};

/// A hook that refuses every *Destroy* and sends the rest.
fn no_destroy(message: &RequestMessage) -> Verdict {
    if message
        .batch_items
        .iter()
        .any(|item| item.operation == Operation::Destroy)
    {
        Verdict::Refuse("this program never destroys keys".into())
    } else {
        Verdict::Send
    }
}

/// A hook that puts every new object in the group `by-policy`: it adds an
/// *Object Group* to the *Attributes* of each *Create*.
fn grouped(message: &RequestMessage) -> Verdict {
    let mut filled = message.clone();
    for item in &mut filled.batch_items {
        if item.operation != Operation::Create {
            continue;
        }
        for field in &mut item.payload {
            if field.tag == Tag::Attributes
                && let Value::Structure(attributes) = &mut field.value
            {
                attributes.push(Ttlv::new(
                    Tag::ObjectGroup,
                    Value::TextString("by-policy".into()),
                ));
            }
        }
    }
    Verdict::Fill(filled)
}

/// Whether the *Create* the server received last puts the key in the group
/// `by-policy`.
fn last_create_is_grouped(shared: &Shared) -> bool {
    let server = shared.0.lock().unwrap();
    let message = server.received.last().unwrap();
    format!("{message:?}").contains("by-policy")
}

#[test]
fn the_hook_sees_each_request_without_credentials_and_lets_it_go() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::negotiate(shared.clone()).unwrap();
    client.add_credential(Credential::UsernameAndPassword {
        username: "ana".into(),
        password: Some("secret".into()),
    });
    let seen = Arc::new(Mutex::new(Vec::new()));
    let watcher = Arc::clone(&seen);
    client.set_request_hook(move |message| {
        watcher.lock().unwrap().push(message.clone());
        Verdict::Send
    });

    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    client.get(&created.unique_identifier).send().unwrap();

    let seen = seen.lock().unwrap();
    // The Discover Versions of `negotiate` came before the hook, and is not
    // shown to it.
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].batch_items[0].operation, Operation::Create);
    assert_eq!(seen[1].batch_items[0].operation, Operation::Get);
    assert!(seen.iter().all(|m| m.header.credentials.is_empty()));
    // What was sent is what the program wrote, credentials included.
    let server = shared.0.lock().unwrap();
    assert_eq!(server.received.len(), 3);
    assert_eq!(server.received[1].header.credentials.len(), 1);
}

#[test]
fn a_refused_request_fails_with_its_reason_and_is_not_sent() {
    for &version in Version::ALL {
        let shared = Shared::new(&[version]);
        let mut client = Client::over(shared.clone(), version);
        client.set_request_hook(no_destroy);
        let created = client
            .create_aes_key(128, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap();

        let error = client
            .destroy(&created.unique_identifier)
            .send()
            .unwrap_err();
        assert!(matches!(&error, Error::Refused(reason) if reason.contains("never destroys")));
        assert_eq!(error.kind(), ErrorKind::Refused);
        assert_eq!(error.kind().code(), 14);
        assert_eq!(error.kind().name(), "REFUSED");
        assert!(error.nothing_was_sent());
        let text = error.to_string();
        assert!(text.starts_with("KMIPKit: "), "{text}");
        assert!(text.contains("never destroys keys"), "{text}");
        assert!(error.hint().is_some());

        let server = shared.0.lock().unwrap();
        assert_eq!(server.received.len(), 1, "only the Create left");
        assert_eq!(server.stored(), 1);
    }
}

#[test]
fn a_filled_request_is_sent_with_the_fields_added_and_shown_so_by_preview() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    client.set_request_hook(grouped);

    let call = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .name("backups");
    call.validate().unwrap();
    let preview = call.preview().unwrap();
    assert!(preview.contains("by-policy"), "{preview}");
    assert!(preview.contains("backups"), "{preview}");
    call.send().unwrap();
    assert!(last_create_is_grouped(&shared));

    // Without the hook, the program's request goes as it was written.
    client.clear_request_hook();
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    assert!(!last_create_is_grouped(&shared));
}

/// The answer is compared with the request that was sent, not with the one
/// before the hook added its identifier.
#[test]
fn an_identifier_the_hook_adds_is_the_one_answered() {
    let version = Version::V2_1;
    let shared = Shared::new(&[version]);
    let mut client = Client::over(shared.clone(), version);
    let key = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap()
        .unique_identifier;
    let named = key.encode(Tag::UniqueIdentifier, version).unwrap();
    let fill = move |message: &RequestMessage| {
        let mut filled = message.clone();
        for item in &mut filled.batch_items {
            if item.operation == Operation::Get {
                item.payload.insert(0, named.clone());
            }
        }
        Verdict::Fill(filled)
    };

    // In a batch, where no identifier means the object made before.
    client.set_request_hook(fill.clone());
    let create = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let mut batch = client.batch();
    batch.add(&create).unwrap();
    let got = batch.add(&GetRequest::default()).unwrap();
    let results = batch.send().unwrap();
    assert_eq!(results.get(&got).unwrap().unique_identifier, key);

    // Alone, where no identifier means nothing to compare with.
    let mut client = Client::over(AboutAnotherObject(shared), version);
    client.set_request_hook(fill);
    let error = client.send(&GetRequest::default()).unwrap_err();
    assert!(
        matches!(error, Error::IdentifierMismatch { .. }),
        "{error:?}"
    );
}

#[test]
fn a_hook_may_add_fields_but_not_change_or_remove_them() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    // It changes the length the program asked for.
    client.set_request_hook(|message| {
        let mut changed = message.clone();
        let text = format!("{changed:?}");
        assert!(text.contains("CryptographicLength"), "{text}");
        for field in &mut changed.batch_items[0].payload {
            if let Value::Structure(attributes) = &mut field.value {
                for attribute in attributes {
                    if attribute.tag == Tag::CryptographicLength {
                        attribute.value = Value::Integer(128);
                    }
                }
            }
        }
        Verdict::Fill(changed)
    });
    let error = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(matches!(error, Error::Refused(_)), "{error:?}");

    // It takes a batch item away.
    client.set_request_hook(|message| {
        let mut fewer = message.clone();
        fewer.batch_items.pop();
        Verdict::Fill(fewer)
    });
    let error = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(matches!(error, Error::Refused(_)), "{error:?}");
    assert!(shared.0.lock().unwrap().received.is_empty());
}

#[test]
fn a_field_added_that_the_version_does_not_have_fails_before_anything_is_sent() {
    // KMIP 3.0 has no Object Group.
    let shared = Shared::new(&[Version::V3_0]);
    let mut client = Client::over(shared.clone(), Version::V3_0);
    client.set_request_hook(grouped);
    let error = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    assert!(error.to_string().contains("Object Group"), "{error}");

    // Nor is a value of an enumeration that came later sent in an older one.
    let mut client = Client::over(shared.clone(), Version::V2_1);
    client.set_request_hook(|message| {
        let mut filled = message.clone();
        for field in &mut filled.batch_items[0].payload {
            if let Value::Structure(attributes) = &mut field.value {
                attributes.push(Ttlv::new(
                    Tag::KeyFormatType,
                    Value::Enumeration(KeyFormatType::SeedPrivateKey.value()),
                ));
            }
        }
        Verdict::Fill(filled)
    });
    let error = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(matches!(error, Error::InvalidRequest(_)), "{error:?}");
    assert!(error.to_string().contains("Key Format Type"), "{error}");
    assert!(shared.0.lock().unwrap().received.is_empty());
}

#[test]
fn a_batch_is_one_message_to_the_hook_and_is_refused_whole() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    client.set_request_hook(move |message| {
        counter.fetch_add(1, Ordering::SeqCst);
        no_destroy(message)
    });
    let create = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let destroy = client.destroy(Identifier::placeholder()).into_request();

    let mut batch = client.batch();
    batch.add(&create).unwrap();
    batch.add(&destroy).unwrap();
    let error = batch.send().unwrap_err();
    assert!(matches!(error, Error::Refused(_)), "{error:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(shared.0.lock().unwrap().received.is_empty());

    // And filled whole: both items of this one are a Create.
    client.set_request_hook(grouped);
    let mut batch = client.batch();
    batch.add(&create).unwrap();
    batch.add(&create).unwrap();
    batch.send().unwrap();
    let server = shared.0.lock().unwrap();
    let sent = format!("{:?}", server.received.last().unwrap());
    assert_eq!(sent.matches("by-policy").count(), 2, "{sent}");
}

fn builder(certificates: &Certificates, server: &Server) -> ClientBuilder {
    Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
}

#[test]
fn every_client_of_a_pool_asks_the_hook_of_its_builder() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let pool = builder(&certificates, &server)
        .request_hook(no_destroy)
        .pool(2)
        .unwrap();
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let pool = pool.clone();
            thread::spawn(move || {
                let mut client = pool.acquire().unwrap();
                let created = client
                    .create_aes_key(256, KeyPurpose::Encrypt)
                    .unwrap()
                    .send()
                    .unwrap();
                let refused = client.destroy(&created.unique_identifier).send();
                assert!(matches!(refused, Err(Error::Refused(_))));
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(server.state.lock().unwrap().stored(), 4);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_asynchronous_client_asks_it_too() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server)
        .request_hook(grouped)
        .connect_async()
        .await
        .unwrap();
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .await
        .unwrap();
    let received = format!("{:?}", server.state.lock().unwrap().received.last());
    assert!(received.contains("by-policy"), "{received}");

    client.set_request_hook(no_destroy);
    let error = client.destroy("an-id").send().await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Refused);
}
