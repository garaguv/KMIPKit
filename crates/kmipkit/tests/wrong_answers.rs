//! Servers that answer against KMIP: what they say is an error, and never taken
//! for something else. What the languages do with it is of the C library, so it is
//! tested here once.

mod certificates;
mod changing;
mod fake;
mod servers;

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use certificates::Certificates;
use changing::{Changed, fields_of, find};
use fake::Shared;
use fake::moving::{self, Moves};
use fake::wrapping::{CLOUD_KEY, Wraps};
use kmipkit::byok::{self, Cloud};
use kmipkit::client::{Retry, Verdict};
use kmipkit::codec::{json, xml};
use kmipkit::envelope::Envelope;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::message::{
    RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use kmipkit::protocol::operations::{CreateKeyPairRequest, KeyPurpose, NotifyRequest, PutRequest};
use kmipkit::s2c::{Handler, Refusal};
use kmipkit::signing::SigningKey;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, EndpointRole, Enumeration, HashingAlgorithm,
    KeyFormatType, Operation, PaddingMethod, ResultReason, Tag,
};
use kmipkit::transfer::{
    TransferOptions, TransferOutcome, TransferReport, TransferredObject, transfer,
};
use kmipkit::transport::{self, Responder, Transport};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Client, Error, ErrorKind, Version};
use servers::{read_message, read_request, serve_tls};

/// Takes the items of the tag `tag` away, however deep.
fn without(items: &mut Vec<Ttlv>, tag: Tag) {
    items.retain(|item| item.tag != tag);
    for item in items {
        if let Value::Structure(children) = &mut item.value {
            without(children, tag);
        }
    }
}

fn unexpected(error: &Error, says: &str) {
    assert_eq!(error.kind(), ErrorKind::InvalidResponse, "{error:?}");
    assert!(error.to_string().contains(says), "{error}");
    assert!(!error.nothing_was_sent(), "{error}");
}

#[test]
fn an_answer_of_a_batch_goes_with_its_request_or_with_none() {
    // The identifier that each answer comes with.
    let of = |place: u64| place.to_be_bytes().to_vec();
    let stranger = Some("an answer to no request");
    for (ids, says) in [
        ([of(1), of(0)], None),
        ([of(0), of(0)], Some("two answers to one request")),
        ([of(0), of(2)], stranger),
        ([of(0), of(u64::MAX)], stranger),
        ([of(0), b"1".to_vec()], stranger),
    ] {
        let given = ids.clone();
        let answers = move |_: &RequestMessage, answer: &mut ResponseMessage| {
            for (item, id) in answer.batch_items.iter_mut().zip(&ids) {
                item.unique_batch_item_id = Some(id.clone());
            }
        };
        let changed = Changed(Shared::new(&[Version::V2_1]), answers);
        let mut client = Client::over(changed, Version::V2_1);
        let locate = client.locate().into_request();
        let mut batch = client.batch();
        batch.add(&locate).unwrap();
        batch.add(&locate).unwrap();
        match (batch.send(), says) {
            (Ok(_), None) => {}
            (Err(error), Some(says)) => unexpected(&error, says),
            (result, _) => panic!("{given:?}: {result:?}"),
        }
    }
}

#[test]
fn a_server_that_takes_another_role_is_not_served() {
    struct Stays;
    impl Transport for Stays {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            let asked = RequestMessage::decode(&ttlv::decode(request).unwrap()).unwrap();
            let role = Value::Enumeration(EndpointRole::Client.value());
            let answer = ResponseMessage {
                header: ResponseHeader::new(Version::V3_0, 0),
                batch_items: vec![ResponseBatchItem::success(
                    asked.batch_items[0].operation.known().unwrap(),
                    vec![Ttlv::new(Tag::EndpointRole, role)],
                )],
            };
            Ok(ttlv::encode(&answer.encode().unwrap()).unwrap())
        }
        fn responder(&mut self) -> Option<&mut dyn Responder> {
            Some(self)
        }
    }
    impl Responder for Stays {
        fn receive(&mut self) -> Result<Option<Vec<u8>>, transport::Error> {
            unreachable!("the roles were not exchanged")
        }
        fn reply(&mut self, _: &[u8]) -> Result<(), transport::Error> {
            unreachable!("the roles were not exchanged")
        }
    }
    struct Nobody;
    impl Handler for Nobody {
        fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
            unreachable!("the roles were not exchanged")
        }
        fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
            unreachable!("the roles were not exchanged")
        }
    }
    let mut client = Client::over(Stays, Version::V3_0);
    let error = client.serve(&mut Nobody).unwrap_err();
    unexpected(&error, "instead of exchanging roles");
}

#[test]
fn an_envelope_needs_all_of_what_the_kms_encrypts() {
    let long = || Value::ByteString(vec![7; 70_000]);
    type Change = fn(&mut Vec<Ttlv>, fn() -> Value);
    let changes: [(&str, Change); 6] = [
        ("no data", |fields, _| without(fields, Tag::Data)),
        ("no authentication tag", |fields, _| {
            without(fields, Tag::AuthenticatedEncryptionTag);
        }),
        ("a length out of bounds", |fields, _| {
            find(fields, Tag::AuthenticatedEncryptionTag).unwrap().value =
                Value::ByteString(vec![1; 12]);
        }),
        ("a length out of bounds", |fields, _| {
            find(fields, Tag::Data).unwrap().value = Value::ByteString(Vec::new());
        }),
        ("a length out of bounds", |fields, long| {
            find(fields, Tag::Data).unwrap().value = long();
        }),
        ("a length out of bounds", |fields, _| {
            without(fields, Tag::IvCounterNonce);
            fields.push(Ttlv::new(
                Tag::IvCounterNonce,
                Value::ByteString(Vec::new()),
            ));
        }),
    ];
    for (says, change) in changes {
        let shared = Shared::new(&[Version::V2_1]);
        shared.0.lock().unwrap().authenticates = true;
        let created = Client::over(shared.clone(), Version::V2_1)
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .usage(CryptographicUsageMask::ENCRYPT)
            .send()
            .unwrap();
        let key = created.unique_identifier;
        let mut client = Client::over(shared.clone(), Version::V2_1);
        client.activate(&key).send().unwrap();
        let changed = Changed(
            shared,
            move |_: &RequestMessage, answer: &mut ResponseMessage| {
                if let Some(fields) = fields_of(answer, Operation::Encrypt) {
                    change(fields, long);
                }
            },
        );
        let mut client = Client::over(changed, Version::V2_1);
        let error = Envelope::new(key.clone())
            .seal(&mut client, b"data", b"context")
            .unwrap_err();
        unexpected(&error, says);
    }
}

#[test]
fn a_key_for_a_cloud_says_how_it_was_wrapped() {
    type Change = fn(&mut Vec<Ttlv>);
    let changes: [(&str, Change); 3] = [
        ("it has no Key Block", |fields| {
            *find(fields, Tag::ObjectType).unwrap() = Ttlv::new(
                Tag::ObjectType,
                Value::Enumeration(kmipkit::spec::ObjectType::OpaqueObject.value()),
            );
            *find(fields, Tag::SymmetricKey).unwrap() = Ttlv::structure(
                Tag::OpaqueObject,
                vec![
                    Ttlv::new(Tag::OpaqueDataType, Value::Enumeration(0x8000_0001)),
                    Ttlv::new(Tag::OpaqueDataValue, Value::ByteString(vec![1])),
                ],
            );
        }),
        ("does not say with which key", |fields| {
            without(fields, Tag::EncryptionKeyInformation);
        }),
        ("the key came in the format Opaque, not Raw", |fields| {
            find(fields, Tag::KeyFormatType).unwrap().value =
                Value::Enumeration(KeyFormatType::Opaque.value());
        }),
    ];
    for (says, change) in changes {
        let shared = Shared::new(&[Version::V2_1]);
        shared.0.lock().unwrap().wraps = Wraps::Well;
        let created = Client::over(shared.clone(), Version::V2_1)
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap();
        let changed = Changed(
            shared.clone(),
            move |_: &RequestMessage, answer: &mut ResponseMessage| {
                if let Some(fields) = fields_of(answer, Operation::Get) {
                    change(fields);
                }
            },
        );
        let mut client = Client::over(changed, Version::V2_1);
        let cloud = CLOUD_KEY.public_key_to_pem().unwrap();
        let key = created.unique_identifier;
        let error = byok::wrap(&mut client, key, Cloud::Aws, &cloud).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidResponse, "{error:?}");
        assert!(error.to_string().contains(says), "{says}: {error}");
        // What it made to wrap with does not stay.
        assert_eq!(shared.0.lock().unwrap().live().len(), 1);
    }
}

#[test]
fn a_signature_or_a_plaintext_that_is_not_there_is_an_error() {
    let shared = Shared::new(&[Version::V2_1]);
    shared.0.lock().unwrap().signs_tokens = true;
    let changed = Changed(
        shared,
        |_: &RequestMessage, answer: &mut ResponseMessage| {
            if let Some(fields) = fields_of(answer, Operation::Sign) {
                without(fields, Tag::SignatureData);
            }
            if let Some(fields) = fields_of(answer, Operation::Decrypt) {
                without(fields, Tag::Data);
            }
        },
    );
    let mut client = Client::over(changed, Version::V2_1);
    let usage = |usage| Some(vec![Attribute::CryptographicUsageMask(usage)]);
    let pair = client
        .send(&CreateKeyPairRequest {
            common_attributes: Some(vec![
                Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Rsa.into()),
                Attribute::CryptographicLength(2048),
            ]),
            private_key_attributes: usage(
                CryptographicUsageMask::SIGN | CryptographicUsageMask::DECRYPT,
            ),
            public_key_attributes: usage(CryptographicUsageMask::VERIFY),
            ..Default::default()
        })
        .unwrap();
    let (private, public) = (
        pair.private_key_unique_identifier,
        pair.public_key_unique_identifier,
    );
    client.activate(&private).send().unwrap();
    let key = SigningKey::read(&mut client, &private, &public).unwrap();
    let (hash, padding) = (HashingAlgorithm::Sha256, PaddingMethod::Pkcs1V1_5);
    let signed = key.sign(&mut client, Some(hash), Some(padding), b"a message");
    unexpected(&signed.unwrap_err(), "Sign has no Signature Data");
    let public = openssl::pkey::PKey::public_key_from_der(key.public_key_der()).unwrap();
    let mut encrypter = openssl::encrypt::Encrypter::new(&public).unwrap();
    encrypter
        .set_rsa_padding(openssl::rsa::Padding::PKCS1_OAEP)
        .unwrap();
    encrypter
        .set_rsa_oaep_md(openssl::hash::MessageDigest::sha256())
        .unwrap();
    encrypter
        .set_rsa_mgf1_md(openssl::hash::MessageDigest::sha256())
        .unwrap();
    let mut encrypted = vec![0; 256];
    let length = encrypter.encrypt(b"a secret", &mut encrypted).unwrap();
    let opened = key.decrypt(&mut client, hash, None, &encrypted[..length]);
    unexpected(&opened.unwrap_err(), "Decrypt has no Data");
}

/// A hook may add fields and nothing else: it takes none away, and may put one
/// before those of the program.
#[test]
fn a_hook_adds_fields_wherever_it_wants_and_takes_none() {
    let shared = Shared::new(&[Version::V2_1]);
    let mut client = Client::over(shared.clone(), Version::V2_1);
    client.set_request_hook(|message| {
        let mut fewer = message.clone();
        fewer.batch_items[0].payload.pop();
        Verdict::Fill(fewer)
    });
    let error = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(matches!(error, Error::Refused(_)), "{error:?}");
    assert!(shared.0.lock().unwrap().received.is_empty());
    client.set_request_hook(|message| {
        let mut more = message.clone();
        let mask = Ttlv::new(Tag::ProtectionStorageMask, Value::Integer(1));
        let masks = Ttlv::structure(Tag::ProtectionStorageMasks, vec![mask]);
        more.batch_items[0].payload.insert(0, masks);
        Verdict::Fill(more)
    });
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    let state = shared.0.lock().unwrap();
    let payload = &state.received[0].batch_items[0].payload;
    assert_eq!(payload[0].tag, Tag::ProtectionStorageMasks);
    assert_eq!(payload[1].tag, Tag::ObjectType);
}

/// What is nested deeper than an item may be is not written, in no encoding.
#[test]
fn an_item_too_deep_is_not_written() {
    let limit = ttlv::Limits::default().max_depth;
    let as_deep = fake::nested(limit);
    assert!(json::encode(&as_deep).is_ok() && xml::encode(&as_deep).is_ok());
    let deeper = fake::nested(limit + 1);
    let json = json::encode(&deeper).unwrap_err().to_string();
    let xml = xml::encode(&deeper).unwrap_err().to_string();
    for why in [json, xml] {
        assert!(
            why.contains(&format!("deeper than {limit} levels")),
            "{why}"
        );
    }
}

#[test]
fn a_text_inside_an_element_of_xml_is_refused() {
    let comment = |inside: &str| {
        let text = format!(r#"<Comment type="TextString" value="a">{inside}</Comment>"#);
        xml::decode(&text).map_err(|error| error.to_string())
    };
    assert!(comment("\n  <!-- nothing -->").is_ok());
    assert!(comment("text").unwrap_err().contains("text"));
    let element = comment(r#"<Comment type="Integer" value="1"/>"#).unwrap_err();
    assert!(element.contains("only a structure"), "{element}");
}

/// The pool is closed while one of its connections is being opened: that
/// connection is not lent.
#[test]
fn a_pool_closed_while_it_connects_lends_nothing() {
    let certificates = Certificates::new();
    // Its handshake waits: the pool is closed meanwhile.
    let port = serve_tls(&certificates, Duration::from_secs(3), |mut stream| {
        while read_message(&mut stream).is_some() {}
    });
    let pool = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .pool(1)
        .unwrap();
    let error = thread::scope(|scope| {
        let waiting = scope.spawn(|| pool.acquire().map(drop).unwrap_err());
        thread::sleep(Duration::from_millis(500));
        pool.close_now();
        waiting.join().unwrap()
    });
    assert!(matches!(error, Error::PoolClosed), "{error:?}");
    assert_eq!(pool.idle(), 0);
}

/// An HTTPS server that answers each request with what `answer` makes of the body
/// that the fake one would give; `None` is not to answer. The connection closes after it.
fn serve_http(answer: fn(&[u8]) -> Option<Vec<u8>>) -> (Certificates, u16) {
    let certificates = Certificates::new();
    let state = Arc::new(Mutex::new(fake::FakeServer::new(&[Version::V2_1])));
    let port = serve_tls(&certificates, Duration::ZERO, move |mut stream| {
        let request = {
            let mut reader = std::io::BufReader::new(&mut stream);
            read_request(&mut reader)
        };
        let Some(request) = request else { return };
        let body = servers::answer(&mut state.lock().unwrap(), &request).unwrap();
        match answer(&body) {
            Some(bytes) => {
                let _ = stream.write_all(&bytes);
                thread::sleep(Duration::from_millis(50));
                if !bytes.ends_with(b" cut") {
                    let _ = stream.shutdown();
                }
            }
            // As long as the client waits.
            None => while std::io::Read::read(&mut stream, &mut [0; 64]).is_ok_and(|n| n > 0) {},
        }
    });
    (certificates, port)
}

fn over_https((certificates, port): &(Certificates, u16)) -> kmipkit::client::ClientBuilder {
    Client::builder("localhost")
        .port(*port)
        .tls(certificates.config().timeout(Some(Duration::from_secs(60))))
        .https()
        .version(Version::V2_1)
        .retry(Retry::never())
}

/// The time of one call is that of its exchange over HTTPS too.
#[test]
fn a_call_over_https_has_a_time_of_its_own() {
    let server = serve_http(|_| None);
    let mut client = over_https(&server).connect().unwrap();
    let started = Instant::now();
    let call = client.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
    let error = call.timeout(Some(Duration::from_millis(300))).send();
    assert_eq!(error.unwrap_err().kind(), ErrorKind::Timeout);
    assert!(started.elapsed() < Duration::from_secs(20));
}

#[cfg(feature = "tokio")]
mod asynchronous {
    use super::*;
    use kmipkit::client::{Connection, TagNames};
    use kmipkit::transport::Encoding;

    #[tokio::test]
    async fn a_call_over_https_has_a_time_of_its_own() {
        let server = serve_http(|_| None);
        let mut client = over_https(&server).connect_async().await.unwrap();
        let started = Instant::now();
        let call = client.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
        let error = call.timeout(Some(Duration::from_millis(300))).send().await;
        assert_eq!(error.unwrap_err().kind(), ErrorKind::Timeout);
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    fn head(more: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n{more}\r\n").into()
    }

    /// What HTTP lets a server do around the message.
    #[tokio::test]
    async fn every_form_of_an_answer_over_https_is_read() {
        type Answer = fn(&[u8]) -> Option<Vec<u8>>;
        let answers: [Answer; 3] = [
            // An interim answer before it.
            |body| {
                let mut all = b"HTTP/1.1 100 Continue\r\nX-Early: 1\r\n\r\n".to_vec();
                all.extend(head(&format!("Content-Length: {}\r\n", body.len())));
                all.extend(body);
                Some(all)
            },
            // In two chunks, with a field after them.
            |body| {
                let mut all = head("Transfer-Encoding: chunked\r\n");
                for chunk in body.chunks(body.len() / 2 + 1) {
                    all.extend(format!("{:x}\r\n", chunk.len()).bytes());
                    all.extend(chunk);
                    all.extend(b"\r\n");
                }
                all.extend(b"0\r\nX-Late: 1\r\n\r\n");
                Some(all)
            },
            // To the end of the connection.
            |body| Some([head("Connection: close\r\n"), body.to_vec()].concat()),
        ];
        for answer in answers {
            let server = serve_http(answer);
            let mut client = over_https(&server).connect_async().await.unwrap();
            client
                .create_aes_key(256, KeyPurpose::Encrypt)
                .unwrap()
                .send()
                .await
                .unwrap();
        }
    }

    /// Without its length, a body ends where the connection does: one that is
    /// not a whole message is not read as if it was.
    #[tokio::test]
    async fn an_answer_that_is_cut_is_not_read() {
        let server = serve_http(|body| {
            let half = &body[..body.len() / 2];
            Some([&head("Connection: close\r\n")[..], half, b" cut"].concat())
        });
        let mut client = over_https(&server).connect_async().await.unwrap();
        let error = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .await
            .unwrap_err();
        assert!(!error.nothing_was_sent(), "{error:?}");
        // As the OpenSSL tells it: an end like any other, or a connection cut (always, in 4).
        let kinds = [ErrorKind::InvalidResponse, ErrorKind::Connection];
        assert!(kinds.contains(&error.kind()), "{error:?}");
    }

    /// JSON and XML as a setting says, with their own transport, and that of the
    /// blocking client; and a connection for each request ends in order.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_settings_reach_json_over_https() {
        static SEEN: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
        static ENDED: Mutex<Vec<Option<usize>>> = Mutex::new(Vec::new());
        let certificates = Certificates::new();
        for encoding in [Encoding::Json, Encoding::Xml] {
            let port = serve_tls(&certificates, Duration::ZERO, |mut stream| {
                let request = {
                    let mut reader = std::io::BufReader::new(&mut stream);
                    read_request(&mut reader)
                };
                let Some(request) = request else { return };
                let mut state = fake::FakeServer::new(&[Version::V2_1]);
                let body = servers::answer(&mut state, &request).unwrap();
                SEEN.lock().unwrap().push(request.body);
                let head = head(&format!("Content-Length: {}\r\n", body.len()));
                let head = String::from_utf8(head).unwrap();
                let head = head.replace("application/octet-stream", &request.content_type);
                let _ = stream.write_all(&[head.as_bytes(), &body].concat());
                // An error if the client does not say that it ends.
                let ended = std::io::Read::read(&mut stream, &mut [0]);
                ENDED.lock().unwrap().push(ended.ok());
            });
            let builder = over_https(&(certificates.clone(), port))
                .encoding(encoding)
                .connection(Connection::PerRequest);
            let mut client = builder.clone().connect_async().await.unwrap();
            let call = client.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
            call.tag_names(TagNames::Hexadecimal).send().await.unwrap();
            let mut client = builder.connect().unwrap();
            let call = client.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
            call.tag_names(TagNames::Hexadecimal).send().unwrap();
        }
        let seen = std::mem::take(&mut *SEEN.lock().unwrap());
        for request in &seen {
            let text = String::from_utf8(request.clone()).unwrap();
            assert!(
                text.contains("0x420078") && !text.contains("RequestMessage"),
                "{text}"
            );
        }
        assert_eq!(seen.len(), 4);
        let started = Instant::now();
        while ENDED.lock().unwrap().len() < 4 && started.elapsed() < Duration::from_secs(20) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(*ENDED.lock().unwrap(), [Some(0); 4]);
    }
}

type Answers = fn(&RequestMessage, &mut ResponseMessage);

/// Moves the objects of a server to another, whose answers `source` and `target` change.
fn moved(
    source: Answers,
    target: Answers,
    options: TransferOptions,
) -> Result<TransferReport, Error> {
    let moves = Moves::GetAndRegister;
    let version = Version::V2_1;
    let shared = |server| Shared(Arc::new(Mutex::new(server)));
    let old = shared(moving::source(&[version], moves));
    let mut new = moving::with_wrapping_key(&[version], moves, "kek-target");
    new.authenticates = true;
    let mut from = Client::over(Changed(old, source), version);
    let mut to = Client::over(Changed(shared(new), target), version);
    let mut random = [0; 8];
    openssl::rand::rand_bytes(&mut random).unwrap();
    let name = format!("kmipkit-wrong-{:x}", u64::from_ne_bytes(random));
    let journal = std::env::temp_dir().join(name);
    let options = options.allow_clear_material(true);
    let report = transfer(&mut from, &mut to, "old", &journal, &options);
    let _ = std::fs::remove_file(journal);
    report
}

const AS_IT_IS: Answers = |_, _| {};

/// Whether the request is about the object `id`.
fn about(asked: &RequestMessage, id: &str) -> bool {
    let named = Value::TextString(id.into());
    (asked.batch_items[0].payload.iter())
        .any(|field| field.tag == Tag::UniqueIdentifier && field.value == named)
}

/// Puts `attribute` among those that the server says of an object.
fn says(answer: &mut ResponseMessage, attribute: Ttlv) {
    if let Some(fields) = fields_of(answer, Operation::GetAttributes)
        && let Value::Structure(its) = &mut find(fields, Tag::Attributes).unwrap().value
    {
        its.retain(|each| each.tag != attribute.tag);
        its.push(attribute);
    }
}

fn the_object<'a>(report: &'a TransferReport, id: &str) -> &'a TransferredObject {
    let mut objects = report.objects.iter();
    let found = objects.find(|object| object.source_id == id);
    found.unwrap_or_else(|| panic!("no {id}: {report:#?}"))
}

#[test]
fn a_target_that_can_make_no_object_is_refused() {
    let error = moved(
        AS_IT_IS,
        |_, answer| {
            if let Some(fields) = fields_of(answer, Operation::Query) {
                let register = Value::Enumeration(Operation::Register.value());
                fields.retain(|field| field.tag != Tag::Operation || field.value != register);
            }
        },
        TransferOptions::everything(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::Transfer(_)), "{error:?}");
    let text = error.to_string();
    assert!(text.contains("neither Import nor Register"), "{text}");
    assert!(!error.nothing_was_sent());
}

#[test]
fn what_an_object_is_decides_whether_it_moves() {
    use kmipkit::spec::ObjectType;
    // The target says that it keeps no Secret Data.
    let report = moved(
        AS_IT_IS,
        |_, answer| {
            if let Some(fields) = fields_of(answer, Operation::Query) {
                let secret = Value::Enumeration(ObjectType::SecretData.value());
                fields.retain(|field| field.tag != Tag::ObjectType || field.value != secret);
            }
        },
        TransferOptions::only(["password", "aes"]),
    )
    .unwrap();
    let password = the_object(&report, "password");
    assert_eq!(password.outcome, TransferOutcome::NotMoved);
    let why = password.reason.as_deref().unwrap();
    assert!(
        why.contains("does not have objects of the type Secret Data"),
        "{why}"
    );
    assert_eq!(the_object(&report, "aes").outcome, TransferOutcome::Moved);

    // The source says that it does not have the bytes of a key.
    let report = moved(
        |asked, answer| {
            if about(asked, "aes") {
                says(
                    answer,
                    Ttlv::new(Tag::KeyValuePresent, Value::Boolean(false)),
                );
            }
        },
        AS_IT_IS,
        TransferOptions::only(["aes"]),
    )
    .unwrap();
    let aes = the_object(&report, "aes");
    assert_eq!(aes.outcome, TransferOutcome::NotMoved);
    let why = aes.reason.as_deref().unwrap();
    assert!(why.contains("does not have its material"), "{why}");
}

#[test]
fn what_is_lost_on_the_way_is_said() {
    // An attribute that the source does not write as KMIP says, and a link that
    // the target refuses.
    let report = moved(
        |asked, answer| {
            if about(asked, "aes") {
                let contact = Ttlv::new(Tag::ContactInformation, Value::Integer(1));
                says(answer, contact);
            }
        },
        |asked, answer| {
            let item = &mut answer.batch_items[0];
            let link = |field: &Ttlv| {
                matches!(&field.value, Value::Structure(inside)
                    if inside.iter().any(|each| each.tag == Tag::Link))
            };
            if asked.batch_items[0].operation == Operation::AddAttribute
                && asked.batch_items[0].payload.iter().any(link)
            {
                *item = fake::failure(
                    Some(Operation::AddAttribute),
                    (ResultReason::PermissionDenied, "no links here".into()),
                );
            }
        },
        TransferOptions::only(["aes-old", "aes"]),
    )
    .unwrap();
    let aes = the_object(&report, "aes");
    let lost = |what: &str| aes.lost.iter().any(|each| each.contains(what));
    assert!(
        lost("the source does not write it as KMIP says"),
        "{aes:#?}"
    );
    assert!(lost("to `aes-old`: "), "{aes:#?}");
    assert!(
        report.to_text().contains("no links here"),
        "{}",
        report.to_text()
    );
}

#[test]
fn a_key_that_decrypts_something_else_is_not_the_same() {
    let report = moved(
        |_, answer| {
            if let Some(fields) = fields_of(answer, Operation::Decrypt) {
                find(fields, Tag::Data).unwrap().value = Value::ByteString(vec![0; 32]);
            }
        },
        AS_IT_IS,
        TransferOptions::only(["aes"]).check_use(true),
    )
    .unwrap();
    let aes = the_object(&report, "aes");
    assert_eq!(aes.outcome, TransferOutcome::Differs, "{aes:#?}");
    let why = aes.reason.as_deref().unwrap();
    assert!(
        why.contains("Use: the source decrypts something else"),
        "{why}"
    );
}

/// Objects that the target lists and does not have, as those destroyed meanwhile,
/// stop nothing and are not told.
#[test]
fn an_object_of_the_target_that_is_not_there_any_more_is_no_mark() {
    let report = moved(
        AS_IT_IS,
        |_, answer| {
            if let Some(fields) = fields_of(answer, Operation::Locate) {
                fields.retain(|field| field.tag != Tag::LocatedItems);
                for id in ["nobody", "nobody-2"] {
                    fields.push(Ttlv::new(
                        Tag::UniqueIdentifier,
                        Value::TextString(id.into()),
                    ));
                }
            }
        },
        TransferOptions::only(["aes"]),
    )
    .unwrap();
    assert_eq!(the_object(&report, "aes").outcome, TransferOutcome::Moved);
    let text = report.to_text();
    assert!(!text.contains("nobody"), "{text}");
}
