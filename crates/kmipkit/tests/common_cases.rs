//! The common tests: one for each case of `tests/common/cases.txt`, under the
//! same name in every language (docs/testing.md#the-common-tests).

mod certificates;
#[path = "../examples/common/mod.rs"]
mod examples;
mod fake;
mod servers;

use std::io;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::{env, fs};

use certificates::Certificates;
use fake::Shared;
use fake::moving::Moves;
use kmipkit::client::{Batch, BatchResults, CallOptions, ClientBuilder};
use kmipkit::envelope::{self, Envelope};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Name;
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SecretData};
use kmipkit::protocol::operations::{
    DestroyRequest, DiscoverVersionsRequest, GetRequest, QueryRequest, RegisterRequest,
};
use kmipkit::protocol::{self, Item, message::RequestMessage};
use kmipkit::spec::{CryptographicUsageMask, Operation, QueryFunction, SecretDataType, Tag};
use kmipkit::transfer::{TransferOptions, transfer};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{self, Limits, TagId, Ttlv, Value};
use kmipkit::{Client, Error, ErrorKind, Version};
use std::time::Duration;

/// The fields of each `data` line of the case `name`.
fn rows(name: &str) -> Vec<Vec<&'static str>> {
    let list = include_str!("../../../tests/common/cases.txt");
    let found: Vec<Vec<&str>> = list
        .lines()
        .skip_while(|line| *line != format!("case {name}"))
        .skip(1)
        .take_while(|line| !line.starts_with("case "))
        .filter_map(|line| line.strip_prefix("data "))
        .map(|line| line.split(' ').collect())
        .collect();
    assert!(!found.is_empty(), "no data of {name}");
    found
}

/// The bytes a line has in hexadecimal; `-` is none.
fn hex(text: &str) -> Vec<u8> {
    let text = if text == "-" { "" } else { text };
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// The certificates of the test servers, one that encrypts, and two to move
/// objects from one to the other.
fn test_servers() -> &'static (Certificates, servers::Server, [servers::Server; 2]) {
    static SERVERS: OnceLock<(Certificates, servers::Server, [servers::Server; 2])> =
        OnceLock::new();
    SERVERS.get_or_init(|| {
        let certificates = Certificates::new();
        let server = servers::serve(&certificates, 0);
        server.state.lock().unwrap().authenticates = true;
        let (source, target) = servers::serve_transfer(&certificates, Moves::GetAndRegister);
        (certificates, server, [source, target])
    })
}

fn test_server(certificates: &Certificates, server: &servers::Server) -> ClientBuilder {
    Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
}

/// The server of `KMIP_HOST`, as the examples name it, or one of the tests.
fn server() -> ClientBuilder {
    if env::var_os("KMIP_HOST").is_some() {
        return examples::builder();
    }
    let (certificates, server, _) = test_servers();
    test_server(certificates, server)
}

/// A key that encrypts, and its server, where it is destroyed at the end.
struct Key(String, ClientBuilder);

impl Key {
    fn of(server: ClientBuilder, client: &mut Client) -> Key {
        let created = client
            .create_aes_key(256)
            .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
            .send()
            .unwrap();
        let key = Key(created.unique_identifier.to_string(), server);
        client.activate(&created.unique_identifier).send().unwrap();
        key
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        if let Ok(mut client) = self.1.clone().connect() {
            examples::retire(&mut client, &self.0.as_str().into());
        }
    }
}

/// A folder of its own for the files of a test, removed at its end.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        let folder = env::temp_dir().join(format!("kmipkit-{name}-{}", std::process::id()));
        fs::create_dir(&folder).unwrap();
        Folder(folder)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A client in memory of KMIP 2.1, and the server it speaks to.
fn in_memory() -> (Client, Shared) {
    let shared = Shared::new(&[Version::V2_1]);
    (Client::over(shared.clone(), Version::V2_1), shared)
}

fn received(shared: &Shared) -> Vec<RequestMessage> {
    shared.0.lock().unwrap().received.clone()
}

fn destroy(id: impl Into<Identifier>) -> DestroyRequest {
    DestroyRequest {
        unique_identifier: Some(id.into()),
    }
}

/// What an error says, and what each of its causes does.
fn all_it_says(error: &dyn std::error::Error) -> String {
    let mut said = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        said += &format!(": {error}");
        cause = error.source();
    }
    said
}

// Items, structures and requests.

#[test]
fn common_item_written_and_read() {
    let text = |value: &str| String::from_utf8(hex(value)).unwrap();
    for row in rows("item_written_and_read") {
        let (kind, value, bytes) = (row[0], row[1], hex(row[2]));
        let made = match kind {
            "integer" => Value::Integer(value.parse().unwrap()),
            "long" => Value::LongInteger(value.parse().unwrap()),
            "big" => Value::BigInteger(hex(value)),
            "enumeration" => Value::Enumeration(value.parse().unwrap()),
            "boolean" => Value::Boolean(value == "true"),
            "text" => Value::TextString(text(value)),
            "bytes" => Value::ByteString(hex(value)),
            "date" => Value::DateTime(value.parse().unwrap()),
            "interval" => Value::Interval(value.parse().unwrap()),
            "date-micros" => Value::DateTimeExtended(value.parse().unwrap()),
            "identifier" => Value::Identifier(text(value)),
            "reference" => Value::Reference(text(value)),
            "name-reference" => Value::NameReference(text(value)),
            other => panic!("{other}"),
        };
        let made = Ttlv::new(Tag::Comment, made);
        assert_eq!(ttlv::encode(&made).unwrap(), bytes, "{row:?}");
        let read = ttlv::decode(&bytes).unwrap();
        assert!(read == made, "{row:?}");
        assert_eq!(ttlv::encode(&read).unwrap(), bytes, "{row:?}");
    }
}

#[test]
fn common_item_read_within_limits() {
    for row in rows("item_read_within_limits") {
        let mut limits = Limits::default();
        limits.max_message_size = row[1].parse().unwrap();
        limits.max_depth = row[2].parse().unwrap();
        let said = match ttlv::decode_with(&hex(row[0]), &limits) {
            Ok(_) => "read".to_string(),
            Err(error) => error.to_string(),
        };
        assert!(said.contains(&row[3].replace('_', " ")), "{row:?}: {said}");
    }
}

#[test]
fn common_structure_missing_or_unexpected() {
    for row in rows("structure_missing_or_unexpected") {
        let item = ttlv::decode(&hex(row[0])).unwrap();
        let tag = TagId::new(u32::from_str_radix(row[1], 16).unwrap()).unwrap();
        let said = match Name::decode(&item, Tag::Name, Version::V2_1).unwrap_err() {
            protocol::Error::Missing { tag, .. } => (tag.into(), "missing"),
            protocol::Error::Unexpected { tag, .. } => (tag, "unexpected"),
            other => panic!("{row:?}: {other}"),
        };
        assert_eq!(said, (tag, row[2]), "{row:?}");
    }
}

#[test]
fn common_request_with_an_empty_identifier() {
    let (mut client, shared) = in_memory();
    let mut batch = client.batch();
    batch.add(&destroy("")).unwrap();
    let none = DestroyRequest {
        unique_identifier: None,
    };
    batch.add(&none).unwrap();
    batch.send().unwrap();
    let sent = received(&shared).pop().unwrap();
    let identifiers: Vec<Option<Value>> = sent
        .batch_items
        .iter()
        .map(|item| {
            let mut fields = item.payload.iter();
            let found = fields.find(|field| field.tag == Tag::UniqueIdentifier);
            found.map(|field| field.value.clone())
        })
        .collect();
    assert_eq!(identifiers, [Some(Value::TextString(String::new())), None]);
}

#[test]
fn common_request_with_a_zero_in_a_text() {
    let (mut client, shared) = in_memory();
    client.destroy("a\0b").send().unwrap_err();
    let sent = received(&shared).pop().unwrap();
    assert_eq!(
        sent.batch_items[0].payload[0].value,
        Value::TextString("a\0b".into())
    );
}

#[test]
fn common_secrets_are_not_shown() {
    let credential = Credential::UsernameAndPassword {
        username: "ana".into(),
        password: Some("hunter2".into()),
    };
    let builder = Client::builder("localhost").credential(credential.clone());
    let secret = SecretData::new(
        SecretDataType::Password,
        KeyBlock::opaque(b"hunter2".to_vec()),
    );
    let request = Client::over(Shared::new(&[Version::V2_1]), Version::V2_1)
        .register(ManagedObject::SecretData(secret))
        .into_request();
    let shown: String = builder
        .version(Version::V2_1)
        .pool(1)
        .preview_request::<RegisterRequest>(&request, &CallOptions::default())
        .unwrap();
    let printed = format!(
        "{:?} {credential:?} {request:?}",
        Client::builder("localhost").credential(credential.clone())
    );
    for text in [shown, printed] {
        for secret in ["hunter2", "68756e74657232", "aHVudGVyMg"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }
}

// Functions of the program.

#[test]
fn common_hook_that_throws() {
    let (mut client, shared) = in_memory();
    client.set_request_hook(|_| panic!("the hook panics"));
    let error = client.destroy("a-key").send().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Refused);
    let said = error.to_string();
    assert!(
        said.contains("the request hook failed: the hook panics"),
        "{said}"
    );
    assert!(received(&shared).is_empty());
}

#[test]
fn common_trace_that_throws() {
    let (mut client, _) = in_memory();
    client.set_trace(|_| panic!("the trace panics"));
    client.send(&DiscoverVersionsRequest::default()).unwrap();
}

struct Gone;

impl Transport for Gone {
    fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, transport::Error> {
        Err(io::Error::other("the tunnel is gone").into())
    }
}

#[test]
fn common_transport_that_throws() {
    let error = Client::over(Gone, Version::V2_1)
        .destroy("a-key")
        .send()
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Connection);
    let said = all_it_says(&error);
    assert!(said.contains("the tunnel is gone"), "{said}");
}

#[test]
fn common_nobody_listens() {
    let error = Client::builder("127.0.0.1").port(1).connect().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Connection);
    assert!(error.nothing_was_sent());
}

// Batches.

/// Answers as the server does, with each Operation of *Query* an Integer.
struct IntegerOperations(Shared);

impl Transport for IntegerOperations {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        fn change(item: &mut Ttlv, inside: bool) {
            let payload = item.tag == Tag::ResponsePayload;
            if inside && item.tag == Tag::Operation {
                if let Value::Enumeration(operation) = item.value {
                    item.value = Value::Integer(operation as i32);
                }
            } else if let Value::Structure(items) = &mut item.value {
                items.iter_mut().for_each(|item| change(item, payload));
            }
        }
        let mut answer = ttlv::decode(&self.0.exchange(request)?).unwrap();
        change(&mut answer, false);
        Ok(ttlv::encode(&answer).unwrap())
    }
}

#[test]
fn common_batch_answer_that_cannot_be_read() {
    let transport = IntegerOperations(Shared::new(&[Version::V2_1]));
    let mut client = Client::over(transport, Version::V2_1);
    let mut batch = client.batch();
    let query = batch
        .add(&QueryRequest {
            query_functions: vec![QueryFunction::QueryOperations.into()],
            ..QueryRequest::default()
        })
        .unwrap();
    let versions = batch.add(&DiscoverVersionsRequest::default()).unwrap();
    let results = batch.send().unwrap();
    assert_eq!(
        results.get(&query).unwrap_err().kind(),
        ErrorKind::InvalidResponse
    );
    let payload = results.payload(&query).unwrap();
    assert!(payload.child(Tag::Operation).is_some());
    results.get(&versions).unwrap();
}

#[test]
fn common_batch_with_the_request_as_it_was_added() {
    let (mut client, shared) = in_memory();
    let mut request = destroy("first");
    let mut batch = client.batch();
    batch.add(&request).unwrap();
    request.unique_identifier = Some("second".into());
    batch.add(&request).unwrap();
    batch.send().unwrap();
    let sent = received(&shared).pop().unwrap();
    let named: Vec<&Value> = sent
        .batch_items
        .iter()
        .map(|item| &item.payload[0].value)
        .collect();
    let expected = ["first", "second"].map(|id| Value::TextString(id.into()));
    assert_eq!(named, expected.iter().collect::<Vec<_>>());
}

#[test]
fn common_batch_with_the_receipt_of_another() {
    let (mut client, _) = in_memory();
    let mut batch = client.batch();
    let receipt = batch.add(&DiscoverVersionsRequest::default()).unwrap();
    batch.send().unwrap();
    let mut batch = client.batch();
    batch.add(&DiscoverVersionsRequest::default()).unwrap();
    assert!(batch.send().unwrap().get(&receipt).is_err());
}

/// `Batch::send` takes the batch: a second time does not compile.
#[test]
fn common_batch_is_sent_once() {
    let _: fn(Batch<'static>) -> Result<BatchResults, Error> = Batch::<'static, Client>::send;
}

#[test]
fn common_batch_that_is_empty() {
    let (mut client, shared) = in_memory();
    client.batch().send().unwrap_err();
    assert!(received(&shared).is_empty());
}

// Pools.

#[test]
fn common_pool_checks_without_a_connection() {
    let pool = Client::builder("127.0.0.1")
        .port(1)
        .version(Version::V2_1)
        .pool(1);
    let get = GetRequest {
        unique_identifier: Some("a-key".into()),
        ..GetRequest::default()
    };
    let options = CallOptions::default();
    pool.validate_request(&get, &options).unwrap();
    let shown = pool.preview_request(&get, &options).unwrap();
    assert!(shown.contains("a-key"), "{shown}");
    assert_eq!((pool.in_use(), pool.idle()), (0, 0));
}

#[cfg(feature = "tokio")]
mod asynchronous {
    use super::*;

    struct NeverAsked;

    impl kmipkit::aio::AsyncTransport for NeverAsked {
        fn exchange_keeping_text<'a>(&'a mut self, _: &'a [u8]) -> kmipkit::aio::Exchange<'a> {
            panic!("it was asked")
        }
    }

    #[test]
    fn common_async_pool_says_its_version() {
        let pool = kmipkit::aio::Pool::over(NeverAsked, Version::V2_0);
        assert_eq!(pool.version(), Version::V2_0);
    }
}

// Envelope encryption, and what is made with it.

#[test]
fn common_envelope_vectors() {
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/envelope/vectors");
    let folder = std::path::Path::new(folder);
    let list = fs::read_to_string(folder.join("vectors.txt")).unwrap();
    let (mut valid, mut invalid) = (0, 0);
    for line in list.lines().filter(|line| !line.starts_with('#')) {
        let words: Vec<&str> = line.split(' ').collect();
        let info = envelope::info(&fs::read(folder.join(words[1])).unwrap());
        if words[0] == "invalid" {
            assert_eq!(info.unwrap_err().kind(), ErrorKind::Integrity, "{line}");
            invalid += 1;
            continue;
        }
        let info = info.unwrap();
        assert_eq!(info.key, "vector-kms-key", "{line}");
        assert_eq!(info.segment_size.to_string(), words[2], "{line}");
        assert_eq!(info.plaintext_size as usize, hex(words[6]).len(), "{line}");
        valid += 1;
    }
    assert!(valid >= 8 && invalid >= 11, "{valid} {invalid}");
}

#[test]
fn common_envelope_time_under_a_millisecond() {
    let (mut client, shared) = in_memory();
    shared.0.lock().unwrap().authenticates = true;
    let created = client
        .create_aes_key(256)
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .send()
        .unwrap();
    let key = created.unique_identifier;
    client.activate(&key).send().unwrap();
    let envelope = Envelope::new(key.to_string()).reuse_data_key(200, Duration::from_micros(900));
    for _ in 0..200 {
        envelope.seal(&mut client, b"", b"").unwrap();
    }
    let encrypts = received(&shared)
        .iter()
        .filter(|message| message.batch_items[0].operation == Operation::Encrypt)
        .count();
    assert!((1..200).contains(&encrypts), "{encrypts}");
}

#[test]
fn common_envelope_limits() {
    let limits: Vec<Vec<String>> = [
        ("segment_size", u64::from(envelope::SEGMENT_SIZE)),
        ("min_segment_size", u64::from(envelope::MIN_SEGMENT_SIZE)),
        ("max_segment_size", u64::from(envelope::MAX_SEGMENT_SIZE)),
        ("reuse_bytes", envelope::REUSE_BYTES),
        ("max_reuse_messages", envelope::MAX_REUSE_MESSAGES),
        ("max_reuse_bytes", envelope::MAX_REUSE_BYTES),
    ]
    .map(|(name, value)| vec![name.to_string(), value.to_string()])
    .to_vec();
    assert_eq!(limits, rows("envelope_limits"));
    assert_eq!(Envelope::new("a-key").key(), "a-key");
}

#[test]
fn common_transfer_of_a_key() {
    let [from, to] = if env::var_os("KMIP_HOST").is_some() {
        [server(), server()]
    } else {
        let (certificates, _, two) = test_servers();
        [&two[0], &two[1]].map(|server| test_server(certificates, server))
    };
    let mut source = from.clone().connect().unwrap();
    let mut target = to.clone().connect().unwrap();
    let key = Key::of(from, &mut source);
    let folder = Folder::new("transfer");
    let options = TransferOptions::new()
        .only([key.0.as_str()])
        .allow_clear_material(true)
        .register_only(true);
    let journal = folder.file("journal");
    let report = transfer(&mut source, &mut target, "here", &journal, &options).unwrap();
    assert!(
        report.is_complete() && report.objects.len() == 1,
        "{}",
        report.to_text()
    );
    let moved = Key(report.objects[0].target_id.clone().unwrap(), to);
    let bytes = |client: &mut Client, id: &str| {
        let object = client.get(id).send().unwrap().object;
        object.key_bytes().unwrap().to_vec()
    };
    assert_eq!(bytes(&mut source, &key.0), bytes(&mut target, &moved.0));
}
