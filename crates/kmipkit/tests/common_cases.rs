//! The common tests: one for each case of `tests/common/cases.txt`, under the
//! same name in every language (docs/testing.md#the-common-tests).

mod certificates;
#[path = "../examples/common/mod.rs"]
mod examples;
mod fake;
mod servers;

use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;
use std::{env, fs};

use certificates::Certificates;
use fake::Shared;
use fake::moving::Moves;
use kmipkit::blind_index::BlindIndex;
use kmipkit::client::{Batch, BatchResults, CallOptions, ClientBuilder, Verdict};
use kmipkit::envelope::{self, Envelope};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Name;
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SecretData};
use kmipkit::protocol::operations::{
    CreateRequest, DestroyRequest, DiscoverVersionsRequest, GetRequest, QueryRequest,
    RegisterRequest,
};
use kmipkit::protocol::{self, Item, message::RequestMessage};
use kmipkit::spec::{
    BatchErrorContinuationOption, CryptographicUsageMask, Operation, QueryFunction, SecretDataType,
    Tag,
};
use kmipkit::transfer::{TransferOptions, transfer};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{self, Limits, TagId, Ttlv, Value};
use kmipkit::{Client, Error, ErrorKind, Version};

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
    fn new(client: &mut Client) -> Key {
        Key::of(server(), client)
    }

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

fn data(size: usize) -> Vec<u8> {
    (0..size).map(|byte| byte as u8).collect()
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
fn common_hook_refuses() {
    let mut client = server().connect().unwrap();
    let id = client.create_aes_key(256).send().unwrap().unique_identifier;
    client.set_request_hook(|message| {
        let destroys =
            |item: &protocol::message::RequestBatchItem| item.operation == Operation::Destroy;
        if message.batch_items.iter().any(destroys) {
            Verdict::Refuse("not on a friday".into())
        } else {
            Verdict::Send
        }
    });
    let refused = client.destroy(&id).send().unwrap_err();
    client.clear_request_hook();
    client.destroy(&id).send().unwrap();
    assert_eq!(refused.kind(), ErrorKind::Refused);
    assert!(refused.to_string().contains("not on a friday"), "{refused}");
    assert!(refused.nothing_was_sent());
}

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

#[test]
fn common_error_of_the_server() {
    let mut client = server().connect().unwrap();
    let error = client.get("kmipkit-no-such-object").send().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Server);
    assert!(!error.nothing_was_sent());
    let Error::Server {
        status,
        reason,
        message,
        ..
    } = &error
    else {
        panic!("{error:?}")
    };
    assert_eq!(*status, kmipkit::spec::ResultStatus::OperationFailed);
    assert!(reason.is_some() && message.as_ref().is_some_and(|message| !message.is_empty()));
}

// Batches.

#[test]
fn common_batch_each_request_has_its_answer() {
    let mut client = server().connect().unwrap();
    let (long, short): (CreateRequest, CreateRequest) = (
        client.create_aes_key(256).into_request(),
        client.create_aes_key(128).into_request(),
    );
    let mut batch = client
        .batch()
        .on_error(BatchErrorContinuationOption::Continue);
    let first = batch.add(&long).unwrap();
    let none = batch
        .add(&GetRequest {
            unique_identifier: Some("kmipkit-no-such-object".into()),
            ..GetRequest::default()
        })
        .unwrap();
    let last = batch.add(&short).unwrap();
    let results = batch.send().unwrap();
    let made = [
        results.get(&first).unwrap().unique_identifier,
        results.get(&last).unwrap().unique_identifier,
    ];
    assert_eq!(results.get(&none).unwrap_err().kind(), ErrorKind::Server);
    assert_ne!(made[0], made[1]);
    let lengths = made.map(|id| {
        let object = client.get(&id).send().unwrap().object;
        client.destroy(&id).send().unwrap();
        object.key_block().unwrap().cryptographic_length
    });
    assert_eq!(lengths, [Some(256), Some(128)]);
}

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

#[test]
fn common_pool_shared_by_threads() {
    let pool = server().pool(2);
    let works = || {
        let mut made = Vec::new();
        for _ in 0..3 {
            let mut client = pool.get().unwrap();
            let id = client.create_aes_key(256).send().unwrap().unique_identifier;
            let found = client.get(&id).send().unwrap().unique_identifier;
            client.destroy(&id).send().unwrap();
            assert_eq!(found, id);
            made.push(id.to_string());
        }
        made
    };
    let made: HashSet<String> = thread::scope(|scope| {
        let threads: Vec<_> = (0..8).map(|_| scope.spawn(works)).collect();
        let made = threads.into_iter().map(|thread| thread.join().unwrap());
        made.flatten().collect()
    });
    assert_eq!(made.len(), 24);
    assert_eq!(pool.in_use(), 0);
    assert!(pool.idle() <= 2);
}

#[cfg(feature = "tokio")]
mod asynchronous {
    use super::*;

    /// Waits for the pool to have nothing in use: a connection that was
    /// abandoned is closed by a task of its own.
    async fn at_rest(pool: &kmipkit::aio::Pool) {
        for _ in 0..500 {
            if pool.in_use() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{} connections in use", pool.in_use());
    }

    #[tokio::test]
    async fn common_async_pool_with_many_at_once() {
        async fn all<T: Send + 'static>(
            calls: Vec<impl Future<Output = Result<T, Error>> + Send + 'static>,
        ) -> Vec<T> {
            let tasks: Vec<_> = calls.into_iter().map(tokio::spawn).collect();
            let mut answers = Vec::new();
            for task in tasks {
                answers.push(task.await.unwrap().unwrap());
            }
            answers
        }
        let pool = server().pool_async(2);
        let made = all((0..8)
            .map(|_| {
                let pool = pool.clone();
                async move { pool.get().await?.create_aes_key(256).send().await }
            })
            .collect())
        .await;
        let ids: Vec<Identifier> = made
            .into_iter()
            .map(|made| made.unique_identifier)
            .collect();
        let found = all(ids
            .iter()
            .map(|id| {
                let (pool, id) = (pool.clone(), id.clone());
                async move { pool.get().await?.get(id).send().await }
            })
            .collect())
        .await;
        all(ids
            .iter()
            .map(|id| {
                let (pool, id) = (pool.clone(), id.clone());
                async move { pool.get().await?.destroy(id).send().await }
            })
            .collect())
        .await;
        let found: Vec<Identifier> = found.into_iter().map(|got| got.unique_identifier).collect();
        assert_eq!(found, ids);
        let other: HashSet<String> = ids.iter().map(ToString::to_string).collect();
        assert_eq!(other.len(), 8);
        at_rest(&pool).await;
        assert!(pool.idle() <= 2);
    }

    #[tokio::test]
    async fn common_async_pool_after_a_cancel() {
        let pool = server().pool_async(1);
        let ask = |pool: kmipkit::aio::Pool| async move {
            pool.get()
                .await?
                .send(&DiscoverVersionsRequest::default())
                .await
        };
        let tasks: Vec<_> = (0..6).map(|_| tokio::spawn(ask(pool.clone()))).collect();
        for task in tasks.iter().step_by(2) {
            task.abort();
        }
        for (index, task) in tasks.into_iter().enumerate() {
            match task.await {
                Ok(answer) => drop(answer.unwrap()),
                Err(error) => assert!(error.is_cancelled() && index % 2 == 0, "{error}"),
            }
        }
        ask(pool.clone()).await.unwrap();
        at_rest(&pool).await;
    }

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

/// Gives at most `most` bytes in each read.
struct Pieces<'a> {
    left: &'a [u8],
    most: usize,
}

impl Read for Pieces<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let most = self.most.min(buffer.len());
        self.left.read(&mut buffer[..most])
    }
}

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
fn common_envelope_streams_in_pieces() {
    let mut client = server().connect().unwrap();
    let key = Key::new(&mut client);
    for row in rows("envelope_streams_in_pieces") {
        let [segment, size, most] = [0, 1, 2].map(|field| row[field].parse::<usize>().unwrap());
        let mut context = hex(row[3]);
        let envelope = Envelope::new(&key.0).segment_size(segment as u32);
        let (plain, mut sealed, mut opened) = (data(size), Vec::new(), Vec::new());
        let left = &plain[..];
        let source = &mut Pieces { left, most };
        envelope
            .seal_stream(&mut client, source, &mut sealed, &context)
            .unwrap();
        let left = &sealed[..];
        let source = &mut Pieces { left, most };
        envelope
            .open_stream(&mut client, source, &mut opened, &context)
            .unwrap();
        assert!(opened == plain, "{row:?}");
        let info = envelope::info(&sealed).unwrap();
        assert_eq!(
            (info.segment_size as usize, info.plaintext_size as usize),
            (segment, size)
        );
        context.push(0);
        let error = envelope.open(&mut client, &sealed, &context).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Integrity, "{row:?}: {error}");
    }
}

/// Takes at most 1000 bytes of what it is given.
#[derive(Default)]
struct Parts(Vec<u8>);

impl Write for Parts {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let taken = buffer.len().min(1000);
        self.0.extend_from_slice(&buffer[..taken]);
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn common_envelope_written_in_parts() {
    let mut client = server().connect().unwrap();
    let key = Key::new(&mut client);
    let envelope = Envelope::new(&key.0);
    let plain = data(100_000);
    let (mut sealed, mut opened) = (Parts::default(), Parts::default());
    envelope
        .seal_stream(&mut client, &mut &plain[..], &mut sealed, b"")
        .unwrap();
    envelope
        .open_stream(&mut client, &mut &sealed.0[..], &mut opened, b"")
        .unwrap();
    assert!(opened.0 == plain);
}

/// Takes, or gives, 1000 bytes and then fails.
struct Fails(usize, &'static str);

impl Write for Fails {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.next(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Fails {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.next(buffer.len())
    }
}

impl Fails {
    fn next(&mut self, wanted: usize) -> io::Result<usize> {
        if self.0 == 0 {
            return Err(io::Error::other(self.1));
        }
        let taken = wanted.min(self.0);
        self.0 -= taken;
        Ok(taken)
    }
}

#[test]
fn common_envelope_writer_that_fails() {
    let mut client = server().connect().unwrap();
    let key = Key::new(&mut client);
    let target = &mut Fails(1000, "the disk is full");
    let error = Envelope::new(&key.0)
        .seal_stream(&mut client, &mut &data(100_000)[..], target, b"")
        .unwrap_err();
    let said = all_it_says(&error);
    assert!(said.contains("the disk is full"), "{said}");
}

#[test]
fn common_envelope_reader_that_fails() {
    let mut client = server().connect().unwrap();
    let key = Key::new(&mut client);
    let source = &mut Fails(1000, "the line was cut");
    let error = Envelope::new(&key.0)
        .seal_stream(&mut client, source, &mut Vec::new(), b"")
        .unwrap_err();
    let said = all_it_says(&error);
    assert!(said.contains("the line was cut"), "{said}");
}

#[test]
fn common_envelope_of_a_large_file() {
    let mut client = server().connect().unwrap();
    let key = Key::new(&mut client);
    let envelope = Envelope::new(&key.0);
    let folder = Folder::new("large-file");
    let [plain, sealed, opened, none] =
        ["plain", "sealed", "opened", "none"].map(|name| folder.file(name));
    fs::write(&plain, data((5 << 20) + 1)).unwrap();
    envelope
        .seal_file(&mut client, &plain, &sealed, b"a file")
        .unwrap();
    envelope
        .open_file(&mut client, &sealed, &opened, b"a file")
        .unwrap();
    assert!(fs::read(&plain).unwrap() == fs::read(&opened).unwrap());
    let error = envelope
        .open_file(&mut client, &sealed, &none, b"another")
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Integrity);
    assert!(!none.exists());
}

#[test]
fn common_envelope_same_file_twice() {
    let mut client = server().connect().unwrap();
    let (old, new) = (Key::new(&mut client), Key::new(&mut client));
    let folder = Folder::new("same-file-twice");
    let [plain, sealed, broken] = ["plain", "sealed", "broken"].map(|name| folder.file(name));
    fs::write(&plain, "some data").unwrap();
    fs::write(&broken, "no sealed data").unwrap();
    Envelope::new(&old.0)
        .seal_file(&mut client, &plain, &sealed, b"")
        .unwrap();
    let report = Envelope::new(&new.0)
        .accept(&old.0)
        .rewrap_files(&mut client, [&sealed, &broken, &sealed, &broken]);
    assert_eq!(
        (report.rewrapped, report.already, report.failed.len()),
        (1, 0, 1)
    );
}

struct Clears<'a>(&'a Envelope, Vec<u8>);

impl Write for Clears<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.clear_data_keys();
        self.1.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn common_envelope_cleared_from_a_stream() {
    let mut client = server().connect().unwrap();
    let key = Key::new(&mut client);
    let envelope = Envelope::new(&key.0).reuse_data_key(10, Duration::from_secs(60));
    let plain = data(1000);
    let mut target = Clears(&envelope, Vec::new());
    envelope
        .seal_stream(&mut client, &mut &plain[..], &mut target, b"")
        .unwrap();
    let opened = envelope.open(&mut client, &target.1, b"").unwrap();
    assert!(opened[..] == plain);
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
fn common_blind_index_with_a_new_key() {
    let mut client = server().connect().unwrap();
    let key = Key::new(&mut client);
    let envelope = Envelope::new(&key.0);
    let sealed = BlindIndex::new_key(&envelope, &mut client).unwrap();
    let mut open = || BlindIndex::open(&envelope, &mut client, &sealed, b"table.column").unwrap();
    let (one, again) = (open(), open());
    let fingerprint = one.fingerprint(&[0x61, 0, 0xff]).unwrap();
    assert_eq!(fingerprint.len(), 64);
    assert_eq!(again.fingerprint(&[0x61, 0, 0xff]).unwrap(), fingerprint);
    assert_ne!(one.fingerprint(&[0x61]).unwrap(), fingerprint);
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
