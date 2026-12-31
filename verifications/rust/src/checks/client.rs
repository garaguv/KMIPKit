//! What the library does between the program and the server, against a real
//! one: pools, cancelling, batches, what is sent again, hooks, the log and the
//! errors (docs/decisions/0082, suite `client`). Nothing here is of KMIP: a
//! failure is of the library, or says what a program meets with this server.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use kmipkit::client::{CallOptions, Event, Verdict};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, RevocationReason};
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SecretData};
use kmipkit::protocol::operations::{
    CreateRequest, DiscoverVersionsRequest, GetRequest, KeyPurpose, NotifyRequest, Payload,
    PutRequest,
};
use kmipkit::s2c::{self, Handler, Refusal};
use kmipkit::spec::{
    BatchErrorContinuationOption, CryptographicAlgorithm, CryptographicUsageMask, ObjectType,
    Operation, ResultStatus, RevocationReasonCode, SecretDataType, State, Tag,
};
use kmipkit::transport::listener::{Listener, ListenerConfig, is_accept_timeout};
use kmipkit::ttlv;
use kmipkit::{Error, ErrorKind, aio};

use crate::harness::{Area, Checked, Fail, Outcome, Reach, Session, ensure};
use crate::kit::{self, cipher_usage};
use crate::options::{self, option};

pub fn run(s: &mut Session) {
    pools(s);
    asynchronous(s);
    batches(s);
    lost_connections(s);
    hooks(s);
    errors(s);
    calls(s);
    listener(s);
    profile(s);
}

/// What making a key, reading it and destroying it needs.
const KEYS: &[&str] = &["Create", "Get", "Destroy"];

/// An object no server has.
const NO_SUCH: &str = "kmipkit-no-such-object";

/// How many threads, or calls at once.
fn concurrency() -> usize {
    options::number("concurrency", 8) as usize
}

fn failed(step: &str) -> impl Fn(Error) -> Fail {
    let step = step.to_string();
    move |error| Session::fail(&step, error)
}

// --- Pools ---------------------------------------------------------------------

fn pools(s: &mut Session) {
    // The common case pool_shared_by_threads.
    // [client-pool/shared-by-threads]
    // More threads than connections take turns: each makes, reads and destroys its keys, and at the
    // end no connection is in use.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(
        Area::Pool,
        "Pool: shared by threads",
        "--concurrency threads over 2 connections, 3 keys each",
        "Create; Get; Destroy (each thread, 3 times)",
        KEYS,
        |s| {
            let pool = s.builder().pool(2).map_err(failed("make the pool"))?;
            let threads = concurrency();
            // Destroyed by its thread, and by the check if that failed.
            let made = Mutex::new(Vec::new());
            let work = || -> Result<(), Error> {
                for _ in 0..3 {
                    let mut client = pool.acquire()?;
                    let id = client
                        .create_aes_key(256, KeyPurpose::Encrypt)
                        .unwrap()
                        .send()?
                        .unique_identifier;
                    made.lock().expect("no thread panics").push(id.clone());
                    // The client compares: an answer of another thread is an
                    // error.
                    client.get(&id).send()?;
                    client.destroy(&id).send()?;
                }
                Ok(())
            };
            let ended: Vec<Result<(), Error>> = thread::scope(|scope| {
                let threads: Vec<_> = (0..threads).map(|_| scope.spawn(work)).collect();
                let ended = threads.into_iter();
                ended.map(|t| t.join().expect("no thread panics")).collect()
            });
            let made = made.into_inner().expect("no thread panics");
            made.iter().for_each(|id| s.track(id));
            for ended in ended {
                ended.map_err(failed("a thread of the pool"))?;
            }
            all_other(&made, threads * 3)?;
            ensure(pool.in_use() == 0 && pool.idle() <= 2, || {
                format!(
                    "{} connections in use and {} idle",
                    pool.in_use(),
                    pool.idle()
                )
            })
        },
    );
    // The common case pool_closed_with_a_client_lent.
    // [client-pool/closed-with-a-client-lent]
    // A pool that is closed while a client of it is lent refuses to lend another, and that client
    // cannot send either.
    // No message here: nothing may be sent.
    s.check(
        Area::Pool,
        "Pool: closed with a client lent",
        "a pool of 2 connections",
        "Discover Versions, which must not be sent",
        |s| {
            let pool = s.builder().pool(2).map_err(failed("make the pool"))?;
            let mut client = pool.acquire().map_err(failed("connect"))?;
            pool.close_now();
            let sent = client.discover_versions().send();
            closed("a request of the client that was lent", sent)?;
            closed("asking the pool for another", pool.acquire())
        },
    );
}

fn closed<T>(what: &str, result: Result<T, Error>) -> Checked {
    match result {
        Err(Error::PoolClosed) => Ok(()),
        Err(error) => Err(Fail::wrong(format!(
            "{what} says \"{error}\", and not that the pool is closed"
        ))),
        Ok(_) => Err(Fail::wrong(format!("{what} works with the pool closed"))),
    }
}

fn all_other(ids: &[Identifier], expected: usize) -> Checked {
    let other: HashSet<String> = ids.iter().map(ToString::to_string).collect();
    ensure(other.len() == expected, || {
        format!("{} other keys, not {expected}", other.len())
    })
}

// --- The asynchronous pool -------------------------------------------------------

/// Runs `work` on a runtime of its own.
pub(super) fn wait_for<T>(work: impl Future<Output = Checked<T>>) -> Checked<T> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|error| Fail::wrong(format!("the runtime of this program: {error}")))?;
    runtime.block_on(work)
}

/// Starts every call at once, and waits for all.
async fn all<T: Send + 'static>(
    step: &str,
    calls: impl Iterator<Item = impl Future<Output = Result<T, Error>> + Send + 'static>,
) -> Vec<Checked<T>> {
    let tasks: Vec<_> = calls.map(tokio::spawn).collect();
    let mut answers = Vec::new();
    for task in tasks {
        let answer = task.await.expect("no task panics");
        answers.push(answer.map_err(failed(step)));
    }
    answers
}

/// Waits for the pool to have nothing in use: a connection that was abandoned
/// is closed by a task of its own.
async fn at_rest(pool: &aio::Pool) -> Checked {
    for _ in 0..3000 {
        if pool.in_use() == 0 {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err(Fail::wrong(format!(
        "{} connections in use, 30 seconds later",
        pool.in_use()
    )))
}

fn asynchronous(s: &mut Session) {
    // The common case async_pool_with_many_at_once.
    // [client-async/many-calls-at-once]
    // Many calls at once over two connections: each has the answer to its own request.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(
        Area::Async,
        "Asynchronous pool: many calls at once",
        "--concurrency calls over 2 connections",
        "Create (all at once); Get (all at once); Destroy (all at once)",
        KEYS,
        |s| {
            let builder = s.builder();
            let mut made = Vec::new();
            let done = wait_for(async {
                let pool = builder.pool_async(2).await.map_err(failed("connect"))?;
                let creates = (0..concurrency()).map(|_| {
                    let pool = pool.clone();
                    async move {
                        pool.acquire()
                            .await?
                            .create_aes_key(256, KeyPurpose::Encrypt)
                            .unwrap()
                            .send()
                            .await
                    }
                });
                let answers = all("Create", creates).await;
                // Every one that was made, before the first failure ends it.
                let ids = answers.iter().flatten();
                made.extend(ids.map(|created| created.unique_identifier.clone()));
                answers.into_iter().collect::<Checked<Vec<_>>>()?;
                let gets = made.iter().map(|id| {
                    let (pool, id) = (pool.clone(), id.clone());
                    async move { pool.acquire().await?.get(id).send().await }
                });
                let found: Checked<Vec<_>> = all("Get", gets).await.into_iter().collect();
                let found = found?.into_iter().map(|got| got.unique_identifier);
                ensure(found.eq(made.iter().cloned()), || {
                    "a Get has the key that another asked for".into()
                })?;
                let destroys = made.iter().map(|id| {
                    let (pool, id) = (pool.clone(), id.clone());
                    async move { pool.acquire().await?.destroy(id).send().await }
                });
                let gone: Checked<Vec<_>> = all("Destroy", destroys).await.into_iter().collect();
                gone?;
                at_rest(&pool).await?;
                ensure(pool.idle() <= 2, || {
                    format!("{} idle connections", pool.idle())
                })
            });
            made.iter().for_each(|id| s.track(id));
            done?;
            all_other(&made, concurrency())
        },
    );
    // [client-async/one-client-kept-for-several-calls]
    // A client that is kept makes several calls in order, and its connection goes back to the pool.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(
        Area::Async,
        "Asynchronous pool: one client kept for several calls",
        "a key made, read and destroyed",
        "Create; Get; Destroy",
        KEYS,
        |s| {
            let builder = s.builder();
            let mut made = None;
            let done = wait_for(async {
                let pool = builder.pool_async(2).await.map_err(failed("connect"))?;
                let mut client = pool.acquire().await.map_err(failed("connect"))?;
                let created = client
                    .create_aes_key(256, KeyPurpose::Encrypt)
                    .unwrap()
                    .send()
                    .await;
                let id = created.map_err(failed("Create"))?.unique_identifier;
                made = Some(id.clone());
                client.get(&id).send().await.map_err(failed("Get"))?;
                ensure((pool.in_use(), pool.idle()) == (1, 0), || {
                    format!(
                        "{} connections in use and {} idle",
                        pool.in_use(),
                        pool.idle()
                    )
                })?;
                client
                    .destroy(&id)
                    .send()
                    .await
                    .map_err(failed("Destroy"))?;
                drop(client);
                at_rest(&pool).await
            });
            made.iter().for_each(|id| s.track(id));
            done
        },
    );
    // The common case async_pool_after_a_cancel. It only reads: what is
    // cancelled may have been done.
    // [client-cancel/the-pool-goes-on-after-it]
    // Of six requests at once, three are cancelled: the others have their answers, and the pool
    // still works.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DiscoverVersions"/>
    //   <RequestPayload/>
    s.check(
        Area::Cancel,
        "Cancel: the pool goes on after it",
        "3 of 6 requests over 1 connection",
        "Discover Versions (6 at once, 3 of them cancelled); Discover Versions",
        |s| {
            let builder = s.builder();
            let ask = |pool: aio::Pool| async move {
                let request = DiscoverVersionsRequest::default();
                pool.acquire().await?.send(&request).await
            };
            wait_for(async {
                let pool = builder.pool_async(1).await.map_err(failed("connect"))?;
                let tasks: Vec<_> = (0..6).map(|_| tokio::spawn(ask(pool.clone()))).collect();
                for task in tasks.iter().step_by(2) {
                    task.abort();
                }
                for (index, task) in tasks.into_iter().enumerate() {
                    match task.await {
                        // One that was cancelled may have ended before.
                        Ok(answer) => drop(answer.map_err(failed("Discover Versions"))?),
                        Err(error) => ensure(error.is_cancelled() && index % 2 == 0, || {
                            format!("a request that nobody cancelled ended so: {error}")
                        })?,
                    }
                }
                let after = ask(pool.clone()).await;
                after.map_err(failed("Discover Versions after the cancelled ones"))?;
                at_rest(&pool).await
            })
        },
    );
}

// --- Batches -----------------------------------------------------------------------

fn batches(s: &mut Session) {
    // The common case batch_each_request_has_its_answer.
    // [client-batches/each-request-has-its-answer]
    // Three requests in one message: the second one fails, and its error is that of the server,
    // while the first and the third have their keys.
    // KMIP: Request Batch Item (8.3 in 2.0 and 2.1, 8.1.3 in 3.0); Batch Error Continuation Option
    // (9.6 in 2.0 and 2.1, 9.5 in 3.0).
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchErrorContinuationOption type="Enumeration" value="Continue"/>
    //       <BatchCount type="Integer" value="3"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Get"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    //       <RequestPayload>
    //         <UniqueIdentifier type="TextString" value="kmipkit-no-such-object"/>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="128"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check_if(
        Area::Batches,
        "Batch: each request has its answer",
        "two keys of other lengths and, between them, an object that is not there",
        "Create (AES-256), Get and Create (AES-128) in a message (Batch Error Continuation Option: Continue); Get (each key)",
        KEYS,
        |s| {
            let client = s.client()?;
            let long: CreateRequest = client.create_aes_key(256, KeyPurpose::Encrypt).unwrap().into_request();
            let short: CreateRequest = client.create_aes_key(128, KeyPurpose::Encrypt).unwrap().into_request();
            let missing = GetRequest {
                unique_identifier: Some(NO_SUCH.into()),
                ..GetRequest::default()
            };
            let mut batch = client.batch().on_error(BatchErrorContinuationOption::Continue);
            let add = failed("write the batch");
            let first = batch.add(&long).map_err(&add)?;
            let none = batch.add(&missing).map_err(&add)?;
            let last = batch.add(&short).map_err(&add)?;
            let sent = batch.send();
            let results = s.keep(sent).map_err(failed("send the batch"))?;
            let made = [results.get(&first), results.get(&last)].map(|made| {
                made.map(|made| {
                    s.track(&made.unique_identifier);
                    made.unique_identifier
                })
            });
            match results.get(&none) {
                Err(error) if error.kind() == ErrorKind::Server => {}
                Err(error) => return Err(Session::fail("the Get between them", error)),
                Ok(_) => return Err(Fail::wrong("a Get of what is not there has an object")),
            }
            for (made, bits) in made.into_iter().zip([256, 128]) {
                let id = made.map_err(failed("Create in the batch"))?;
                let bytes = kit::get_bytes(s, &id)?;
                ensure(bytes.len() * 8 == bits, || {
                    format!("the key of {bits} bits has {}", bytes.len() * 8)
                })?;
            }
            Ok(())
        },
    );
}

// --- Connections that are lost -------------------------------------------------------

/// What a [`Relay`] does with the next bytes.
const PASS: u8 = 0;
/// Closes the connection when the client sends, and the server gets nothing.
const CUT_REQUEST: u8 = 1;
/// Closes it when the server answers, and the client gets nothing.
const CUT_ANSWER: u8 = 2;

/// A relay of this program, on its own machine, between the client and the
/// server: it passes the bytes as they are, and closes the connection when a
/// check says. No server is asked to misbehave, and a *Create* is cut before the
/// server has it, so that no key is left that nobody knows of.
struct Relay {
    port: u16,
    next: Arc<AtomicU8>,
    /// How many connections it has had.
    connections: Arc<AtomicUsize>,
    open: Arc<Mutex<Vec<TcpStream>>>,
    over: Arc<AtomicBool>,
}

impl Relay {
    fn new(to: (String, u16)) -> std::io::Result<Relay> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let relay = Relay {
            port: listener.local_addr()?.port(),
            next: Arc::default(),
            connections: Arc::default(),
            open: Arc::default(),
            over: Arc::default(),
        };
        let next = Arc::clone(&relay.next);
        let connections = Arc::clone(&relay.connections);
        let (open, over) = (Arc::clone(&relay.open), Arc::clone(&relay.over));
        thread::spawn(move || {
            for client in listener.incoming() {
                if over.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(client) = client else { continue };
                let Ok(server) = TcpStream::connect(&to) else {
                    continue;
                };
                connections.fetch_add(1, Ordering::SeqCst);
                let ends = [&client, &server].map(TcpStream::try_clone);
                let [Ok(from_client), Ok(from_server)] = ends else {
                    continue;
                };
                let kept = [&client, &server].map(TcpStream::try_clone);
                open.lock()
                    .expect("no thread panics")
                    .extend(kept.into_iter().flatten());
                for (from, to, cut) in [
                    (from_client, server, CUT_REQUEST),
                    (from_server, client, CUT_ANSWER),
                ] {
                    let next = Arc::clone(&next);
                    thread::spawn(move || pass(from, to, &next, cut));
                }
            }
        });
        Ok(relay)
    }

    /// Closes every connection it has now.
    fn close_all(&self) {
        for end in self.open.lock().expect("no thread panics").drain(..) {
            let _ = end.shutdown(Shutdown::Both);
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.over.store(true, Ordering::SeqCst);
        // For the thread that waits for a connection to see it.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        self.close_all();
    }
}

/// Passes bytes from one end to the other, until it is told to cut.
fn pass(mut from: TcpStream, mut to: TcpStream, next: &AtomicU8, cut: u8) {
    let mut bytes = [0; 1 << 14];
    while let Ok(read @ 1..) = from.read(&mut bytes) {
        let told = next.compare_exchange(cut, PASS, Ordering::SeqCst, Ordering::SeqCst);
        if told.is_ok() || to.write_all(&bytes[..read]).is_err() {
            break;
        }
    }
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
}

fn lost_connections(s: &mut Session) {
    /// A connection for each request has none to lose between two.
    fn kept() -> Checked {
        match option("connection").as_deref() {
            Some("per-request") => Err(Fail(Outcome::NotRun(
                "needs --connection persistent".into(),
            ))),
            _ => Ok(()),
        }
    }
    /// A client through a relay, and a key made with it.
    fn through(s: &mut Session) -> Checked<(Relay, Identifier)> {
        kept()?;
        let host = option("host").expect("checked");
        let relay = Relay::new((host, s.config.transport.port()))
            .map_err(|error| Fail::wrong(format!("the relay of this program: {error}")))?;
        s.reach(Reach {
            address: Some("127.0.0.1".into()),
            port: Some(relay.port),
            ..Reach::default()
        });
        let id = kit::create_aes(s, 256, cipher_usage())?;
        kit::get(s, &id)?;
        if relay.connections.load(Ordering::SeqCst) != 1 {
            let why = "the server closes the connection after each answer";
            return Err(Fail(Outcome::NotRun(why.into())));
        }
        Ok((relay, id))
    }
    // [client-retry/a-connection-that-was-closed-is-opened]
    // The other end closes the connection between two requests. The library opens another by
    // itself, and the second is answered.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check_if(
        Area::Retry,
        "Retry: a connection that was closed is opened again",
        "closed by the other end between two requests",
        "Create; Get, over a new connection",
        KEYS,
        |s| {
            let (relay, id) = through(s)?;
            relay.close_all();
            kit::get(s, &id)?;
            connections(&relay, 2)
        },
    );
    // [client-retry/a-get-whose-answer-was-lost-is-sent]
    // The answer to a Get is lost. The library sends it again, because reading twice changes
    // nothing.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check_if(
        Area::Retry,
        "Retry: a Get whose answer was lost is sent again",
        "closed once the server has answered",
        "Create; Get (twice: the first answer is lost)",
        KEYS,
        |s| {
            let (relay, id) = through(s)?;
            relay.next.store(CUT_ANSWER, Ordering::SeqCst);
            kit::get(s, &id)?;
            connections(&relay, 2)
        },
    );
    // [client-retry/a-create-that-may-have-arrived-is-not]
    // The connection is lost when a Create is sent. The library does not send it again, because
    // there could be two keys: the error says that it may have arrived.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(
        Area::Retry,
        "Retry: a Create that may have arrived is not sent again",
        "closed when it is sent, before the server has it",
        "Create; Create, which is lost; Get (the first key)",
        KEYS,
        |s| {
            let (relay, id) = through(s)?;
            relay.next.store(CUT_REQUEST, Ordering::SeqCst);
            // Not through the session, which would open another connection.
            let sent = s
                .client()?
                .create_aes_key(256, KeyPurpose::Encrypt)
                .unwrap()
                .send();
            match sent {
                Ok(made) => {
                    s.track(&made.unique_identifier);
                    return Err(Fail::wrong("the Create was sent again"));
                }
                Err(error) => {
                    ensure(error.is_connection_failure(), || {
                        format!("it is not told as a connection that was lost: {error}")
                    })?;
                    ensure(!error.nothing_was_sent(), || {
                        "the error says that nothing was sent".into()
                    })?;
                }
            }
            connections(&relay, 1)?;
            // The client is as good as before.
            kit::get(s, &id)?;
            connections(&relay, 2)
        },
    );
}

fn connections(relay: &Relay, expected: usize) -> Checked {
    let had = relay.connections.load(Ordering::SeqCst);
    ensure(had == expected, || {
        format!("the client opened {had} connections, not {expected}")
    })
}

// --- Hooks, events and the log ----------------------------------------------------------

/// The lines of the library's log while a check looks at them.
static LINES: Mutex<Option<Vec<String>>> = Mutex::new(None);

struct Lines;

impl log::Log for Lines {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        if let Some(lines) = LINES.lock().expect("no thread panics").as_mut() {
            lines.push(record.args().to_string());
        }
    }

    fn flush(&self) {}
}

fn hooks(s: &mut Session) {
    // The common case hook_refuses.
    // [client-hooks/refuses-a-request]
    // A function of the program refuses a Destroy: it is never sent, and the error has the reason
    // that the program gave.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(
        Area::Hooks,
        "Hook: refuses a request",
        "every Destroy",
        "Create; Destroy, which is refused here; Destroy",
        KEYS,
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            let client = s.client()?;
            client.set_request_hook(|message| {
                let mut asked = message.batch_items.iter();
                match asked.any(|item| item.operation == Operation::Destroy) {
                    true => Verdict::Refuse("not on a friday".into()),
                    false => Verdict::Send,
                }
            });
            let refused = client.destroy(&id).send();
            client.clear_request_hook();
            let Err(error) = refused else {
                return Err(Fail::wrong("the Destroy was sent"));
            };
            ensure(
                error.kind() == ErrorKind::Refused && error.to_string().contains("not on a friday"),
                || format!("the error is not of the hook: {error}"),
            )?;
            ensure(error.nothing_was_sent(), || {
                "the error does not say that nothing was sent".into()
            })?;
            s.go("Destroy", |c| c.destroy(&id)).map(|_| ())
        },
    );
    // [client-hooks/fills-a-field]
    // A function of the program writes a Name in every Create that has none, and the key has it.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(
        Area::Hooks,
        "Hook: fills a field",
        "a Name in every Create",
        "Create, without a Name; Get Attributes (Name)",
        &["Create", "Get Attributes", "Destroy"],
        |s| {
            let name = s.name();
            let given = Attribute::Name(kmipkit::protocol::attributes::Name::new(&name));
            let version = s.version();
            let client = s.client()?;
            client.set_request_hook(move |message| fill(message, &given, version));
            let created = client
                .create_aes_key(256, KeyPurpose::Encrypt)
                .unwrap()
                .send();
            client.clear_request_hook();
            let id = s.keep(created).map_err(failed("Create"))?.unique_identifier;
            s.track(&id);
            let has = kit::attribute(s, &id, Tag::Name)?;
            ensure(
                matches!(&has, Some(Attribute::Name(has)) if has.value == name),
                || format!("the key has the name {has:?}, and not the one of the hook"),
            )
        },
    );
    // [client-hooks/an-event-for-each-call]
    // The program is told of each of four calls, with its operation, and which one failed.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check_if(
        Area::Hooks,
        "Telemetry: an event for each call",
        "4 calls, one of them refused",
        "Create; Get; Destroy; Get, which fails",
        KEYS,
        |s| {
            let events: Arc<Mutex<Vec<(String, bool)>>> = Arc::default();
            let seen = Arc::clone(&events);
            let mut client = s
                .builder()
                .trace(move |event| {
                    if let Event::Call {
                        operation, error, ..
                    } = event
                    {
                        let ended = (operation.clone(), error.is_none());
                        seen.lock().expect("no thread panics").push(ended);
                    }
                })
                .connect()
                .map_err(failed("connect"))?;
            // Those of the connection itself are not of the program.
            events.lock().expect("no thread panics").clear();
            let created = client
                .create_aes_key(256, KeyPurpose::Encrypt)
                .unwrap()
                .send()
                .map_err(failed("Create"))?;
            let id = created.unique_identifier;
            s.track(&id);
            client.get(&id).send().map_err(failed("Get"))?;
            client.destroy(&id).send().map_err(failed("Destroy"))?;
            let missing = client.get(NO_SUCH).send();
            ensure(missing.is_err(), || {
                "a Get of what is not there works".into()
            })?;
            let events = events.lock().expect("no thread panics").clone();
            let expected = [
                ("Create", true),
                ("Get", true),
                ("Destroy", true),
                ("Get", false),
            ];
            let expected = expected.map(|(name, well)| (name.to_string(), well));
            ensure(events == expected, || format!("the events are {events:?}"))
        },
    );
    // [client-hooks/no-secret-in-it]
    // With everything logged, a password that is registered and read is in no line.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SecretData"/>
    //     <Attributes>
    //       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <SecretData>
    //       <SecretDataType type="Enumeration" value="Password"/>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(23 bytes)"/>
    //         </KeyValue>
    //       </KeyBlock>
    //     </SecretData>
    //   </RequestPayload>
    s.check_if(
        Area::Hooks,
        "Log: no secret in it",
        "a password registered and read, with everything logged",
        "Register (Secret Data); Get; Destroy",
        &["Register", "Get", "Destroy"],
        |s| {
            static OURS: OnceLock<bool> = OnceLock::new();
            if !OURS.get_or_init(|| log::set_logger(&Lines).is_ok()) {
                let why = "the log of this run goes where KMIPKIT_LOG says";
                return Err(Fail(Outcome::NotRun(why.into())));
            }
            *LINES.lock().expect("no thread panics") = Some(Vec::new());
            let before = log::max_level();
            log::set_max_level(log::LevelFilter::Trace);
            let done = password(s);
            log::set_max_level(before);
            let lines = LINES
                .lock()
                .expect("no thread panics")
                .take()
                .unwrap_or_default();
            done?;
            ensure(!lines.is_empty(), || "the library logged nothing".into())?;
            let hexadecimal = kit::hex(PASSWORD.as_bytes());
            let shown = lines.iter().any(|line| {
                line.contains(PASSWORD) || line.to_lowercase().contains(&hexadecimal.to_lowercase())
            });
            // Not which: the report must not show it either.
            ensure(!shown, || "a line of the log has the password".into())
        },
    );
}

const PASSWORD: &str = "kmipkit-hunter2-hunter2";

/// Registers a password, reads it and destroys it.
fn password(s: &mut Session) -> Checked {
    let object = ManagedObject::SecretData(SecretData {
        secret_data_type: SecretDataType::Password.into(),
        key_block: KeyBlock {
            cryptographic_algorithm: None,
            cryptographic_length: None,
            ..KeyBlock::raw(PASSWORD.as_bytes(), CryptographicAlgorithm::Aes, 0)
        },
    });
    let usage = Attribute::CryptographicUsageMask(CryptographicUsageMask::DERIVE_KEY);
    let id = kit::register(s, object, vec![usage])?;
    let read = kit::bytes_of(s, &id, ObjectType::SecretData)?;
    ensure(read == PASSWORD.as_bytes(), || {
        "the password read is not the one registered".into()
    })?;
    s.go("Destroy", |c| c.destroy(&id)).map(|_| ())
}

/// The message with an attribute more in each *Create*.
fn fill(message: &RequestMessage, given: &Attribute, version: kmipkit::Version) -> Verdict {
    let mut filled = message.clone();
    for item in &mut filled.batch_items {
        if item.operation != Operation::Create {
            continue;
        }
        let Ok(mut request) = CreateRequest::decode(&item.payload, version) else {
            return Verdict::Refuse("a Create that cannot be read".into());
        };
        request.attributes.push(given.clone());
        match request.encode(version) {
            Ok(payload) => item.payload = payload,
            Err(error) => return Verdict::Refuse(error.to_string()),
        }
    }
    Verdict::Fill(filled)
}

// --- Errors --------------------------------------------------------------------------------

fn errors(s: &mut Session) {
    // The common case error_of_the_server.
    // [client-errors/what-the-server-refuses]
    // The error of a Get of an object that is not there says that the server refused it, with its
    // status and its reason.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Result Reason (9.18 in 2.0 and 2.1, 9.16 in
    // 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="kmipkit-no-such-object"/>
    //   </RequestPayload>
    s.check_if(
        Area::Errors,
        "Error: what the server refuses",
        "an object that is not there",
        "Get",
        &["Get"],
        |s| {
            let sent = s.client()?.get(NO_SUCH).send();
            let Err(error) = s.keep(sent) else {
                return Err(Fail::wrong("a Get of what is not there works"));
            };
            ensure(!error.nothing_was_sent(), || {
                "the error says that nothing was sent".into()
            })?;
            let Error::Server {
                status,
                reason,
                message,
                ..
            } = &error
            else {
                return Err(Session::fail("Get", error));
            };
            ensure(*status == ResultStatus::OperationFailed, || {
                format!("the Result Status is {status}")
            })?;
            ensure(reason.is_some(), || "the error has no Result Reason".into())?;
            // KMIP lets a server leave it out.
            if message.as_ref().is_none_or(String::is_empty) {
                s.note("the server gives no Result Message");
            }
            Ok(())
        },
    );
    // What is closed is moved or dropped, and a call of it does not compile
    // (docs/languages.md, note 19). A pool that is closed is in `Pool`.
    // [client-errors/what-was-closed]
    // A client, a pool or an envelope that the program closed refuses to do more, with an error
    // that says so, and closing it again is no error. Rust has none of this: what is closed there
    // cannot be named.
    // No message here: nothing may be sent.
    s.not_run(
        Area::Errors,
        "Error: what was closed",
        "a client, a pool, an asynchronous pool and an envelope, closed twice",
        "nothing",
        "what is closed is moved or dropped, and using it does not compile: Rust has no such thing",
    );
}

// --- Calls written by the program -------------------------------------------------------------

fn calls(s: &mut Session) {
    // [client-calls/what-is-shown-is-what-is-sent]
    // The library shows a Create as text without sending it, and the message that is sent then is
    // that one.
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchCount type="Integer" value="1"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check_if(
        Area::Calls,
        "Call: what is shown is what is sent",
        "a Create",
        "Create; Destroy",
        KEYS,
        |s| {
            let sent: Arc<Mutex<Vec<String>>> = Arc::default();
            let seen = Arc::clone(&sent);
            let mut client = s
                .builder()
                .trace(move |event| {
                    if let Event::Request { message } = event {
                        seen.lock().expect("no thread panics").push(message.clone());
                    }
                })
                .connect()
                .map_err(failed("connect"))?;
            sent.lock().expect("no thread panics").clear();
            let call = client.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
            call.validate().map_err(failed("validate the request"))?;
            let shown = call.preview().map_err(failed("show the request"))?;
            ensure(sent.lock().expect("no thread panics").is_empty(), || {
                "showing it sent it".into()
            })?;
            let created = call.send().map_err(failed("Create"))?;
            s.track(&created.unique_identifier);
            let sent = sent.lock().expect("no thread panics").clone();
            ensure(sent == [shown.as_str()], || {
                format!("what was shown is not what was sent: {shown} / {sent:?}")
            })
        },
    );
    // [client-calls/a-message-already-encoded]
    // The library sends the bytes of a message that the program wrote, and reads the answer.
    // KMIP: Request Message (8.1 in 2.0 and 2.1, 8.1.1 in 3.0).
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchCount type="Integer" value="1"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="DiscoverVersions"/>
    //       <RequestPayload/>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(
        Area::Calls,
        "Call: a message already encoded",
        "written by the program in TTLV",
        "Discover Versions",
        |s| {
            let item = RequestBatchItem::new(Operation::DiscoverVersions, Vec::new());
            let message = RequestMessage::new(s.version(), vec![item]);
            let wrong = |error: String| Fail::wrong(format!("the message of this check: {error}"));
            let message = message.encode().map_err(|error| wrong(error.to_string()))?;
            let message = ttlv::encode(&message).map_err(|error| wrong(error.to_string()))?;
            let sent = s.client()?.exchange_message(&message, &CallOptions::new());
            let answer = s.keep(sent).map_err(failed("send the message"))?;
            let answer = ttlv::decode(&answer).map_err(|error| wrong(error.to_string()))?;
            let answer = ResponseMessage::decode(&answer).map_err(|e| wrong(e.to_string()))?;
            ensure(
                matches!(&answer.batch_items[..], [item] if item.is_success()),
                || format!("the answer is not one Success: {:?}", answer.batch_items),
            )
        },
    );
    // [client-calls/the-answer-as-the-server-wrote-it]
    // The library gives the payload of an answer as the items that the server wrote, without
    // reading them.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="State"/>
    //   </RequestPayload>
    s.check_if(
        Area::Calls,
        "Call: the answer as the server wrote it",
        "the payload of a Get Attributes",
        "Create; Get Attributes (State), which the answer has to have",
        &["Create", "Get Attributes", "Destroy"],
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            let request = s.client()?.get_attributes(&id).attribute(Tag::State);
            let request = request.into_request();
            let payload = s.send_raw("Get Attributes", &request)?;
            ensure(payload.child(Tag::UniqueIdentifier).is_some(), || {
                "the payload has no Unique Identifier".into()
            })?;
            let attributes = payload.child(Tag::Attributes);
            let state = attributes.and_then(|its| its.child(Tag::State));
            ensure(state.is_some(), || "the payload has no State".into())
        },
    );
    // [client-calls/an-object-retired]
    // One call takes an Active key out of use and destroys it, with the operations that the version
    // of KMIP has for it.
    // KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Deactivate (6.1.14 in 3.0);
    // Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Destroy"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check_if(
        Area::Calls,
        "Call: an object retired",
        "an Active key",
        "Create; Activate; Get Attributes (State); Revoke, or Deactivate in KMIP 3.0; Destroy",
        &["Create", "Activate", "Get Attributes", "Destroy"],
        |s| {
            let id = kit::active_aes(s, 256, cipher_usage())?;
            let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
            let retired = s.client()?.retire(&id, reason).send();
            s.keep(retired).map_err(failed("retire the key"))?;
            // Gone, or known only as destroyed.
            match kit::state(s, &id) {
                Err(Fail(Outcome::Refused { reason, .. })) if kit::is_gone(&reason) => Ok(()),
                Err(failed) => Err(failed),
                Ok(state) => ensure(
                    state == State::Destroyed || state == State::DestroyedCompromised,
                    || format!("the key that was retired is {state}"),
                ),
            }
        },
    );
}

// --- What the server sends -------------------------------------------------------------------------

/// How long the server has to send something.
const WAIT: Duration = Duration::from_secs(30);

/// Keeps what the server tells of.
#[derive(Default)]
struct Told(Vec<String>);

impl Handler for Told {
    fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal> {
        self.0.push(format!("Put of {}", put.unique_identifier));
        Ok(())
    }

    fn on_notify(&mut self, notification: NotifyRequest) -> Result<(), Refusal> {
        self.0
            .push(format!("Notify of {:?}", notification.unique_identifier));
        Ok(())
    }
}

fn listener(s: &mut Session) {
    // [client-listener/a-notify-or-a-put-of-the-server]
    // A server that is set to do it tells the program, at --listen, that a key changed. Without
    // that option the check is not run.
    // KMIP: Notify (6.2.2); Put (6.2.3).
    // No message here: the message of this check is the one of the server.
    s.check_if(
        Area::Listener,
        "Listener: a Notify or a Put of the server",
        "at --listen, 30 seconds after a key changes",
        "Create; Activate; Revoke; Destroy, and the server sends Notify or Put",
        &["--listen", "--cert", "--key", "--ca"],
        |s| {
            let given = |name: &str| option(name).expect("a check needs it");
            let config = ListenerConfig::new()
                .identity_files(given("cert"), given("key"))
                .ca_file(given("ca"))
                .accept_timeout(Some(Duration::from_secs(1)))
                // A server may keep its connection open after what it said.
                .timeout(Some(Duration::from_secs(5)));
            let ours = |error: kmipkit::transport::Error| {
                Fail::wrong(format!("the listener of this program: {error}"))
            };
            let listener = Listener::bind(given("listen"), &config).map_err(ours)?;
            let id = kit::active_aes(s, 256, cipher_usage())?;
            let _ = kit::revoke(s, &id, RevocationReasonCode::CessationOfOperation);
            s.go("Destroy", |c| c.destroy(&id))?;
            let until = Instant::now() + WAIT;
            let mut told = Told::default();
            let mut last = None;
            while told.0.is_empty() && Instant::now() < until {
                match listener.accept() {
                    Ok(mut connection) => {
                        if let Err(error) = s2c::serve(&mut connection, &mut told) {
                            last = Some(format!("the last connection ended so: {error}"));
                        }
                    }
                    Err(error) if is_accept_timeout(&error) => {}
                    Err(error) => last = Some(format!("the last connection failed: {error}")),
                }
            }
            told.0.iter().for_each(|told| s.note(told));
            if !told.0.is_empty() {
                return Ok(());
            }
            let nothing = format!("the server sent nothing in {} seconds", WAIT.as_secs());
            // KMIP does not say when a server tells: one that was silent did
            // nothing wrong. One that came and could not be served did.
            Err(match last {
                Some(why) => Fail::wrong(format!("{nothing}; {why}")),
                None => Fail(Outcome::NotRun(nothing)),
            })
        },
    );
}

// --- The profile of the server ------------------------------------------------------------------------

fn profile(s: &mut Session) {
    /// The profile there is for this server, or why the check is not run.
    fn of(s: &mut Session) -> Checked<kmipkit::profiles::Profile> {
        let detected = s.client()?.detect_profile();
        let detected = s.keep(detected).map_err(failed("Query"))?;
        s.note(detected.to_string());
        detected.profile().ok_or_else(|| {
            let why = match detected.product {
                Some(_) => "KMIPKit has no profile for that version of this server",
                None => "KMIPKit has no profile of its own for this server",
            };
            Fail(Outcome::NotRun(why.into()))
        })
    }
    // [client-profile/the-one-that-fits]
    // The library says which of its profiles is of this server, by the name and the version that
    // the server gives. One it has no profile for is not run.
    // No message here: the message is a Query of the Server Information.
    s.check(
        Area::Profile,
        "Profile: the one that fits",
        "by what the server says it is",
        "Query (Query Server Information)",
        |s| of(s).map(|_| ()),
    );
    // [client-profile/a-key-with-it]
    // With that profile, a key is made, read and destroyed.
    // No message here: it is sent only to a server that KMIPKit has a profile for: a Query, a
    // Create, a Get and a Destroy.
    s.check_if(
        Area::Profile,
        "Profile: a key with it",
        "a key made, read and destroyed",
        "Query (Query Server Information); Create; Get; Destroy",
        KEYS,
        |s| {
            let profile = of(s)?;
            let connected = s.builder().profile(profile).connect();
            let mut client = connected.map_err(failed("connect with the profile"))?;
            let created = client
                .create_aes_key(256, KeyPurpose::Encrypt)
                .unwrap()
                .send()
                .map_err(failed("Create"))?;
            let id = created.unique_identifier;
            s.track(&id);
            client.get(&id).send().map_err(failed("Get"))?;
            client.destroy(&id).send().map_err(failed("Destroy"))?;
            Ok(())
        },
    );
}
