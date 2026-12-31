//! What a client does about its connection, over real TLS on the loopback
//! interface: opening it again when it is lost, repeating what is safe to
//! repeat, sharing connections between threads, and telling what happens.

mod certificates;
mod fake;
mod servers;

use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use certificates::Certificates;
use kmipkit::client::{CallOptions, ClientBuilder, Connection, Event, Retry, Verdict};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::operations::{
    DiscoverVersionsRequest, GetRequest, KeyPurpose, NotifyRequest, PutRequest,
};
use kmipkit::s2c::{Handler, Refusal};
use kmipkit::{Client, Error, ErrorKind, Version};
use servers::{Server, serve, serve_talkative};

/// A handler of requests that never come.
struct Nobody;

impl Handler for Nobody {
    fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
        unreachable!()
    }

    fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
        unreachable!()
    }
}

fn builder(certificates: &Certificates, server: &Server) -> ClientBuilder {
    Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
}

#[test]
fn a_lost_connection_is_opened_again_and_reads_are_repeated() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server).connect().unwrap();

    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);

    // The connection is lost while the client waits for the answer. A Get
    // only reads: it is sent again on a new connection, and the call never
    // knows.
    for _ in 0..3 {
        server.lose(1);
        let key = client.get(&created.unique_identifier).send().unwrap();
        assert_eq!(key.object.key_bytes().map(<[u8]>::len), Some(32));
    }
    assert_eq!(server.connections.load(Ordering::SeqCst), 4);
}

#[test]
fn a_request_that_changes_the_server_is_not_repeated() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server).connect().unwrap();
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();

    // The server performs the Create and its answer is lost: the client
    // says the connection failed and repeats nothing.
    server.lose(1);
    let lost = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(lost.is_connection_failure(), "{lost:?}");
    assert!(!lost.nothing_was_sent(), "{lost:?}");
    assert!(lost.hint().is_some());
    assert_eq!(server.state.lock().unwrap().stored(), 2);

    // It is not left unusable: the next call opens a connection.
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(server.state.lock().unwrap().stored(), 3);
}

/// The server may have done what was asked the first time, whatever the last
/// attempt says of itself.
#[test]
fn a_request_sent_once_and_not_again_says_that_it_was_sent() {
    let certificates = Certificates::new();
    let port = servers::serve_once(&certificates);
    let retry = Retry::times(2).delay(Duration::ZERO);
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .retry(retry.also([kmipkit::spec::Operation::Create]))
        .connect()
        .unwrap();
    let lost = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert_eq!(lost.kind(), ErrorKind::Connection, "{lost:?}");
    assert!(!lost.nothing_was_sent(), "{lost:?}");
    // Of the next one, nothing left.
    let refused = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(refused.nothing_was_sent(), "{refused:?}");
}

/// Whatever `Retry` says of its operation, a call marked so is not sent again once
/// it may have reached the server.
#[test]
fn a_request_marked_once_is_sent_once() {
    use fake::line::{How, Line};
    use kmipkit::client::Requests;
    use kmipkit::spec::Operation::Create;
    let certificates = Certificates::new();
    let line = Line::new(fake::FakeServer::new(&[Version::V2_1]));
    let mut client = Client::builder("localhost")
        .port(servers::serve_line(&certificates, &line))
        .tls(certificates.config())
        .version(Version::V2_1)
        .retry(Retry::times(2).delay(Duration::ZERO).also([Create]))
        .connect()
        .unwrap();
    let request = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let mut options = CallOptions::new();
    for (once, sent) in [(false, 2), (true, 1)] {
        options.once = once;
        let before = line.sent(Create);
        line.cut(Create, 0, How::LostAfter);
        assert_eq!(client.send_with(&request, &options).is_ok(), !once);
        assert_eq!(line.sent(Create) - before, sent);
        // And with the others of its batch.
        let mut requests = Requests::new(Version::V2_1);
        requests.once = once;
        requests.add(&request).unwrap();
        let before = line.sent(Create);
        line.cut(Create, 0, How::LostAfter);
        assert_eq!(client.send_requests(&mut requests).is_ok(), !once);
        assert_eq!(line.sent(Create) - before, sent);
    }
}

/// What another library asks through a client of the program ([`Client::relay`]) is
/// not of the program: what its retry says of its own requests does not repeat it.
#[test]
fn a_relayed_request_is_repeated_only_if_it_reads() {
    use fake::line::{How, Line};
    use kmipkit::spec::Operation::{Create, Locate};
    let certificates = Certificates::new();
    let line = Line::new(fake::FakeServer::new(&[Version::V2_1]));
    let mut client = Client::builder("localhost")
        .port(servers::serve_line(&certificates, &line))
        .tls(certificates.config())
        .version(Version::V2_1)
        .retry(Retry::times(2).delay(Duration::ZERO).also([Create]))
        .connect()
        .unwrap();
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    client.locate().send().unwrap();
    let messages: Vec<_> = (line.sent.lock().unwrap().iter())
        .map(|message| kmipkit::ttlv::encode(&message.encode().unwrap()).unwrap())
        .collect();
    for (operation, message, sent) in [(Create, &messages[0], 1), (Locate, &messages[1], 2)] {
        let before = line.sent(operation);
        line.cut(operation, 0, How::LostAfter);
        assert_eq!(client.relay(message).is_ok(), sent == 2);
        assert_eq!(line.sent(operation) - before, sent);
    }
}

/// Nor of the question for the version, which was sent.
#[test]
fn a_question_for_the_version_that_was_sent_is_not_forgotten() {
    let certificates = Certificates::new();
    let port = servers::serve_once(&certificates);
    let builder = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .connect_retry(Retry::times(1).delay(Duration::ZERO));
    let lost = builder.clone().connect().unwrap_err();
    assert_eq!(lost.kind(), ErrorKind::Connection, "{lost:?}");
    assert!(!lost.nothing_was_sent(), "{lost:?}");
    let refused = builder.connect().unwrap_err();
    assert!(refused.nothing_was_sent(), "{refused:?}");
}

/// An operation of KMIP asked for by its number is repeated as with its own
/// call; a message the program encoded itself, never.
#[test]
fn what_the_program_wrote_is_repeated_only_if_it_is_known_to_read() {
    use kmipkit::client::CallOptions;
    use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
    use kmipkit::protocol::operations::Payload;
    use kmipkit::spec::{Enumeration, Operation};

    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server).connect().unwrap();
    let options = CallOptions::new();
    let create = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .into_request();
    let key = client.send(&create).unwrap().unique_identifier;
    let create = create.encode(Version::V2_1).unwrap();
    let get = client.get(&key).into_request();
    let get = get.encode(Version::V2_1).unwrap();

    server.lose(1);
    let read = client.send_operation(Operation::Get.value(), get.clone(), &options);
    read.unwrap();
    server.lose(1);
    let lost = client.send_operation(Operation::Create.value(), create, &options);
    assert!(!lost.unwrap_err().nothing_was_sent());
    assert_eq!(server.state.lock().unwrap().stored(), 2);

    let item = RequestBatchItem::new(Operation::Get, get);
    let message = RequestMessage::new(Version::V2_1, vec![item]);
    let message = kmipkit::ttlv::encode(&message.encode().unwrap()).unwrap();
    server.lose(1);
    let lost = client.exchange_message(&message, &options).unwrap_err();
    assert_eq!(lost.kind(), ErrorKind::Connection);
    assert!(!lost.nothing_was_sent());
    // The next one opens a connection.
    client.exchange_message(&message, &options).unwrap();
}

/// A connection the server closed while nobody used it is seen before
/// anything is written: no request is lost, whatever it does, and it is not
/// a repetition.
#[test]
fn a_connection_closed_while_idle_costs_no_request() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 1);
    let mut client = builder(&certificates, &server)
        .retry(Retry::never())
        .connect()
        .unwrap();
    for calls in 1..=3 {
        client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(server.state.lock().unwrap().stored(), calls);
        assert_eq!(server.connections.load(Ordering::SeqCst), calls);
        server.wait_closed(calls);
    }

    let server = serve(&certificates, 1);
    let pool = builder(&certificates, &server)
        .retry(Retry::never())
        .pool(1)
        .unwrap();
    for calls in 1..=3 {
        pool.acquire()
            .unwrap()
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(server.connections.load(Ordering::SeqCst), calls);
        server.wait_closed(calls);
    }
}

/// Bytes that answer nothing would be read as the next answer.
#[test]
fn a_connection_with_bytes_nobody_asked_for_is_not_used_again() {
    let certificates = Certificates::new();
    let server = serve_talkative(&certificates);
    let mut client = builder(&certificates, &server)
        .retry(Retry::never())
        .connect()
        .unwrap();
    for calls in 1..=2 {
        client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap();
        assert_eq!(server.connections.load(Ordering::SeqCst), calls);
    }
}

/// The session tickets of TLS 1.3 wait on a connection from its start, and
/// say nothing of it being closed.
#[test]
fn a_connection_where_session_tickets_wait_is_used() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server).connect().unwrap();
    assert_eq!(client.tls_details().unwrap().version, "TLSv1.3");
    thread::sleep(std::time::Duration::from_millis(100));
    for _ in 0..2 {
        client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap();
    }
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
}

#[test]
fn retries_can_be_turned_off_and_a_client_over_a_transport_never_retries() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let mut client = builder(&certificates, &server)
        .retry(Retry::never())
        .connect()
        .unwrap();
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    let id = &created.unique_identifier;
    server.lose(1);
    assert!(client.get(id).send().unwrap_err().is_connection_failure());
    // Reconnecting does not depend on retrying.
    client.get(id).send().unwrap();

    let transport = kmipkit::transport::tls::TlsTransport::connect(
        "localhost",
        server.port,
        &certificates.config(),
    )
    .unwrap();
    let mut client = Client::over(transport, Version::V2_1);
    client.get(id).send().unwrap();
    server.lose(1);
    assert!(client.get(id).send().is_err());
    assert!(client.get(id).send().is_err(), "it cannot connect again");
}

/// A port nothing listens on. It is not one the system gives: a connection to
/// one of those may get it as its own port, and then it connects to itself.
const CLOSED_PORT: u16 = 1;

#[test]
fn nothing_is_repeated_when_the_server_is_gone() {
    let certificates = Certificates::new();
    let error = Client::builder("localhost")
        .port(CLOSED_PORT)
        .tls(certificates.config())
        .connect()
        .unwrap_err();
    assert!(error.is_connection_failure(), "{error:?}");
    assert!(error.hint().unwrap().contains("port"));
}

#[test]
fn connecting_is_tried_again_only_when_told() {
    let certificates = Certificates::new();
    // A port nothing listens on yet. Not one the system gives, which another
    // test may get meanwhile: it gives none this low.
    let port = (20_000 + (std::process::id() % 10_000) as u16..)
        .find(|port| TcpListener::bind(("127.0.0.1", *port)).is_ok())
        .unwrap();
    let retries = Arc::new(Mutex::new(0));
    let counted = Arc::clone(&retries);
    let builder = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .trace(move |event| {
            if matches!(event, Event::Retrying { .. }) {
                *counted.lock().unwrap() += 1;
            }
        });

    // By default, one attempt.
    builder.clone().connect().unwrap_err();
    assert_eq!(*retries.lock().unwrap(), 0);

    // Told to, it tries again, and the last failure is the error.
    let error = builder
        .clone()
        .connect_retry(Retry::times(2))
        .connect()
        .unwrap_err();
    assert!(error.is_connection_failure(), "{error:?}");
    assert_eq!(*retries.lock().unwrap(), 2);

    // A server that starts while it waits is reached.
    let server = serve(&certificates, usize::MAX);
    let late = thread::spawn(move || {
        Client::builder("localhost")
            .port(port)
            .tls(certificates.config())
            .version(Version::V2_1)
            .connect_retry(
                Retry::times(50)
                    .delay(std::time::Duration::from_millis(20))
                    .backoff(1),
            )
            .connect()
    });
    thread::sleep(std::time::Duration::from_millis(100));
    // Nothing listened on `port` until now: a proxy to the server starts.
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let target = server.port;
    thread::spawn(move || {
        for incoming in listener.incoming().flatten() {
            let outgoing = TcpStream::connect(("127.0.0.1", target)).unwrap();
            let (mut read_in, mut write_out) =
                (incoming.try_clone().unwrap(), outgoing.try_clone().unwrap());
            let (mut read_out, mut write_in) = (outgoing, incoming);
            thread::spawn(move || std::io::copy(&mut read_in, &mut write_out));
            thread::spawn(move || std::io::copy(&mut read_out, &mut write_in));
        }
    });
    let mut client = late.join().unwrap().unwrap();
    client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
}

/// Also after an answer that cannot be read, or a request that cannot be written.
#[test]
fn a_connection_for_each_request_is_closed_after_a_failure() {
    let certificates = Certificates::new();
    let (port, connections) = servers::serve_empty_json(&certificates);
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .encoding(kmipkit::transport::Encoding::Json)
        .connection(Connection::PerRequest)
        .connect()
        .unwrap();
    // The server counts it on its own thread, maybe after the client has connected.
    servers::wait_for(&connections, 1);
    for connection in 2..=3 {
        let unread = client
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .send()
            .unwrap_err();
        assert_eq!(unread.kind(), ErrorKind::InvalidResponse, "{unread:?}");
        assert_eq!(connections.load(Ordering::SeqCst), connection);
    }
}

#[test]
fn a_connection_can_be_opened_and_closed_for_each_request() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let events = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&events);
    let mut client = builder(&certificates, &server)
        .connection(Connection::PerRequest)
        .trace(move |event| log.lock().unwrap().push(event.clone()))
        .connect()
        .unwrap();
    // Connecting checked that the server is there, and kept nothing open:
    // only what TLS agreed on for that connection.
    assert_eq!(client.tls_details().unwrap().version, "TLSv1.3");

    // There is no connection to receive requests on: the server is not asked.
    let refused = client.serve(&mut Nobody).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Configuration, "{refused:?}");
    assert!(events.lock().unwrap().is_empty());

    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    client.get(&created.unique_identifier).send().unwrap();
    client.destroy(&created.unique_identifier).send().unwrap();
    // One connection each, although the server would have kept one open.
    assert_eq!(server.connections.load(Ordering::SeqCst), 4);
    // Nothing was lost, so nothing is reported as reconnecting.
    let reconnections = events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| matches!(event, Event::Reconnecting { .. }))
        .count();
    assert_eq!(reconnections, 0);

    // By default the same three requests share one connection.
    let mut client = builder(&certificates, &server).connect().unwrap();
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    client.get(&created.unique_identifier).send().unwrap();
    client.destroy(&created.unique_identifier).send().unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 5);
}

#[test]
fn a_pool_shares_its_connections_between_threads() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let pool = builder(&certificates, &server).pool(2).unwrap();
    assert_eq!((pool.size(), pool.idle()), (2, 0));

    let workers: Vec<_> = (0..8)
        .map(|_| {
            let pool = pool.clone();
            thread::spawn(move || {
                for _ in 0..5 {
                    let mut client = pool.acquire().unwrap();
                    let created = client
                        .create_aes_key(256, KeyPurpose::Encrypt)
                        .unwrap()
                        .send()
                        .unwrap();
                    client.get(&created.unique_identifier).send().unwrap();
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(server.state.lock().unwrap().stored(), 40);
    // Forty keys over at most two connections, both back in the pool.
    let opened = server.connections.load(Ordering::SeqCst);
    assert!((1..=2).contains(&opened), "{opened} connections");
    assert_eq!(pool.idle(), opened);

    // A pool that is full does not wait when asked not to.
    let first = pool.acquire().unwrap();
    let second = pool.acquire().unwrap();
    assert!(pool.try_acquire().is_none());
    drop(first);
    assert!(pool.try_acquire().is_some());
    drop(second);
}

#[test]
fn common_pool_sends_by_itself() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let pool = builder(&certificates, &server).pool(1).unwrap();
    let discover = DiscoverVersionsRequest {
        protocol_versions: Vec::new(),
    };
    pool.send(&discover).unwrap();
    assert_eq!((pool.idle(), pool.in_use()), (1, 0));

    let get = GetRequest {
        unique_identifier: Some("not-there".into()),
        ..GetRequest::default()
    };
    let mut options = CallOptions::new();
    options.client_correlation_value = Some("by-the-pool".into());
    let refused = pool.send_with(&get, &options).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Server);
    let state = server.state.lock().unwrap();
    let header = &state.received.last().unwrap().header;
    assert_eq!(
        header.client_correlation_value.as_deref(),
        Some("by-the-pool")
    );
    assert_eq!((pool.idle(), pool.in_use()), (1, 0));
}

#[test]
fn common_pool_closed_at_once() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    for waits in [false, true] {
        let (asked, judging) = mpsc::channel();
        let (go_on, told) = mpsc::channel();
        let told = Mutex::new(told);
        let pool = builder(&certificates, &server)
            .request_hook(move |_| {
                asked.send(()).unwrap();
                told.lock().unwrap().recv().unwrap();
                Verdict::Send
            })
            .pool(1)
            .unwrap();
        let answered = AtomicBool::new(false);
        thread::scope(|scope| {
            scope.spawn(|| {
                pool.send(&DiscoverVersionsRequest::default()).unwrap();
                answered.store(true, Ordering::SeqCst);
            });
            judging.recv().unwrap();
            if waits {
                scope.spawn(move || {
                    thread::sleep(Duration::from_millis(200));
                    go_on.send(()).unwrap();
                });
                pool.close_and_wait();
                // The request ended: the server answered it.
                assert_eq!(server.state.lock().unwrap().received.len(), 1);
            } else {
                pool.close_now();
                assert!(!answered.load(Ordering::SeqCst));
                go_on.send(()).unwrap();
            }
            assert!(pool.is_closed());
            let refused = pool.send(&DiscoverVersionsRequest::default());
            assert!(matches!(refused, Err(Error::PoolClosed)));
        });
        assert!(answered.load(Ordering::SeqCst));
        server.state.lock().unwrap().received.clear();
    }
}

#[test]
fn a_pool_that_cannot_connect_says_so_and_recovers() {
    let certificates = Certificates::new();
    let pool = Client::builder("localhost")
        .port(CLOSED_PORT)
        .tls(certificates.config())
        .version(Version::V2_1)
        .pool(1)
        .unwrap();
    // Each failure gives its place back: the pool never fills with nothing.
    for _ in 0..3 {
        assert!(matches!(pool.acquire(), Err(Error::Transport(_))));
    }
}

/// A client put in the place of the one lent may be of another server: it is
/// not lent to anybody, and the pool opens another.
#[test]
fn a_client_put_in_the_place_of_the_one_lent_does_not_enter_the_pool() {
    let certificates = Certificates::new();
    let (server, another) = (serve(&certificates, 0), serve(&certificates, 0));
    let pool = builder(&certificates, &server).pool(1).unwrap();
    let mut foreign = builder(&certificates, &another).connect().unwrap();
    std::mem::swap(&mut *pool.acquire().unwrap(), &mut foreign);
    assert_eq!(pool.idle(), 0);
    pool.acquire()
        .unwrap()
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    assert_eq!(server.state.lock().unwrap().stored(), 1);
    assert_eq!(another.state.lock().unwrap().stored(), 0);
}

#[test]
fn what_a_borrower_changes_on_a_pooled_client_does_not_reach_the_next() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 2);
    let of_the_pool = Arc::new(Mutex::new(0));
    let of_the_borrower = Arc::new(Mutex::new(0));
    let counted = Arc::clone(&of_the_pool);
    let pool = builder(&certificates, &server)
        .trace(move |_| *counted.lock().unwrap() += 1)
        .pool(1)
        .unwrap();
    {
        let mut client = pool.acquire().unwrap();
        let counted = Arc::clone(&of_the_borrower);
        client.set_trace(move |_| *counted.lock().unwrap() += 1);
        client.add_credential(Credential::UsernameAndPassword {
            username: "ana".into(),
            password: None,
        });
        client.discover_versions().send().unwrap();
    }
    let told = *of_the_borrower.lock().unwrap();
    assert!(told > 0);
    assert_eq!(*of_the_pool.lock().unwrap(), 0);

    // The same connection, lent again: the pool's trace, no credential.
    let mut client = pool.acquire().unwrap();
    let preview = client.discover_versions().preview().unwrap();
    assert!(!preview.contains("Username"), "{preview}");
    client.discover_versions().send().unwrap();
    assert_eq!(*of_the_borrower.lock().unwrap(), told);
    assert!(*of_the_pool.lock().unwrap() > 0);
}

#[test]
fn a_trace_shows_every_exchange_without_its_secrets() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let events = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&events);
    let mut client = builder(&certificates, &server)
        .credential(Credential::UsernameAndPassword {
            username: "ana".into(),
            password: Some("hunter2".into()),
        })
        .trace(move |event| log.lock().unwrap().push(event.clone()))
        .connect()
        .unwrap();

    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .name("traced")
        .send()
        .unwrap();
    let key = client.get(&created.unique_identifier).send().unwrap();
    server.lose(1);
    client.get(&created.unique_identifier).send().unwrap();
    client.get("no such object").send().unwrap_err();

    let events = events.lock().unwrap();
    let kinds: Vec<&str> = events
        .iter()
        .map(|event| match event {
            Event::Request { .. } => "request",
            Event::Response { .. } => "response",
            Event::Reconnecting { .. } => "reconnecting",
            Event::Retrying { .. } => "retrying",
            Event::Failed { .. } => "failed",
            Event::Call { .. } => "call",
            _ => "other",
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "request",
            "response", // Create
            "call",
            "request",
            "response", // Get
            "call",
            "request",
            "retrying",
            "reconnecting",
            "response", // Get, on a lost connection
            "call",
            "request",
            "response",
            "failed", // Get of nothing
            "call",
        ]
    );
    // One event a call, what metrics are made of.
    let calls: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            Event::Call {
                operation,
                error,
                reason,
                ..
            } => Some((operation.as_str(), *error, reason.as_deref())),
            _ => None,
        })
        .collect();
    assert_eq!(
        calls,
        [
            ("Create", None, None),
            ("Get", None, None),
            ("Get", None, None),
            ("Get", Some(ErrorKind::Server), Some("Item Not Found")),
        ]
    );

    let text: String = events.iter().map(|event| format!("{event}\n")).collect();
    // What happened can be followed...
    for shown in [
        "Operation: Create",
        "Operation: Get",
        "Name",
        "traced",
        "ana",
        "ItemNotFound",
    ] {
        assert!(text.contains(shown), "{shown} is not in:\n{text}");
    }
    // ...and no secret is in it: not the password, not the key.
    assert!(text.contains("Password: (hidden)"), "{text}");
    assert!(!text.contains("hunter2"));
    assert!(text.contains("KeyMaterial: (32 bytes, hidden)"), "{text}");
    let key_hex: String = key
        .object
        .key_bytes()
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    assert!(!text.to_uppercase().contains(&key_hex));
}

/// A call that waits for a connection of a full pool tells the trace how
/// long, even when it gets none.
#[test]
fn a_wait_for_a_connection_of_the_pool_is_traced() {
    use std::time::Duration;

    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let events = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&events);
    let pool = kmipkit::client::Pool::new(
        builder(&certificates, &server)
            .pool_wait(Some(Duration::from_millis(20)))
            .trace(move |event| log.lock().unwrap().push(event.clone())),
        1,
    )
    .unwrap();
    assert_eq!(pool.in_use(), 0);
    let lent = pool.acquire().unwrap();
    assert_eq!(pool.in_use(), 1);
    assert!(events.lock().unwrap().is_empty());
    assert_eq!(pool.acquire().unwrap_err().kind(), ErrorKind::PoolTimeout);
    let waits: Vec<Duration> = events
        .lock()
        .unwrap()
        .iter()
        .filter_map(|event| match event {
            Event::PoolWaited { waited } => Some(*waited),
            _ => None,
        })
        .collect();
    assert_eq!(waits.len(), 1);
    assert!(waits[0] >= Duration::from_millis(20));
    drop(lent);
    assert_eq!((pool.in_use(), pool.idle()), (0, 1));
}

/// Closing a pool closes the clients it lent, and wakes who waits for one.
#[test]
fn a_closed_pool_closes_the_clients_it_lent() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let pool = builder(&certificates, &server).pool(2).unwrap();
    let mut lent = pool.acquire().unwrap();
    drop(pool.acquire().unwrap());
    assert_eq!((pool.in_use(), pool.idle()), (1, 1));
    lent.query([kmipkit::spec::QueryFunction::QueryOperations])
        .send()
        .unwrap();
    let other = pool.acquire().unwrap();
    let waits = {
        let pool = pool.clone();
        std::thread::spawn(move || pool.acquire().map(drop))
    };
    std::thread::sleep(Duration::from_millis(50));

    pool.close_now();
    pool.close_now();
    assert!(pool.is_closed());
    let woken = waits.join().unwrap();
    assert!(matches!(woken, Err(Error::PoolClosed)), "{woken:?}");
    let refused = lent
        .query([kmipkit::spec::QueryFunction::QueryOperations])
        .send()
        .unwrap_err();
    assert!(matches!(refused, Error::PoolClosed), "{refused:?}");
    assert!(refused.nothing_was_sent());
    let refused = lent.exchange_message(b"any", &Default::default());
    assert!(matches!(refused, Err(Error::PoolClosed)));
    assert!(matches!(pool.acquire(), Err(Error::PoolClosed)));
    assert!(matches!(pool.try_acquire(), Some(Err(Error::PoolClosed))));
    drop((lent, other));
    assert_eq!((pool.in_use(), pool.idle()), (0, 0));
}

/// A trace function that panics while a pool opens a connection changes
/// nothing of it: the pool connects, or not, as without a trace, and the count
/// of connections is given back.
#[test]
fn a_trace_that_panics_while_the_pool_connects_does_not_lose_the_slot() {
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    let certificates = Certificates::new();
    let armed = Arc::new(AtomicBool::new(false));
    let trigger = Arc::clone(&armed);
    let pool = Client::builder("127.0.0.1")
        .port(CLOSED_PORT) // Connecting is refused at once.
        .tls(certificates.config().server_name("localhost"))
        // One retry: the only event a connect gives the trace is Retrying.
        .connect_retry(Retry::times(1).delay(Duration::ZERO))
        // A lost slot shows as a timeout instead of a hang.
        .pool_wait(Some(Duration::from_millis(300)))
        .trace(move |event| {
            if matches!(event, Event::Retrying { .. }) && trigger.swap(false, Ordering::SeqCst) {
                panic!("the trace panics while the pool connects");
            }
        })
        .pool(1)
        .unwrap();

    armed.store(true, Ordering::SeqCst);
    let failed = pool.acquire().map(drop).unwrap_err();
    assert!(failed.is_connection_failure(), "{failed:?}");
    assert!(
        !armed.load(Ordering::SeqCst),
        "the trace should have panicked"
    );
    assert!(format!("{pool:?}").contains("open: 0"), "{pool:?}");

    let again = pool.acquire().map(drop).unwrap_err();
    assert!(again.is_connection_failure(), "{again:?}");
}

/// Nor does one that panics when told of a wait for a connection.
#[test]
fn a_trace_that_panics_on_a_wait_does_not_lose_the_connection() {
    use std::time::Duration;

    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    let pool = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .pool_wait(Some(Duration::from_secs(5)))
        .trace(|event| assert!(!matches!(event, Event::PoolWaited { .. }), "a wait"))
        .pool(1)
        .unwrap();
    let lent = pool.acquire().unwrap();
    std::thread::scope(|scope| {
        let waits = scope.spawn(|| pool.acquire().map(drop));
        std::thread::sleep(Duration::from_millis(100));
        drop(lent);
        waits.join().unwrap().unwrap();
    });
    assert_eq!(pool.in_use(), 0);
    pool.acquire().unwrap();
}

/// A server that answers a byte at a time keeps every read within the
/// timeout; only the bound on a whole exchange stops it.
#[test]
fn an_exchange_timeout_bounds_a_server_that_trickles() {
    use std::time::{Duration, Instant};

    let certificates = Certificates::new();
    let port = servers::serve_trickling(&certificates, Duration::from_millis(20));
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .timeout(Some(Duration::from_secs(60)))
        .exchange_timeout(Some(Duration::from_millis(300)))
        .retry(Retry::never())
        .connect()
        .unwrap();
    // Timed from the request on: the connection is not what is measured
    // (resolving `localhost` alone can take seconds on Windows).
    let started = Instant::now();
    let error = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap_err();
    assert!(error.is_connection_failure(), "{error:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

/// The time of one call: the connection has no limit of its own, the call
/// has one, and the next call is free of it.
#[test]
fn a_call_has_a_time_of_its_own() {
    use std::time::{Duration, Instant};

    let certificates = Certificates::new();
    let port = servers::serve_trickling(&certificates, Duration::from_millis(20));
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .timeout(Some(Duration::from_secs(60)))
        .exchange_timeout(None)
        .retry(Retry::never())
        .connect()
        .unwrap();
    let started = Instant::now();
    let error = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .timeout(Some(Duration::from_millis(300)))
        .send()
        .unwrap_err();
    assert_eq!(error.kind(), kmipkit::ErrorKind::Timeout, "{error:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    // A batch too, on a connection opened before the clock starts: the
    // timeout closed the first one (opening one can take seconds on Windows).
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .timeout(Some(Duration::from_secs(5)))
        .exchange_timeout(None)
        .retry(Retry::never())
        .connect()
        .unwrap();
    let started = Instant::now();
    let mut batch = client.batch().timeout(Some(Duration::from_millis(300)));
    let request = kmipkit::protocol::operations::QueryRequest::default();
    batch.add(&request).unwrap();
    let error = batch.send().unwrap_err();
    assert_eq!(error.kind(), kmipkit::ErrorKind::Timeout, "{error:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );

    // One of zero is over before anything is sent: refused, as when connecting.
    let zero = Some(Duration::ZERO);
    let error = client.ping().timeout(zero).send().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration, "{error:?}");
    let mut batch = client.batch().timeout(zero);
    batch.add(&request).unwrap();
    let error = batch.send().unwrap_err();
    assert!(error.to_string().contains("timeout of the call is zero"));
}

#[test]
fn a_client_reads_its_certificate_files_once_and_a_new_builder_again() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let directory = std::env::temp_dir().join(format!(
        "kmipkit-tls-files-{}-{}",
        std::process::id(),
        line!()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let authority = directory.join("ca.pem");
    std::fs::write(&authority, certificates.authority.certificate_pem()).unwrap();
    let tls = kmipkit::transport::tls::TlsConfig::new()
        .ca_file(&authority)
        .identity_pem(certificates.client_pem(), certificates.client.key_pem());
    let builder = Client::builder("localhost")
        .port(server.port)
        .tls(tls.clone())
        .version(Version::V2_1)
        .connection(Connection::PerRequest);
    let mut client = builder.clone().connect().unwrap();
    let created = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();

    // The file of the authority is now another: a connection of this
    // client, and of a pool of the same builder, still uses what it read.
    std::fs::write(&authority, "not a certificate").unwrap();
    client.get(&created.unique_identifier).send().unwrap();
    let pool = builder.pool(1).unwrap();
    pool.acquire()
        .unwrap()
        .get(&created.unique_identifier)
        .send()
        .unwrap();
    // Connect, Create, Get; the pool's connect and its Get: one each.
    assert_eq!(server.connections.load(Ordering::SeqCst), 5);

    // A builder given the settings again reads the file again.
    let refused = Client::builder("localhost")
        .port(server.port)
        .tls(tls)
        .version(Version::V2_1)
        .connect();
    assert!(refused.is_err(), "the file is no longer an authority");
    std::fs::remove_dir_all(&directory).unwrap();
}

/// The server says "success" and gives no IV and no tag: the example stops,
/// and its key does not stay in the server.
#[test]
fn an_example_that_stops_leaves_no_key() {
    let certificates = Certificates::new();
    let server = serve(&certificates, 0);
    let output = servers::example_output("encrypt", &certificates, server.port, &[]);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("did not return an IV"), "{error}");
    assert_eq!(output.status.code(), Some(1), "{error}");
    assert_eq!(server.state.lock().unwrap().stored(), 0);
}

/// Every wait of zero is over before it starts: said before the system is
/// asked, whose own words name no setting.
#[test]
fn a_timeout_of_zero_is_refused_when_connecting() {
    use std::time::Duration;

    let certificates = Certificates::new();
    let zero = Some(Duration::ZERO);
    let builder = || {
        // Nothing listens there: it does not get that far.
        Client::builder("localhost")
            .port(1)
            .tls(certificates.config())
    };
    for (name, builder) in [
        ("timeout", builder().timeout(zero)),
        ("connect_timeout", builder().connect_timeout(zero)),
        ("exchange_timeout", builder().exchange_timeout(zero)),
    ] {
        let error = builder.connect().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration, "{error:?}");
        assert!(
            error.to_string().contains(&format!("{name} is zero")),
            "{error}"
        );
    }
}

/// What can mean nothing is said before anything is opened: nothing listens
/// where these point to.
#[test]
fn a_setting_that_means_nothing_is_refused_when_connecting() {
    let builder = || Client::builder("localhost").port(1);
    let millisecond = Duration::from_millis(1);
    let refused = [
        ("port is 0", builder().port(0)),
        ("backoff is 0", builder().retry(Retry::times(1).backoff(0))),
        (
            "retry: it says how to try again, and no attempts",
            builder().retry(Retry::never().delay(millisecond)),
        ),
        (
            "connect_retry: it says how",
            builder().connect_retry(Retry::times(0).max_delay(millisecond)),
        ),
    ];
    for (why, builder) in refused {
        let pool = builder.clone().pool(1).unwrap_err();
        for error in [pool, builder.connect().unwrap_err()] {
            assert_eq!(error.kind(), ErrorKind::Configuration, "{error:?}");
            assert!(error.to_string().contains(why), "{error}");
            assert!(error.nothing_was_sent());
        }
    }
    let error = builder().pool(0).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Configuration);
    assert!(error.to_string().contains("size is 0"), "{error}");
    // Never, and nothing else said, is what it says.
    let error = builder().retry(Retry::never()).connect().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Connection, "{error}");
}
