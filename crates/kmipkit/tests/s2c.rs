//! Server-to-client operations over real connections: on the client's own
//! connection after exchanging roles, and on connections a server opens to a
//! listener, over TLS and HTTPS.
//!
//! The part of the server is played by this library's own client: a KMIP
//! server that sends requests is a client for as long as it does.

mod certificates;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use certificates::Certificates;
use kmipkit::codec::Naming;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::message::{
    RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::protocol::operations::{
    NotifyRequest, Payload, PutRequest, SetEndpointRoleRequest, SetEndpointRoleResponse,
};
use kmipkit::s2c::{self, End, Handler, Refusal};
use kmipkit::spec::{
    CryptographicAlgorithm, EndpointRole, Operation, PutFunction, QueryFunction, ResultReason, Tag,
};
use kmipkit::transport::listener::{self, Listener, ListenerConfig};
use kmipkit::transport::tls::{TlsConfig, TlsDetails, TlsTransport, TlsVersion};
use kmipkit::transport::{self, Encoding, Responder, Transport};
use kmipkit::vendors::cosmian;
use kmipkit::{Client, Error, ErrorKind, Version, ttlv};
use openssl::ssl::{SslConnector, SslMethod, SslStream, SslVerifyMode, SslVersion};

/// Records what the server sent, in order; refuses the object `"refused"`.
#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<String>>>);

impl Recorder {
    fn seen(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl Handler for Recorder {
    fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal> {
        let id = put.unique_identifier.to_string();
        if id == "refused" {
            return Err(Refusal::new(ResultReason::PermissionDenied, "not that one"));
        }
        let bytes = put.object.key_bytes().map_or(0, <[u8]>::len);
        self.0
            .lock()
            .unwrap()
            .push(format!("put {id} ({bytes} bytes)"));
        Ok(())
    }

    fn on_notify(&mut self, notification: NotifyRequest) -> Result<(), Refusal> {
        let id = notification.unique_identifier;
        self.0.lock().unwrap().push(format!("notify {id}"));
        Ok(())
    }
}

fn put(id: &str) -> PutRequest {
    PutRequest {
        unique_identifier: id.into(),
        put_function: PutFunction::New.into(),
        replaced_unique_identifier: None,
        object: ManagedObject::SymmetricKey(KeyBlock::raw(
            vec![7; 32],
            CryptographicAlgorithm::Aes,
            256,
        )),
        attributes: None,
    }
}

fn notify(id: &str) -> NotifyRequest {
    NotifyRequest {
        unique_identifier: id.into(),
        attributes: Some(vec![Attribute::CryptographicLength(256)]),
        deleted_attributes: vec![Tag::Name.into()],
    }
}

/// What a server does once it may send requests: push two objects, one of
/// which the client refuses, notify, and ask what the client supports.
fn act_as_server(client: &mut Client) {
    client.send(&put("key-1")).unwrap();
    match client.send(&put("refused")) {
        Err(Error::Server {
            reason, message, ..
        }) => {
            assert_eq!(reason.unwrap(), ResultReason::PermissionDenied);
            assert_eq!(message.as_deref(), Some("not that one"));
        }
        other => panic!("{other:?}"),
    }
    client.send(&notify("key-1")).unwrap();
    let supported = client
        .query([QueryFunction::QueryOperations])
        .send()
        .unwrap();
    assert_eq!(supported.operations, s2c::OPERATIONS);
    let versions = client.discover_versions().send().unwrap();
    assert_eq!(versions.protocol_versions.len(), Version::ALL.len());
}

const SEEN: [&str; 2] = ["put key-1 (32 bytes)", "notify key-1"];

/// An accepted TLS connection as a transport, shared so that the test's
/// server can use it both to answer and, through a `Client`, to ask.
#[derive(Clone)]
struct Accepted(Arc<Mutex<SslStream<TcpStream>>>);

impl Accepted {
    fn read(&self) -> Vec<u8> {
        let mut stream = self.0.lock().unwrap();
        let mut header = [0; ttlv::HEADER_LEN];
        stream.read_exact(&mut header).unwrap();
        let length = ttlv::message_length(&header, &ttlv::Limits::default()).unwrap();
        let mut message = vec![0; length];
        message[..ttlv::HEADER_LEN].copy_from_slice(&header);
        stream.read_exact(&mut message[ttlv::HEADER_LEN..]).unwrap();
        message
    }

    fn write(&self, message: &[u8]) {
        self.0.lock().unwrap().write_all(message).unwrap();
    }

    /// Reads a *Set Endpoint Role* request and accepts it.
    fn accept_role(&self, expected: EndpointRole) {
        self.write(&role_accepted(&self.read(), expected));
    }
}

/// The answer that accepts `request`, a *Set Endpoint Role*.
fn role_accepted(request: &[u8], expected: EndpointRole) -> Vec<u8> {
    let request = RequestMessage::decode(&ttlv::decode(request).unwrap()).unwrap();
    let version = request.header.version;
    let item = &request.batch_items[0];
    assert_eq!(item.operation, Operation::SetEndpointRole);
    let asked = SetEndpointRoleRequest::decode(&item.payload, version).unwrap();
    assert_eq!(asked.endpoint_role, expected);
    let accepted = SetEndpointRoleResponse {
        endpoint_role: asked.endpoint_role,
        raw_ttlv: Default::default(),
        raw_json: Default::default(),
        raw_xml: Default::default(),
        extensions: Vec::new(),
        unread_attributes: Vec::new(),
    };
    let payload = accepted.encode(version).unwrap();
    let response = ResponseMessage {
        header: ResponseHeader::new(version, 0),
        batch_items: vec![ResponseBatchItem::success(
            Operation::SetEndpointRole,
            payload,
        )],
    };
    ttlv::encode(&response.encode().unwrap()).unwrap()
}

impl Transport for Accepted {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        self.write(request);
        Ok(self.read())
    }
}

#[test]
fn the_server_sends_requests_on_the_clients_connection() {
    let version = Version::V3_0;
    let certificates = Certificates::new();
    let acceptor = certificates.acceptor(SslVersion::TLS1_3).build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let stream = acceptor.accept(listener.accept().unwrap().0).unwrap();
        let connection = Accepted(Arc::new(Mutex::new(stream)));
        // The client asks to become the server...
        connection.accept_role(EndpointRole::Server);
        // ...the server sends its requests and gives the role back...
        let mut as_client = Client::over(connection.clone(), version);
        act_as_server(&mut as_client);
        let restored = as_client.set_endpoint_role(EndpointRole::Client).send();
        assert_eq!(restored.unwrap().endpoint_role, EndpointRole::Client);
        // ...and the client is a client again.
        connection.accept_role(EndpointRole::Server);
        // This time the server just closes the connection.
    });

    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(version)
        .connect()
        .unwrap();
    let mut handler = Recorder::default();
    assert_eq!(client.serve(&mut handler).unwrap(), End::RolesRestored);
    assert_eq!(handler.seen(), SEEN);
    assert_eq!(client.serve(&mut handler).unwrap(), End::Closed);
    server.join().unwrap();
}

/// A connection that fails, or closes, with the roles exchanged is not used
/// for a request; and what the client was told of a vendor since it
/// connected is told to the end that answers.
#[test]
fn a_connection_that_stops_serving_is_let_go() {
    struct Lost(bool, mpsc::Sender<Option<Naming>>);
    impl Transport for Lost {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            Ok(role_accepted(request, EndpointRole::Server))
        }
        fn responder(&mut self) -> Option<&mut dyn Responder> {
            Some(self)
        }
    }
    impl Responder for Lost {
        fn receive(&mut self) -> Result<Option<Vec<u8>>, transport::Error> {
            match self.0 {
                true => Ok(None),
                false => Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into()),
            }
        }
        fn reply(&mut self, _: &[u8]) -> Result<(), transport::Error> {
            unreachable!()
        }
        fn set_naming(&mut self, naming: Option<Naming>) {
            self.1.send(naming).unwrap();
        }
    }
    for closes in [true, false] {
        let (told, naming) = mpsc::channel();
        let mut client = Client::over(Lost(closes, told), Version::V3_0);
        client.add_vendor(&cosmian::VENDOR);
        let end = client.serve(&mut Recorder::default());
        assert_eq!(end.is_ok(), closes, "{end:?}");
        assert_eq!(naming.recv().unwrap().unwrap().vendors.len(), 1);
        // `Lost` would panic if it were asked.
        let error = client.ping().send().unwrap_err();
        assert!(error.nothing_was_sent(), "{error:?}");
    }
}

#[test]
fn a_transport_that_only_works_one_way_cannot_serve() {
    struct OneWay;
    impl Transport for OneWay {
        fn exchange(&mut self, _request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            panic!("nothing should be sent");
        }
    }
    let mut client = Client::over(OneWay, Version::V3_0);
    let error = client.serve(&mut Recorder::default()).unwrap_err();
    assert!(matches!(
        error,
        Error::Transport(transport::Error::Configuration(_))
    ));
}

/// Starts a listener that serves connections one after another, and returns
/// its port and what each connection ended with.
fn listen(
    config: ListenerConfig,
    handler: Recorder,
) -> (u16, mpsc::Receiver<Result<End, transport::Error>>) {
    let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (ends, results) = mpsc::channel();
    thread::spawn(move || {
        let mut handler = handler;
        loop {
            let end = listener.accept().and_then(|mut connection| {
                assert!(connection.peer_certificate().is_some());
                s2c::serve(&mut connection, &mut handler)
            });
            // As a program would: nobody connected yet, accept again.
            if matches!(&end, Err(error) if listener::is_accept_timeout(error)) {
                continue;
            }
            if ends.send(end).is_err() {
                break;
            }
        }
    });
    (port, results)
}

/// The settings of a listener that presents the `localhost` certificate and
/// accepts servers with a certificate of the test's authority.
fn listener_config(certificates: &Certificates) -> ListenerConfig {
    ListenerConfig::new()
        .identity_pem(
            certificates.server.certificate_pem(),
            certificates.server.key_pem(),
        )
        .ca_pem(certificates.authority.certificate_pem())
        .timeout(Some(Duration::from_secs(10)))
}

#[test]
fn a_server_connects_to_the_listener_over_tls_and_https() {
    let certificates = Certificates::new();
    let server = || {
        Client::builder("localhost")
            .tls(certificates.config())
            .version(Version::V2_1)
    };

    // Straight over TLS, in TTLV and in XML.
    for encoding in [Encoding::Ttlv, Encoding::Xml] {
        let handler = Recorder::default();
        let config = listener_config(&certificates).encoding(encoding);
        let (port, ends) = listen(config, handler.clone());
        let mut client = server().port(port).encoding(encoding).connect().unwrap();
        act_as_server(&mut client);
        drop(client);
        assert_eq!(ends.recv().unwrap().unwrap(), End::Closed);
        assert_eq!(handler.seen(), SEEN);
    }

    // Over HTTPS, each request in the encoding its Content-Type says.
    let handler = Recorder::default();
    let (port, ends) = listen(listener_config(&certificates).https(), handler.clone());
    for encoding in [Encoding::Ttlv, Encoding::Json, Encoding::Xml] {
        let mut client = server()
            .port(port)
            .https()
            .encoding(encoding)
            .connect()
            .unwrap();
        act_as_server(&mut client);
        drop(client);
        assert_eq!(ends.recv().unwrap().unwrap(), End::Closed);
    }
    assert_eq!(handler.seen(), [SEEN, SEEN, SEEN].concat());

    // Another path is refused in HTTP, and the connection stays usable.
    let mut elsewhere = server().port(port).https_path("/other").connect().unwrap();
    let error = elsewhere.send(&put("key-2")).unwrap_err();
    assert_eq!(
        error.to_string(),
        "KMIPKit: the HTTPS exchange failed: the server answered 404 Not Found"
    );
    drop(elsewhere);
    assert_eq!(ends.recv().unwrap().unwrap(), End::Closed);
    assert_eq!(handler.seen().len(), 6);
}

#[test]
fn the_listener_accepts_only_servers_it_can_authenticate() {
    let certificates = Certificates::new();
    let handler = Recorder::default();
    let (port, ends) = listen(listener_config(&certificates), handler.clone());

    // No certificate, and one of an authority the listener does not know.
    let anonymous = TlsConfig::new().ca_pem(certificates.authority.certificate_pem());
    let stranger = Certificates::new();
    let unknown = anonymous
        .clone()
        .identity_pem(stranger.client.certificate_pem(), stranger.client.key_pem());
    for config in [anonymous, unknown] {
        let result = Client::builder("localhost")
            .port(port)
            .tls(config.timeout(Some(Duration::from_secs(10))))
            .version(Version::V2_1)
            .connect()
            .and_then(|mut client| client.send(&put("key-1")));
        assert!(matches!(result, Err(Error::Transport(_))), "{result:?}");
        assert!(matches!(
            ends.recv().unwrap(),
            Err(transport::Error::Handshake(_))
        ));
    }
    assert!(handler.seen().is_empty());

    // The listener is still there for a server it knows.
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .connect()
        .unwrap();
    client.send(&put("key-1")).unwrap();
    drop(client);
    // A client that sees it was refused before it writes connects once more.
    let end = ends.iter().find_map(Result::ok).unwrap();
    assert_eq!(end, End::Closed);
    assert_eq!(handler.seen(), SEEN[..1]);
}

#[test]
fn a_listener_needs_a_certificate_and_an_authority() {
    let certificates = Certificates::new();
    let bind = |config: ListenerConfig| match Listener::bind("127.0.0.1:0", &config) {
        Err(transport::Error::Configuration(reason)) => reason,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        bind(ListenerConfig::new()),
        "a listener needs a certificate"
    );
    let identity = || {
        ListenerConfig::new().identity_pem(
            certificates.server.certificate_pem(),
            certificates.server.key_pem(),
        )
    };
    assert!(bind(identity()).contains("certificate authority"));
    assert!(bind(identity().ca_pem("not PEM")).starts_with("the CA "));
    // Accepting anyone has to be asked for.
    let open = Listener::bind("127.0.0.1:0", &identity().insecure_accept_anyone()).unwrap();
    assert!(format!("{open:?}").contains("127.0.0.1"));
    assert!(!format!("{:?}", identity()).contains("PRIVATE"));
}

#[test]
fn a_listener_key_can_be_encrypted() {
    let certificates = Certificates::new();
    let encrypted = || {
        ListenerConfig::new()
            .identity_pem(
                certificates.server.certificate_pem(),
                certificates.server.encrypted_key_pem(),
            )
            .ca_pem(certificates.authority.certificate_pem())
    };
    match Listener::bind("127.0.0.1:0", &encrypted()) {
        Err(transport::Error::Configuration(reason)) => {
            assert!(reason.contains("encrypted"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    let config = encrypted().key_passphrase(certificates::KEY_PASSPHRASE);
    assert!(!format!("{config:?}").contains(certificates::KEY_PASSPHRASE));
    let handler = Recorder::default();
    let (port, ends) = listen(config, handler.clone());
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .connect()
        .unwrap();
    client.send(&put("key-1")).unwrap();
    drop(client);
    assert_eq!(ends.recv().unwrap().unwrap(), End::Closed);
}

#[test]
fn accept_can_give_up_after_a_time_and_accept_again() {
    let certificates = Certificates::new();
    let config = listener_config(&certificates).accept_timeout(Some(Duration::from_millis(200)));
    let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
    let port = listener.local_addr().unwrap().port();

    let started = Instant::now();
    let error = listener.accept().unwrap_err();
    let waited = started.elapsed();
    assert!(listener::is_accept_timeout(&error), "{error:?}");
    assert!(waited >= Duration::from_millis(200), "{waited:?}");
    assert!(waited < Duration::from_secs(5), "{waited:?}");
    let error = Error::Transport(error);
    assert_eq!(error.kind(), ErrorKind::Timeout);
    assert!(error.hint().unwrap().contains("accept again"));

    // Still usable: a server that connects now is accepted, and its
    // connection blocks as usual, with the read and write timeout.
    let handler = Recorder::default();
    let serving = {
        let mut handler = handler.clone();
        thread::spawn(move || {
            // As a program would: a timeout only means nobody came yet
            // (a slow runner may take longer than 200 ms to connect).
            let mut connection = loop {
                match listener.accept() {
                    Err(error) if listener::is_accept_timeout(&error) => continue,
                    accepted => break accepted.unwrap(),
                }
            };
            s2c::serve(&mut connection, &mut handler)
        })
    };
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .connect()
        .unwrap();
    client.send(&put("key-1")).unwrap();
    drop(client);
    assert_eq!(serving.join().unwrap().unwrap(), End::Closed);
    assert_eq!(handler.seen(), SEEN[..1]);

    // Unless told otherwise, accept gives up after 5 minutes.
    assert_eq!(listener::DEFAULT_ACCEPT_TIMEOUT, Duration::from_secs(300));
    let debug = format!("{:?}", listener_config(&certificates));
    assert!(debug.contains("accept_timeout: Some(300s)"), "{debug}");
    let debug = format!("{:?}", listener_config(&certificates).accept_timeout(None));
    assert!(debug.contains("accept_timeout: None"), "{debug}");
}

/// The bytes after a request of another protocol would be read as the next
/// one.
#[test]
fn what_is_not_http_1_is_refused() {
    let certificates = Certificates::new();
    let config = ListenerConfig::new()
        .identity_pem(
            certificates.server.certificate_pem(),
            certificates.server.key_pem(),
        )
        .insecure_accept_anyone()
        .https();
    let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
    let address = listener.local_addr().unwrap();
    let receiving = thread::spawn(move || listener.accept().unwrap().receive());
    let mut tls = SslConnector::builder(SslMethod::tls_client()).unwrap();
    tls.set_verify(SslVerifyMode::NONE);
    let tcp = TcpStream::connect(address).unwrap();
    let mut stream = tls.build().connect("localhost", tcp).unwrap();
    stream
        .write_all(b"POST /kmip GARBAGE\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    let received = receiving.join().unwrap();
    assert!(
        matches!(&received, Err(transport::Error::Http(_))),
        "{received:?}"
    );
}

/// Something connects and says nothing: not the timeout of `accept`, and not
/// in the words of a socket that does not wait.
#[test]
fn a_handshake_that_does_not_end() {
    let certificates = Certificates::new();
    let config = listener_config(&certificates).timeout(Some(Duration::from_millis(200)));
    let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
    let silent = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let error = listener.accept().unwrap_err();
    assert!(!listener::is_accept_timeout(&error), "{error:?}");
    assert!(
        matches!(&error, transport::Error::Handshake(why) if why.contains("did not end in time")),
        "{error:?}"
    );
    drop(silent);
}

/// Something connects and sends a byte now and then, each within the
/// timeout of a read: the handshake ends all the same, at its own deadline.
#[test]
fn a_handshake_has_a_deadline_however_its_bytes_are_spread() {
    let certificates = Certificates::new();
    let config = listener_config(&certificates)
        .timeout(Some(Duration::from_millis(300)))
        .handshake_timeout(Some(Duration::from_millis(600)));
    let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
    let address = listener.local_addr().unwrap();
    let trickle = thread::spawn(move || {
        let mut tcp = TcpStream::connect(address).unwrap();
        // The start of a TLS record, a byte every 100 ms, for 3 seconds.
        for byte in [0x16u8, 0x03, 0x01, 0x40, 0x00].iter().cycle().take(30) {
            if tcp.write_all(&[*byte]).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    // The server is known before the handshake.
    let incoming = listener.incoming().unwrap();
    assert_eq!(
        incoming.peer_addr().unwrap().ip(),
        std::net::Ipv4Addr::LOCALHOST
    );
    let started = Instant::now();
    let error = incoming.handshake().unwrap_err();
    let took = started.elapsed();
    assert!(
        matches!(&error, transport::Error::Handshake(why) if why.contains("did not end in time")),
        "{error:?}"
    );
    assert!(took < Duration::from_millis(1500), "{took:?}");
    trickle.join().unwrap();
}

#[test]
fn closing_the_listener_interrupts_an_accept_that_waits() {
    let certificates = Certificates::new();
    // With no accept timeout, and with the default one: neither waits for
    // a server once the listener is closed.
    for config in [
        listener_config(&certificates).accept_timeout(None),
        listener_config(&certificates),
    ] {
        let listener = Arc::new(Listener::bind("127.0.0.1:0", &config).unwrap());
        let accepting = {
            let listener = Arc::clone(&listener);
            thread::spawn(move || {
                let result = listener.accept();
                (result, Instant::now())
            })
        };
        thread::sleep(Duration::from_millis(100));
        assert!(
            !accepting.is_finished(),
            "accept returned with nobody connecting"
        );
        let closed = Instant::now();
        listener.close();
        let (result, returned) = accepting.join().unwrap();
        let took = returned.saturating_duration_since(closed);
        assert!(took < Duration::from_secs(1), "{took:?}");
        let error = result.unwrap_err();
        assert!(
            matches!(error, transport::Error::ListenerClosed),
            "{error:?}"
        );
        assert!(!listener::is_accept_timeout(&error));
        assert!(listener.is_closed());

        // From then on, accept returns it at once; closing again does nothing.
        listener.close();
        let started = Instant::now();
        let again = listener.accept().unwrap_err();
        assert!(
            matches!(again, transport::Error::ListenerClosed),
            "{again:?}"
        );
        assert!(started.elapsed() < Duration::from_millis(500));

        let error = Error::Transport(error);
        assert_eq!(error.kind(), ErrorKind::ListenerClosed);
        assert_eq!(error.kind().code(), 13);
        assert!(error.nothing_was_sent());
        assert_eq!(error.to_string(), "KMIPKit: the listener was closed");
        assert!(error.hint().unwrap().contains("stop accepting"));
    }
}

#[test]
fn a_serving_loop_goes_on_after_accept_timeouts_and_stops_when_closed() {
    let certificates = Certificates::new();
    let config = listener_config(&certificates).accept_timeout(Some(Duration::from_millis(50)));
    let listener = Arc::new(Listener::bind("127.0.0.1:0", &config).unwrap());
    let port = listener.local_addr().unwrap().port();
    let handler = Recorder::default();
    let (timeouts_seen, timeouts) = mpsc::channel();
    let serving = {
        let listener = Arc::clone(&listener);
        let mut handler = handler.clone();
        thread::spawn(move || -> Result<usize, transport::Error> {
            let mut served = 0;
            loop {
                let mut connection = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if listener::is_accept_timeout(&error) => {
                        let _ = timeouts_seen.send(());
                        continue;
                    }
                    Err(transport::Error::ListenerClosed) => return Ok(served),
                    Err(error) => return Err(error),
                };
                s2c::serve(&mut connection, &mut handler)?;
                served += 1;
            }
        })
    };
    // Several timeouts pass with nobody connecting; the loop goes on.
    for _ in 0..3 {
        timeouts.recv_timeout(Duration::from_secs(10)).unwrap();
    }
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .connect()
        .unwrap();
    client.send(&put("key-1")).unwrap();
    drop(client);
    // Still serving after the connection, and more timeouts.
    timeouts.recv_timeout(Duration::from_secs(10)).unwrap();
    listener.close();
    assert_eq!(serving.join().unwrap().unwrap(), 1);
    assert_eq!(handler.seen(), SEEN[..1]);
}

/// One connection from a client with the settings `tls` to a listener with
/// `config`: what TLS agreed on, as the client sees it, and whether the
/// listener accepted it.
fn handshake(
    config: &ListenerConfig,
    tls: &TlsConfig,
) -> (
    Result<TlsDetails, transport::Error>,
    Result<(), transport::Error>,
) {
    let listener = Listener::bind("127.0.0.1:0", config).unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepting = thread::spawn(move || listener.accept().map(drop));
    let client = TlsTransport::connect("localhost", port, tls);
    let accepted = accepting.join().unwrap();
    (client.map(|client| client.details()), accepted)
}

/// Both sides say the handshake failed: the listener as `Error::Handshake`.
fn refused(config: &ListenerConfig, tls: &TlsConfig) {
    let (client, accepted) = handshake(config, tls);
    assert!(
        matches!(client, Err(transport::Error::Handshake(_))),
        "{client:?}"
    );
    assert!(
        matches!(accepted, Err(transport::Error::Handshake(_))),
        "{accepted:?}"
    );
}

/// The listener accepts, and the client sees this version and cipher suite.
fn agreed(config: &ListenerConfig, tls: &TlsConfig, version: &str, cipher_suite: &str) {
    let (client, accepted) = handshake(config, tls);
    accepted.unwrap();
    let details = client.unwrap();
    assert_eq!(
        (details.version.as_str(), details.cipher_suite.as_deref()),
        (version, Some(cipher_suite))
    );
}

#[test]
fn a_listener_with_a_minimum_tls_version_refuses_older_clients() {
    let certificates = Certificates::new();
    let only_1_2 = certificates.config().maximum_version(TlsVersion::Tls12);

    // The default takes TLS 1.2; a minimum of TLS 1.3 does not.
    let (client, accepted) = handshake(&listener_config(&certificates), &only_1_2);
    accepted.unwrap();
    assert_eq!(client.unwrap().version, "TLSv1.2");

    let config = listener_config(&certificates).minimum_version(TlsVersion::Tls13);
    refused(&config, &only_1_2);
    let (client, accepted) = handshake(&config, &certificates.config());
    accepted.unwrap();
    assert_eq!(client.unwrap().version, "TLSv1.3");
}

#[test]
fn a_listener_with_a_cipher_list_refuses_a_client_that_shares_none() {
    let certificates = Certificates::new();
    let client = |list: &str| {
        certificates
            .config()
            .maximum_version(TlsVersion::Tls12)
            .cipher_list(list)
    };
    let config = listener_config(&certificates).cipher_list("ECDHE-ECDSA-AES256-GCM-SHA384");
    // One of the default list of the listener, which it no longer has.
    refused(&config, &client("ECDHE-ECDSA-AES128-GCM-SHA256"));
    agreed(
        &config,
        &client("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384"),
        "TLSv1.2",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
    );
    // The list is of TLS 1.2 only: TLS 1.3 has its suites, the default ones.
    agreed(
        &config,
        &certificates
            .config()
            .cipher_suites("TLS_AES_128_GCM_SHA256"),
        "TLSv1.3",
        "TLS_AES_128_GCM_SHA256",
    );

    // A list OpenSSL does not have is said when binding.
    let error = Listener::bind(
        "127.0.0.1:0",
        &listener_config(&certificates).cipher_list("NO-SUCH-CIPHER"),
    )
    .unwrap_err();
    assert!(
        matches!(&error, transport::Error::Configuration(why) if why.contains("cipher list")),
        "{error:?}"
    );
}

#[test]
fn a_listener_with_tls_1_3_cipher_suites_refuses_a_client_that_shares_none() {
    let certificates = Certificates::new();
    let client = |suites: &str| {
        certificates
            .config()
            .minimum_version(TlsVersion::Tls13)
            .cipher_suites(suites)
    };
    let config = listener_config(&certificates)
        .cipher_suites("TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384");
    refused(&config, &client("TLS_AES_128_GCM_SHA256"));
    agreed(
        &config,
        &client("TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"),
        "TLSv1.3",
        "TLS_AES_256_GCM_SHA384",
    );
}

/// The two suites KMIP Profiles 2.1 (3.1.2) requires of TLS 1.2 are RSA key
/// transport with AES-CBC, which the default list does not have: a program
/// that must offer them sets the list.
#[test]
fn a_listener_can_offer_the_cipher_suites_kmip_profiles_require() {
    let certificates = Certificates::rsa_chain();
    let client = |list: &str| {
        certificates
            .config()
            .maximum_version(TlsVersion::Tls12)
            .cipher_list(list)
    };
    // The listener sends the authority in between after its certificate.
    let mut chain = certificates.server.certificate_pem();
    chain.extend(
        certificates
            .intermediate
            .as_ref()
            .unwrap()
            .certificate_pem(),
    );
    let default = listener_config(&certificates).identity_pem(chain, certificates.server.key_pem());
    agreed(
        &default,
        &client("ECDHE-RSA-AES256-GCM-SHA384"),
        "TLSv1.2",
        "ECDHE-RSA-AES256-GCM-SHA384",
    );
    refused(&default, &client("AES256-SHA256"));
    let config = default
        .cipher_list("AES256-SHA256:AES128-SHA256")
        .cipher_suites("TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384");
    for suite in ["AES256-SHA256", "AES128-SHA256"] {
        agreed(&config, &client(suite), "TLSv1.2", suite);
    }
}
