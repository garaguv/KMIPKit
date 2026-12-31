//! Server-to-client operations over real connections: on the client's own
//! connection after exchanging roles, and on connections a server opens to a
//! listener, over TLS and HTTPS.
//!
//! The part of the server is played by this library's own client: a KMIP
//! server that sends requests is a client for as long as it does.

mod certificates;
mod fake;
mod fips;
mod returning;
mod servers;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use certificates::Certificates;
use kmipkit::client::CallOptions;
use kmipkit::codec::Naming;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::message::{
    RequestBatchItem, RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::protocol::operations::{
    NotifyRequest, Payload, PutRequest, SetEndpointRoleRequest, SetEndpointRoleResponse,
};
use kmipkit::s2c::{self, End, Handler, Refusal};
use kmipkit::spec::{
    CryptographicAlgorithm, EndpointRole, Operation, PutFunction, QueryFunction, ResultReason, Tag,
};
use kmipkit::transport::listener::{self, Connection, Listener, ListenerConfig};
use kmipkit::transport::tls::{TlsConfig, TlsDetails, TlsTransport, TlsVersion};
use kmipkit::transport::{self, Encoding, Responder, Transport};
use kmipkit::vendors::cosmian;
use kmipkit::{Client, Error, ErrorKind, Version, ttlv};
use openssl::pkey::PKey;
use openssl::ssl::{SslConnector, SslMethod, SslStream, SslVerifyMode, SslVersion};
use openssl::x509::X509;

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
    client.put("key-1", put("key-1").object).send().unwrap();
    match client.send(&put("refused")) {
        Err(Error::Server {
            reason, message, ..
        }) => {
            assert_eq!(reason.unwrap(), ResultReason::PermissionDenied);
            assert_eq!(message.as_deref(), Some("not that one"));
        }
        other => panic!("{other:?}"),
    }
    client
        .notify("key-1", [Attribute::CryptographicLength(256)])
        .with(|request| request.deleted_attributes.push(Tag::Name.into()))
        .send()
        .unwrap();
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
        message_extensions: Vec::new(),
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

/// The roles were exchanged before the answer that could not be written.
#[test]
fn an_answer_that_cannot_be_written_does_not_say_that_nothing_was_sent() {
    struct Unwritable;
    impl Transport for Unwritable {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
            Ok(role_accepted(request, EndpointRole::Server))
        }
        fn responder(&mut self) -> Option<&mut dyn Responder> {
            Some(self)
        }
    }
    impl Responder for Unwritable {
        fn receive(&mut self) -> Result<Option<Vec<u8>>, transport::Error> {
            Ok(Some(Vec::new()))
        }
        fn reply(&mut self, _: &[u8]) -> Result<(), transport::Error> {
            Err(transport::Error::Encoding("U+0001".into()))
        }
    }
    let mut client = Client::over(Unwritable, Version::V3_0);
    let error = client.serve(&mut Recorder::default()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidRequest, "{error}");
    assert!(!error.nothing_was_sent(), "{error}");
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
/// its port and what each connection ended with. At `localhost`, as its clients
/// connect: on Windows it is `::1` first, and one that listens at `127.0.0.1`
/// alone costs them two seconds for each connection.
fn listen(
    config: ListenerConfig,
    handler: Recorder,
) -> (u16, mpsc::Receiver<Result<End, transport::Error>>) {
    let listener = Listener::bind("localhost:0", &config).unwrap();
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
        Err(transport::Error::Configuration(reason) | transport::Error::Setting { reason, .. }) => {
            reason
        }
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
    let anyone = identity().insecure_accept_anyone();
    assert!(identity().verifies_clients() && !anyone.verifies_clients());
    let open = Listener::bind("127.0.0.1:0", &anyone).unwrap();
    assert!(format!("{open:?}").contains("127.0.0.1"));
    assert!(!format!("{:?}", identity()).contains("PRIVATE"));
}

/// A wait of zero is over before it starts, and what the system says of it
/// names no setting.
#[test]
fn a_listener_with_a_time_limit_of_zero_is_refused() {
    let certificates = Certificates::new();
    let zero = Some(Duration::ZERO);
    let config = || listener_config(&certificates);
    for (name, config) in [
        ("timeout", config().timeout(zero)),
        ("handshake_timeout", config().handshake_timeout(zero)),
        ("message_timeout", config().message_timeout(zero)),
    ] {
        match Listener::bind("127.0.0.1:0", &config) {
            Err(transport::Error::Configuration(reason)) => {
                assert!(
                    reason.starts_with(&format!("the {name} is zero")),
                    "{reason}"
                );
            }
            other => panic!("{name}: {other:?}"),
        }
    }
    // Not of `accept`: it takes who is already there.
    let listener = Listener::bind("127.0.0.1:0", &config().accept_timeout(zero)).unwrap();
    assert!(listener::is_accept_timeout(&listener.accept().unwrap_err()));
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
        Err(transport::Error::Setting { setting, reason }) => {
            assert_eq!(setting, "key_passphrase");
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

/// The bytes after a request of another protocol, or after one that two
/// readers could end in two places, would be read as the next one.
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
    let large = format!("Content-Length: {}", usize::MAX);
    let large = format!("POST /kmip HTTP/1.1\r\n{large}\r\n\r\n");
    for request in [
        &*large,
        "POST /kmip GARBAGE\r\nContent-Length: 0\r\n\r\n",
        "POST /kmip HTTP/1.1\r\nContent-Length : 4\r\n\r\nbody",
        "POST /kmip HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding : chunked\r\n\r\nbody",
        "POST /kmip HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "{\"tag\":\"KeyMaterial\",\"value\":\"0123456789abcdef0123456789abcdef\"}\r\n",
    ] {
        let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
        let address = listener.local_addr().unwrap();
        let receiving = thread::spawn(move || listener.accept().unwrap().receive());
        let mut tls = SslConnector::builder(SslMethod::tls_client()).unwrap();
        tls.set_verify(SslVerifyMode::NONE);
        let tcp = TcpStream::connect(address).unwrap();
        let mut stream = tls.build().connect("localhost", tcp).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        // The other end is told, with nothing else, and it is the last.
        let mut answer = String::new();
        let _ = stream.read_to_string(&mut answer);
        let status = match request == large {
            true => "413 Content Too Large",
            false => "400 Bad Request",
        };
        let head =
            format!("HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n");
        assert!(answer.starts_with(&head), "{request:?}: {answer:?}");
        assert!(answer.ends_with("Connection: close\r\n\r\n"), "{answer:?}");
        let received = receiving.join().unwrap();
        // A message that came without HTTP can have a key: it is not in the error.
        assert!(
            matches!(&received, Err(transport::Error::Http(why)) if !why.contains("89abcdef")),
            "{request:?}: {received:?}"
        );
    }
}

/// Who waits to be told before it sends the body (RFC 9110 §10.1.1) is told
/// to go on, or why not, with nothing of the body read.
#[test]
fn a_client_that_expects_100_continue_is_told() {
    let certificates = Certificates::new();
    let config = listener_config(&certificates).https();
    let head = |target: &str, media: &str, length: usize| {
        format!(
            "POST {target} HTTP/1.1\r\nContent-Type: {media}\r\nContent-Length: {length}\r\n\
             Expect: 100-Continue\r\n\r\n"
        )
    };
    let item = RequestBatchItem::new(Operation::Query, Vec::new());
    let whole = RequestMessage::new(Version::V2_1, vec![item]).encode();
    let whole = ttlv::encode(&whole.unwrap()).unwrap();
    let ttlv = "application/octet-stream";

    let (mut connection, mut peer) = connected(&certificates, &config);
    let body = whole.clone();
    let sending = thread::spawn(move || {
        for _ in 0..2 {
            peer.write_all(head("/kmip", ttlv, body.len()).as_bytes())
                .unwrap();
            // The body goes only once this has come.
            let mut told = [0; 25];
            peer.read_exact(&mut told).unwrap();
            assert_eq!(&told, b"HTTP/1.1 100 Continue\r\n\r\n");
            peer.write_all(&body).unwrap();
        }
        peer
    });
    for _ in 0..2 {
        assert_eq!(connection.receive().unwrap().unwrap(), whole);
    }
    let _peer = sending.join().unwrap();

    for (target, media, length, status) in [
        ("/other", ttlv, 8, "404 Not Found"),
        ("/kmip", "text/plain", 8, "415 Unsupported Media Type"),
        ("/kmip", ttlv, usize::MAX, "413 Content Too Large"),
    ] {
        let (mut connection, mut peer) = connected(&certificates, &config);
        peer.write_all(head(target, media, length).as_bytes())
            .unwrap();
        let receiving = thread::spawn(move || connection.receive());
        let mut answer = String::new();
        let _ = peer.read_to_string(&mut answer);
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status}\r\n")),
            "{answer:?}"
        );
        assert!(answer.ends_with("Connection: close\r\n\r\n"), "{answer:?}");
        assert_eq!(receiving.join().unwrap().is_err(), length > 8);
    }
}

/// A text that cannot be read is a 400 the program does not hear of, or, if it
/// asks to, an error it answers in the encoding of the request. The connection
/// goes on after both.
#[test]
fn common_listener_that_reads_what_it_cannot() {
    let certificates = Certificates::new();
    let post = |media: &str, body: &[u8]| {
        let length = body.len();
        let head = format!(
            "POST /kmip HTTP/1.1\r\nContent-Type: {media}\r\nContent-Length: {length}\r\n\r\n"
        );
        [head.as_bytes(), body].concat()
    };
    let item = RequestBatchItem::new(Operation::Query, Vec::new());
    let whole = RequestMessage::new(Version::V2_1, vec![item]).encode();
    let whole = ttlv::encode(&whole.unwrap()).unwrap();
    for hand_over in [false, true] {
        let config = listener_config(&certificates)
            .https()
            .hand_over_unreadable(hand_over);
        let (mut connection, mut peer) = connected(&certificates, &config);
        assert_eq!(connection.encoding(), Encoding::Ttlv);
        peer.write_all(&post("application/json", b"{\"secret\": 1"))
            .unwrap();
        peer.write_all(&post("text/xml", b"<A")).unwrap();
        peer.write_all(&post("application/octet-stream", &whole))
            .unwrap();
        let mut answers = Vec::new();
        if hand_over {
            for encoding in [Encoding::Json, Encoding::Xml] {
                let error = connection.receive().unwrap_err();
                assert!(
                    matches!(&error, transport::Error::DecodeText { encoding: of, answer: None, .. } if *of == encoding),
                    "{error:?}"
                );
                assert!(
                    !format!("{error:?} {error}").contains("secret"),
                    "{error:?}"
                );
                assert_eq!(connection.encoding(), encoding);
                if encoding == Encoding::Xml {
                    // What XML cannot write is not sent, and another can be.
                    let text = ttlv::Value::TextString("\u{1}".into());
                    let text = ttlv::encode(&ttlv::Ttlv::new(Tag::ResultMessage, text)).unwrap();
                    let error = connection.reply(&text).unwrap_err();
                    assert!(matches!(error, transport::Error::Encoding(_)), "{error:?}");
                }
                connection.reply(&whole).unwrap();
                answers.push(format!(
                    "200 OK\r\nContent-Type: {}",
                    encoding.content_type()
                ));
            }
        } else {
            answers = vec!["400 Bad Request\r\nContent-Type: text/plain".to_string(); 2];
        }
        assert_eq!(connection.receive().unwrap().unwrap(), whole);
        assert_eq!(connection.encoding(), Encoding::Ttlv);
        drop(connection);
        let mut read = Vec::new();
        let _ = peer.read_to_end(&mut read);
        let read = String::from_utf8(read).unwrap();
        let read = read.strip_prefix("HTTP/1.1 ").expect("an answer");
        let heads: Vec<_> = read.split("HTTP/1.1 ").collect();
        assert_eq!(heads.len(), 2, "{read}");
        for (head, answer) in heads.iter().zip(&answers) {
            assert!(head.starts_with(answer.as_str()), "{head}");
        }
    }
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
    let listener = Listener::bind("localhost:0", config).unwrap();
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
        matches!(&error, transport::Error::Setting { setting: "cipher_list", reason }
            if reason.contains("cipher list")),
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
        .cipher_suites("TLS_AES_128_CCM_SHA256:TLS_AES_256_GCM_SHA384");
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
    // docs/fips.md: some of its configurations refuse them.
    if fips::refuses("the suites of TLS 1.2 with RSA key transport") {
        return;
    }
    let config = default
        .cipher_list("AES256-SHA256:AES128-SHA256")
        .cipher_suites("TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384");
    for suite in ["AES256-SHA256", "AES128-SHA256"] {
        agreed(&config, &client(suite), "TLSv1.2", suite);
    }
}

/// A socket that, once `pause` is set, writes a byte at a time and waits
/// after each: the bytes of the connection, whatever TLS puts in them.
#[derive(Debug)]
struct Trickling {
    tcp: TcpStream,
    pause: Option<Duration>,
}

impl Read for Trickling {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.tcp.read(buffer)
    }
}

impl Write for Trickling {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let Some(pause) = self.pause else {
            return self.tcp.write(bytes);
        };
        let written = self.tcp.write(&bytes[..1])?;
        thread::sleep(pause);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// The header of a balancer is read before the handshake, which goes on from the
/// next byte; one that does not come whole, or in time, is an error.
#[test]
fn common_listener_behind_a_balancer() {
    let certificates = Certificates::new();
    for (what, answers) in [
        ("balanced", "200:application/octet-stream"),
        ("cut", "closed"),
        ("slow", "closed"),
    ] {
        let mut config = listener_config(&certificates).https();
        if what == "slow" {
            config = config.handshake_timeout(Some(Duration::from_millis(300)));
        }
        let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
        let port = listener.local_addr().unwrap().port();
        let its = certificates.clone();
        let posting = thread::spawn(move || servers::post_to(&its, port, what));
        let mut incoming = listener.incoming().unwrap();
        assert_eq!(incoming.stream().local_addr().unwrap().port(), port);
        incoming.read_exact(&mut []).unwrap();
        let mut start = [0; 16];
        let read = incoming.read_exact(&mut start);
        if what == "balanced" {
            read.unwrap();
            assert_eq!(start, servers::PROXY_HEADER[..16]);
            let mut rest = vec![0; usize::from(u16::from_be_bytes([start[14], start[15]]))];
            incoming.read_exact(&mut rest).unwrap();
            assert_eq!(rest, servers::PROXY_HEADER[16..]);
            let mut connection = incoming.handshake().unwrap();
            let end = s2c::serve(&mut connection, &mut Recorder::default()).unwrap();
            assert_eq!(end, End::Closed);
        } else {
            let error = read.unwrap_err();
            let kind = match what {
                "cut" => std::io::ErrorKind::UnexpectedEof,
                _ => std::io::ErrorKind::TimedOut,
            };
            assert!(
                matches!(&error, transport::Error::Io(error) if error.kind() == kind),
                "{error:?}"
            );
            assert!(!listener::is_accept_timeout(&error));
            drop(incoming);
        }
        assert_eq!(posting.join().unwrap(), answers);
    }
}

/// The time of the handshake is one for what is read before it and for itself.
#[test]
fn what_is_read_before_the_tls_takes_the_time_of_the_handshake() {
    let certificates = Certificates::new();
    let limit = Duration::from_millis(600);
    let config = listener_config(&certificates).handshake_timeout(Some(limit));
    let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
    let mut silent = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut incoming = listener.incoming().unwrap();
    let started = Instant::now();
    let sending = thread::spawn(move || {
        thread::sleep(limit / 2);
        silent.write_all(b"b").unwrap();
        silent
    });
    incoming.read_exact(&mut [0]).unwrap();
    let error = incoming.handshake().unwrap_err();
    assert!(matches!(error, transport::Error::Handshake(_)), "{error:?}");
    assert!(started.elapsed() < limit * 3 / 2, "{:?}", started.elapsed());
    drop(sending.join().unwrap());
}

/// What a balancer sends before the TLS is read from the connection, and the
/// handshake goes on from the next byte.
#[test]
fn what_comes_before_the_tls_can_be_read() {
    let certificates = Certificates::new();
    let listener = Listener::bind("127.0.0.1:0", &listener_config(&certificates)).unwrap();
    let mut tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let from = tcp.local_addr().unwrap();
    let accepting = thread::spawn(move || {
        let incoming = listener.incoming().unwrap();
        let mut before = [0; 6];
        incoming.stream().read_exact(&mut before).unwrap();
        (before, incoming.handshake().unwrap())
    });
    tcp.write_all(b"before").unwrap();
    let mut tls = SslConnector::builder(SslMethod::tls_client()).unwrap();
    tls.set_verify(SslVerifyMode::NONE);
    let certificate = X509::from_pem(&certificates.client.certificate_pem()).unwrap();
    tls.set_certificate(&certificate).unwrap();
    let key = PKey::private_key_from_pem(&certificates.client.key_pem()).unwrap();
    tls.set_private_key(&key).unwrap();
    let mut peer = tls.build().connect("localhost", tcp).unwrap();
    let (before, mut connection) = accepting.join().unwrap();
    assert_eq!(&before, b"before");
    assert_eq!(connection.peer_addr().unwrap(), from);
    let sent = notify_message(false);
    peer.write_all(&sent).unwrap();
    assert_eq!(connection.receive().unwrap(), Some(sent));
}

/// A client that comes back, with a TLS session of another server to offer, is
/// let in, by a whole handshake: its certificate is looked at each time.
#[test]
fn common_listener_whose_client_comes_back() {
    let certificates = Certificates::new();
    let config = listener_config(&certificates).https();
    let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
    let port = listener.local_addr().unwrap().port();
    let presented = certificates.client.certificate.to_der().unwrap();
    let mut went = Vec::new();
    for session in returning::SESSIONS {
        let its = certificates.clone();
        let coming = thread::spawn(move || returning::come_back(&its, port, session));
        let served = ["first", "second"].map(|_| {
            let mut connection = listener.accept().map_err(|error| error.to_string())?;
            let end = s2c::serve(&mut connection, &mut Recorder::default());
            end.map_err(|error| error.to_string())?;
            Ok::<_, String>(connection.peer_certificate().as_ref() == Some(&presented))
        });
        went.push((session, served, coming.join().unwrap()));
    }
    let answers = "200:application/octet-stream 200:application/octet-stream";
    let good = [Ok(true), Ok(true)];
    assert!(
        went.iter()
            .all(|(_, served, answered)| *served == good && answered == answers),
        "{went:#?}"
    );
}

/// The servers of the tests, which every language is tried against, let it in too.
#[test]
fn a_client_comes_back_to_the_servers_of_the_tests() {
    let certificates = Certificates::new();
    let (port, _) = servers::serve_https(&certificates, servers::Reply::KeepAlive);
    assert_eq!(
        returning::come_back(&certificates, port, "ticket-1.3"),
        "200:application/octet-stream 200:application/octet-stream"
    );
}

/// What a listener with `config` does with a client that posts a *Query* (`what` of
/// [`servers::post_to`]): the answer the client had, and the failure of the listener.
fn posted(
    certificates: &Certificates,
    listener: &Listener,
    what: &'static str,
) -> (String, Option<transport::Error>) {
    let port = listener.local_addr().unwrap().port();
    let its = certificates.clone();
    let posting = thread::spawn(move || servers::post_to(&its, port, what));
    let served = listener
        .accept()
        .and_then(|mut connection| s2c::serve(&mut connection, &mut Recorder::default()));
    (posting.join().unwrap(), served.err())
}

/// A listener that is told the names of its servers lets in nobody else, although
/// the authority signed its certificate.
#[test]
fn common_listener_that_knows_its_servers() {
    let certificates = Certificates::new();
    let config = |names: &[&str]| {
        names
            .iter()
            .fold(listener_config(&certificates).https(), |config, name| {
                config.server_name(*name)
            })
    };
    let listening =
        |names: &[&str]| Listener::bind("127.0.0.1:0", &config(names).allow_common_name());
    // The client has a Common Name and no host name. Any of the names is enough.
    for names in [&[][..], &["client"], &["kms.example.com", "client"]] {
        let (answer, failure) = posted(&certificates, &listening(names).unwrap(), "once");
        assert_eq!(answer, "200:application/octet-stream", "{failure:?}");
    }
    let listener = listening(&["kms.example.com", "192.0.2.1"]).unwrap();
    let (answer, failure) = posted(&certificates, &listener, "once");
    assert_eq!(answer, "closed");
    assert!(
        matches!(&failure, Some(transport::Error::Handshake(why))
            if why.to_lowercase().contains("hostname mismatch")),
        "{failure:?}"
    );
    // An address is never looked for in it, so the way out is not to allow it.
    let listener = Listener::bind("127.0.0.1:0", &config(&["192.0.2.1"])).unwrap();
    let (_, failure) = posted(&certificates, &listener, "once");
    let failure = failure.expect("it is not accepted").to_string();
    assert!(!failure.contains("Subject Alternative Name"), "{failure}");
    // Unless it is allowed, the Common Name does not count.
    let listener = Listener::bind("127.0.0.1:0", &config(&["client"])).unwrap();
    let (answer, failure) = posted(&certificates, &listener, "once");
    assert_eq!(answer, "closed");
    let failure = failure.expect("it is not accepted").to_string();
    assert!(failure.contains("Subject Alternative Name"), "{failure}");
    // The host names of a certificate, and not its Common Name beside them.
    let named = |name: &str| Certificates {
        client: certificates::identity("client", Some(&certificates.authority), Some(name)),
        ..certificates.clone()
    };
    for (has, expected, enters) in [
        ("kms.example.com", "kms.example.com", true),
        ("*.example.com", "kms.example.com", true),
        ("k*.example.com", "kms.example.com", false),
        ("kms.example.com", "client", false),
        ("kms.example.com", "example.com", false),
    ] {
        let (answer, _) = posted(&named(has), &listening(&[expected]).unwrap(), "once");
        assert_eq!(answer != "closed", enters, "{has} for {expected}");
    }
    // Who signed the certificate is looked at all the same.
    let stranger = Certificates::new();
    let (answer, _) = posted(&stranger, &listening(&["client"]).unwrap(), "once");
    assert_eq!(answer, "closed");
    let empty = listening(&["client", ""]).unwrap_err();
    assert!(empty.to_string().contains("server name"), "{empty}");
}

/// A listener with revocation lists lets in nobody who is in one, and reads those of
/// a file again for each connection.
#[test]
fn common_listener_that_looks_for_what_was_revoked() {
    let certificates = Certificates::new();
    let list = |revoked: &[&certificates::Identity], days| {
        certificates.authority.revocation_list(revoked, days)
    };
    let (none, with_client) = (list(&[], 7), list(&[&certificates.client], 7));
    let good = "200:application/octet-stream";
    let config = || listener_config(&certificates).https();
    let bind = |config: &ListenerConfig| Listener::bind("127.0.0.1:0", config);
    let refused = |listener: &Listener, why: &str| {
        let (answer, failure) = posted(&certificates, listener, "once");
        assert_eq!(answer, "closed", "{why}");
        assert!(
            matches!(&failure, Some(transport::Error::Handshake(said)) if said.contains(why)),
            "{why}: {failure:?}"
        );
    };

    let listener = bind(&config().crl_pem(none.clone())).unwrap();
    assert_eq!(posted(&certificates, &listener, "once").0, good);
    let listener = bind(&config().crl_pem(with_client.clone())).unwrap();
    refused(&listener, "certificate revoked");

    let file = std::env::temp_dir().join(format!("kmipkit-listener-{}.crl", std::process::id()));
    let write = |list: &[u8]| std::fs::write(&file, list).unwrap();
    write(&none);
    let listener = bind(&config().crl_file(&file)).unwrap();
    assert_eq!(posted(&certificates, &listener, "once").0, good);
    write(&with_client);
    refused(&listener, "certificate revoked");
    // What cannot be looked at lets nobody in, and the listener goes on.
    write(&list(&[], -1));
    refused(&listener, "CRL has expired");
    write(b"");
    refused(&listener, "there is no list in PEM");
    std::fs::remove_file(&file).unwrap();
    refused(&listener, "cannot read the file");
    write(&none);
    assert_eq!(posted(&certificates, &listener, "once").0, good);
    // By `incoming` too.
    write(&with_client);
    let port = listener.local_addr().unwrap().port();
    let its = certificates.clone();
    let posting = thread::spawn(move || servers::post_to(&its, port, "once"));
    let error = listener.incoming().unwrap().handshake().unwrap_err();
    assert!(error.to_string().contains("certificate revoked"), "{error}");
    assert_eq!(posting.join().unwrap(), "closed");
    std::fs::remove_file(&file).unwrap();

    // When binding, and a list where nobody would look at it.
    let setting = |config: ListenerConfig| match bind(&config) {
        Err(transport::Error::Setting { setting, .. }) => setting,
        other => panic!("{other:?}"),
    };
    assert_eq!(setting(config().crl_file(&file)), "crl_file");
    assert_eq!(setting(config().crl_pem("")), "crl_pem");
    let both = [certificates.authority.certificate_pem(), none].concat();
    assert_eq!(setting(config().ca_pem(both.clone())), "ca_pem");
    // For a client too. The error has the name of the file and nothing in it.
    std::fs::write(&file, &both).unwrap();
    let client = certificates.config().ca_file(&file).check().unwrap_err();
    std::fs::remove_file(&file).unwrap();
    let said = client.to_string();
    assert!(said.contains(&file.display().to_string()), "{said}");
    assert!(
        said.contains("take it out") && !said.contains("BEGIN"),
        "{said}"
    );
}

/// A handler may say that the connection is of no more use: what the server sends
/// after that answer is not read.
#[test]
fn a_handler_ends_the_connection_after_an_answer() {
    struct Once(usize);
    impl Handler for Once {
        fn over(&self) -> bool {
            self.0 == 1
        }
        fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
            Ok(())
        }
        fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
            self.0 += 1;
            Ok(())
        }
    }
    let certificates = Certificates::new();
    let (mut connection, mut peer) = connected(&certificates, &listener_config(&certificates));
    peer.write_all(&notify_message(false)).unwrap();
    peer.write_all(&notify_message(false)).unwrap();
    let mut handler = Once(0);
    let end = s2c::serve(&mut connection, &mut handler).unwrap();
    assert_eq!((end, handler.0), (End::Closed, 1));
}

/// Whether it was told of a message.
#[derive(Default)]
struct Told(bool);

impl Handler for Told {
    fn on_message(&mut self, _: Version) {
        self.0 = true;
    }

    fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
        Ok(())
    }

    fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
        Ok(())
    }
}

/// A request of more items than the listener takes is answered, and is not the
/// program's to see.
#[test]
fn common_listener_that_takes_so_many_items() {
    let certificates = Certificates::new();
    for (most, heard) in [(2, false), (0, true)] {
        let mut limits = ttlv::Limits::default();
        limits.max_message_items = most;
        let config = listener_config(&certificates).https().limits(limits);
        let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
        let port = listener.local_addr().unwrap().port();
        let its = certificates.clone();
        let posting = thread::spawn(move || servers::post_to(&its, port, "once"));
        let mut told = Told::default();
        s2c::serve(&mut listener.accept().unwrap(), &mut told).unwrap();
        assert_eq!(posting.join().unwrap(), "200:application/octet-stream");
        assert_eq!(told.0, heard);
    }
}

/// A server that connects and says nothing holds no other, and past the limit it is
/// the one that comes after that is closed.
#[test]
fn common_listener_that_nobody_holds() {
    let certificates = Certificates::new();
    let config = || {
        listener_config(&certificates)
            .https()
            .accept_timeout(Some(Duration::from_millis(300)))
    };
    let listener = Listener::bind("127.0.0.1:0", &config()).unwrap();
    let started = Instant::now();
    let port = listener.local_addr().unwrap().port();
    let its = certificates.clone();
    let posting = thread::spawn(move || servers::post_to(&its, port, "silent"));
    let mut connection = loop {
        match listener.accept() {
            Err(error) if listener::is_accept_timeout(&error) => continue,
            accepted => break accepted.unwrap(),
        }
    };
    let end = s2c::serve(&mut connection, &mut Recorder::default()).unwrap();
    assert_eq!(end, End::Closed);
    assert_eq!(posting.join().unwrap(), "200:application/octet-stream");
    // The handshake of the silent one has 10 seconds.
    assert!(started.elapsed() < Duration::from_secs(5));

    for config in [
        config().max_handshakes(1),
        config().max_handshakes_per_address(1),
    ] {
        let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
        let port = listener.local_addr().unwrap().port();
        let its = certificates.clone();
        let posting = thread::spawn(move || servers::post_to(&its, port, "silent"));
        while !posting.is_finished() {
            // Its time ends, or the handshake of the one that says nothing does.
            let error = listener.accept().unwrap_err();
            assert!(
                listener::is_accept_timeout(&error)
                    || matches!(error, transport::Error::Handshake(_)),
                "{error:?}"
            );
        }
        assert_eq!(posting.join().unwrap(), "closed");
        // The silent one is gone, and its place is free again.
        while !listener::is_accept_timeout(&listener.accept().unwrap_err()) {}
        let (answer, failure) = posted(&certificates, &listener, "once");
        assert_eq!(answer, "200:application/octet-stream", "{failure:?}");
    }
}

/// Every [`listener::Incoming`] has its place until its handshake ends or it is
/// dropped.
#[test]
fn what_the_program_has_not_shaken_hands_with_counts() {
    let certificates = Certificates::new();
    let config = listener_config(&certificates)
        .max_handshakes_per_address(2)
        .accept_timeout(Some(Duration::from_millis(200)));
    let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
    let address = listener.local_addr().unwrap();
    let connect = || TcpStream::connect(address).unwrap();
    let _peers = [connect(), connect()];
    let (first, second) = (listener.incoming().unwrap(), listener.incoming().unwrap());
    let mut third = connect();
    third
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let error = listener.incoming().unwrap_err();
    assert!(listener::is_accept_timeout(&error), "{error:?}");
    // Closed, not left to wait.
    assert!(matches!(third.read(&mut [0]), Ok(0) | Err(_)));
    drop(first);
    let _peer = connect();
    let _incoming = listener.incoming().unwrap();
    drop(second);
}

/// The time of `accept` is for somebody to connect: the handshake of who did has its
/// own, which stops while nobody is in `accept`.
#[test]
fn accept_waits_for_the_handshake_of_who_connected_in_its_time() {
    let certificates = Certificates::new();
    let config = listener_config(&certificates)
        .handshake_timeout(Some(Duration::from_secs(8)))
        .accept_timeout(Some(Duration::from_millis(200)));
    let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
    let address = listener.local_addr().unwrap();
    let shake = |tcp: TcpStream, after| {
        let mut tls = SslConnector::builder(SslMethod::tls_client()).unwrap();
        tls.set_verify(SslVerifyMode::NONE);
        let its = &certificates.client;
        tls.set_certificate(&its.certificate).unwrap();
        tls.set_private_key(&its.key).unwrap();
        let connector = tls.build();
        thread::spawn(move || {
            thread::sleep(after);
            connector.connect("localhost", tcp).is_ok()
        })
    };
    let connect = || TcpStream::connect(address).unwrap();

    let slow = shake(connect(), Duration::from_secs(3));
    listener.accept().unwrap();
    assert!(slow.join().unwrap());

    // One that waits while the program does something else for longer than its time.
    let first = connect();
    let second = shake(connect(), Duration::ZERO);
    listener.accept().unwrap();
    assert!(second.join().unwrap());
    thread::sleep(Duration::from_secs(9));
    let first = shake(first, Duration::ZERO);
    listener.accept().unwrap();
    assert!(first.join().unwrap());
}

/// Each read of a handshake that `accept` makes has the `timeout`, which counts again
/// from each byte, and the whole of it the `handshake_timeout`.
#[test]
fn a_handshake_beside_others_has_both_times() {
    let certificates = Certificates::new();
    let fails_after = |timeout, handshake, bytes: usize| {
        let config = listener_config(&certificates)
            .timeout(Some(Duration::from_secs(timeout)))
            .handshake_timeout(Some(Duration::from_secs(handshake)));
        let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
        let mut tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let sending = thread::spawn(move || {
            // The start of a TLS record that is never whole.
            for byte in [0x16u8, 0x03, 0x01, 0x40, 0x00].iter().cycle().take(bytes) {
                if tcp.write_all(&[*byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
            tcp
        });
        let started = Instant::now();
        let error = listener.accept().unwrap_err();
        let took = started.elapsed();
        assert!(
            matches!(&error, transport::Error::Handshake(why) if why.contains("in time")),
            "{error:?}"
        );
        drop(listener);
        sending.join().unwrap();
        took
    };
    assert!(fails_after(1, 60, 0) < Duration::from_secs(20));
    assert!(fails_after(3, 5, 100) > Duration::from_millis(4500));
}

/// Closing the listener does not wait for a handshake that `accept` makes.
#[test]
fn a_silent_connection_does_not_hold_the_close() {
    let certificates = Certificates::new();
    let config = || listener_config(&certificates).timeout(None);
    // With no limit of the handshake but the one there always is, and with none.
    hold_the_close(&config());
    hold_the_close(&config().handshake_timeout(None));
}

fn hold_the_close(config: &ListenerConfig) {
    let listener = Arc::new(Listener::bind("127.0.0.1:0", config).unwrap());
    let mut silent = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let accepting = {
        let listener = Arc::clone(&listener);
        thread::spawn(move || listener.accept())
    };
    thread::sleep(Duration::from_millis(200));
    assert!(!accepting.is_finished());
    let closing = Instant::now();
    listener.close();
    let ended = accepting.join().unwrap();
    assert!(
        matches!(ended, Err(transport::Error::ListenerClosed)),
        "{ended:?}"
    );
    assert!(closing.elapsed() < Duration::from_secs(5));
    // The other end is told, although the listener is still there.
    silent
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    assert!(matches!(silent.read(&mut [0]), Ok(0) | Err(_)));
    assert!(closing.elapsed() < Duration::from_secs(5));
}

/// A connection that its other end gave up before it was accepted: some systems say
/// so with an error of `accept`, which is none of the listener.
#[test]
fn a_connection_given_up_before_it_is_accepted_is_passed_over() {
    let certificates = Certificates::new();
    let listener = Listener::bind("127.0.0.1:0", &listener_config(&certificates).https()).unwrap();
    let address = listener.local_addr().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap();
    for _ in 0..3 {
        runtime.block_on(async {
            let stream = tokio::net::TcpStream::connect(address).await.unwrap();
            // It ends with a reset, and not with an end.
            stream.set_zero_linger().unwrap();
        });
    }
    let port = address.port();
    let its = certificates.clone();
    let posting = thread::spawn(move || servers::post_to(&its, port, "once"));
    let mut connection = loop {
        match listener.accept() {
            // What Linux gives it as: a connection that fails.
            Err(transport::Error::Handshake(_)) => continue,
            accepted => break accepted.unwrap(),
        }
    };
    s2c::serve(&mut connection, &mut Recorder::default()).unwrap();
    assert_eq!(posting.join().unwrap(), "200:application/octet-stream");
}

/// The limits of a connection can be changed between two requests.
#[test]
fn a_connection_takes_other_limits() {
    let certificates = Certificates::new();
    for https in [false, true] {
        let mut config = listener_config(&certificates);
        if https {
            config = config.https();
        }
        let (mut connection, mut peer) = connected(&certificates, &config);
        let sent = notify_message(https);
        peer.write_all(&sent).unwrap();
        assert!(connection.receive().unwrap().is_some());
        let mut small = ttlv::Limits::default();
        small.max_message_size = 16;
        connection.set_limits(small);
        if https {
            connection.reply(&notify_message(false)).unwrap();
        }
        peer.write_all(&sent).unwrap();
        let refused = connection.receive().unwrap_err();
        assert!(
            matches!(
                refused,
                transport::Error::Framing(_) | transport::Error::Http(_)
            ),
            "{refused:?}"
        );
    }
}

/// A connection to a listener with `config`, from both ends.
fn connected(
    certificates: &Certificates,
    config: &ListenerConfig,
) -> (Connection, SslStream<Trickling>) {
    let listener = Listener::bind("127.0.0.1:0", config).unwrap();
    let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    tcp.set_nodelay(true).unwrap();
    let accepting = thread::spawn(move || listener.accept().unwrap());
    let mut tls = SslConnector::builder(SslMethod::tls_client()).unwrap();
    tls.set_verify(SslVerifyMode::NONE);
    let certificate = X509::from_pem(&certificates.client.certificate_pem()).unwrap();
    tls.set_certificate(&certificate).unwrap();
    let key = PKey::private_key_from_pem(&certificates.client.key_pem()).unwrap();
    tls.set_private_key(&key).unwrap();
    let socket = Trickling { tcp, pause: None };
    let peer = tls.build().connect("localhost", socket).unwrap();
    (accepting.join().unwrap(), peer)
}

/// A *Notify* as a server sends it: in TTLV, or as an HTTP request.
fn notify_message(https: bool) -> Vec<u8> {
    let item = RequestBatchItem::new(
        Operation::Notify,
        notify("key-1").encode(Version::V2_1).unwrap(),
    );
    let message = RequestMessage::new(Version::V2_1, vec![item]);
    let message = ttlv::encode(&message.encode().unwrap()).unwrap();
    if !https {
        return message;
    }
    let mut request = format!(
        "POST /kmip HTTP/1.1\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        message.len()
    )
    .into_bytes();
    request.extend_from_slice(&message);
    request
}

fn is_too_slow(error: &transport::Error) -> bool {
    error.to_string().ends_with("a message took longer than 1s")
}

/// Whoever sends a byte now and then, each well within the timeout of a
/// read, holds the connection no longer than a message may take: by TLS
/// records of a byte, and by a record whose bytes trickle, of which TLS
/// gives nothing.
#[test]
fn a_message_has_a_deadline_however_its_bytes_are_spread() {
    let certificates = Certificates::new();
    let base = || {
        listener_config(&certificates)
            .timeout(Some(Duration::from_secs(60)))
            .message_timeout(Some(Duration::from_secs(1)))
    };
    for (config, https) in [(base(), false), (base().https(), true)] {
        for trickling_record in [false, true] {
            let (mut connection, mut peer) = connected(&certificates, &config);
            let sending = thread::spawn(move || {
                let pause = Duration::from_millis(100);
                let message = notify_message(https);
                if trickling_record {
                    peer.get_mut().pause = Some(pause);
                    let _ = peer.write_all(&message);
                } else {
                    for byte in message {
                        if peer.write_all(&[byte]).is_err() {
                            break;
                        }
                        thread::sleep(pause);
                    }
                }
            });
            let started = Instant::now();
            let error = connection.receive().unwrap_err();
            let took = started.elapsed();
            assert!(is_too_slow(&error), "{error:?}");
            assert!(took >= Duration::from_millis(900), "{took:?}");
            assert!(took < Duration::from_secs(15), "{took:?}");
            // The connection is cut, not only the call: the sender sees it.
            sending.join().unwrap();

            let error = Error::Transport(error);
            assert_eq!(error.kind(), ErrorKind::Timeout);
            assert_eq!(
                error.to_string(),
                "KMIPKit: a message did not pass whole in time"
            );
            assert!(error.hint().unwrap().contains("message_timeout"));
        }
    }
}

/// The time of a message is of its own: neither what the connection waits
/// for it, nor the line break after the one before, counts.
#[test]
fn a_slow_but_honest_sender_is_served() {
    let certificates = Certificates::new();
    let config = listener_config(&certificates)
        .timeout(Some(Duration::from_secs(60)))
        .message_timeout(Some(Duration::from_secs(4)));

    let (mut connection, mut peer) = connected(&certificates, &config);
    let message = notify_message(false);
    let sent = message.clone();
    let sending = thread::spawn(move || {
        for part in sent.chunks(sent.len().div_ceil(4)) {
            peer.write_all(part).unwrap();
            thread::sleep(Duration::from_millis(200));
        }
        // Idle for longer than a message may take.
        thread::sleep(Duration::from_secs(5));
        peer.write_all(&sent).unwrap();
        peer
    });
    assert_eq!(connection.receive().unwrap().unwrap(), message);
    assert_eq!(connection.receive().unwrap().unwrap(), message);
    drop(sending.join().unwrap());

    let (mut connection, mut peer) = connected(&certificates, &config.encoding(Encoding::Json));
    let text = {
        let tree = ttlv::decode(&message).unwrap();
        kmipkit::codec::json::encode(&tree).unwrap()
    };
    let sending = thread::spawn(move || {
        peer.write_all(text.as_bytes()).unwrap();
        thread::sleep(Duration::from_millis(300));
        peer.write_all(b"\r\n").unwrap();
        thread::sleep(Duration::from_secs(5));
        peer.write_all(text.as_bytes()).unwrap();
        peer
    });
    assert_eq!(connection.receive().unwrap().unwrap(), message);
    assert_eq!(connection.receive().unwrap().unwrap(), message);
    drop(sending.join().unwrap());
}

/// Whoever takes nothing of its answer holds the connection no longer
/// either, nor does letting go of it wait for the other end.
#[test]
fn an_answer_nobody_takes_has_the_same_deadline() {
    let certificates = Certificates::new();
    let config = listener_config(&certificates)
        .timeout(None)
        .message_timeout(Some(Duration::from_secs(1)));
    let (mut connection, mut peer) = connected(&certificates, &config);
    peer.write_all(&notify_message(false)).unwrap();
    connection.receive().unwrap().unwrap();
    let started = Instant::now();
    let error = connection.reply(&vec![0; 64 << 20]).unwrap_err();
    drop(connection);
    let took = started.elapsed();
    assert!(is_too_slow(&error), "{error:?}");
    assert!(took < Duration::from_secs(15), "{took:?}");
    drop(peer);
}

#[test]
fn a_connection_is_closed_from_another_thread() {
    let certificates = Certificates::new();
    // Waiting for a request, and in the middle of one, with no limit at all.
    for (https, half) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut config = listener_config(&certificates)
            .timeout(None)
            .message_timeout(None);
        if https {
            config = config.https();
        }
        let (mut connection, mut peer) = connected(&certificates, &config);
        if half {
            peer.write_all(&notify_message(https)[..20]).unwrap();
        }
        let closer = connection.closer();
        let serving = thread::spawn(move || {
            let ended = s2c::serve(&mut connection, &mut Recorder::default());
            (ended, Instant::now(), connection)
        });
        thread::sleep(Duration::from_millis(200));
        assert!(!serving.is_finished(), "nothing was sent yet");
        let closed = Instant::now();
        closer.close();
        let (ended, returned, mut connection) = serving.join().unwrap();
        let took = returned.saturating_duration_since(closed);
        assert!(took < Duration::from_secs(15), "{took:?}");
        let error = ended.unwrap_err();
        assert!(listener::is_closed_here(&error), "{error:?}");

        // So does everything after it, and closing again does nothing.
        closer.close();
        for error in [
            connection.receive().unwrap_err(),
            connection.reply(&[]).unwrap_err(),
        ] {
            assert!(listener::is_closed_here(&error), "{error:?}");
        }
        drop(connection);
        closer.close();

        let error = Error::Transport(error);
        assert_eq!(error.kind(), ErrorKind::Connection);
        assert_eq!(
            error.to_string(),
            "KMIPKit: the connection was closed by this program"
        );
        assert!(error.detail().is_none());
        assert!(error.hint().unwrap().contains("nothing is wrong"));
        // The other end sees it too.
        assert!(!matches!(peer.read(&mut [0; 16]), Ok(read) if read > 0));
    }
}

/// Its own handler too: the answer is not sent, and the error says who closed it.
#[test]
fn a_connection_is_closed_from_its_own_handler() {
    struct Closing(listener::Closer);
    impl Handler for Closing {
        fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
            Ok(())
        }

        fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
            self.0.close();
            Ok(())
        }
    }
    let certificates = Certificates::new();
    let (mut connection, mut peer) = connected(&certificates, &listener_config(&certificates));
    peer.write_all(&notify_message(false)).unwrap();
    let mut handler = Closing(connection.closer());
    let error = s2c::serve(&mut connection, &mut handler).unwrap_err();
    assert!(listener::is_closed_here(&error), "{error:?}");
    assert!(!matches!(peer.read(&mut [0; 16]), Ok(read) if read > 0));
}

/// Nor does an answer that nobody takes keep it from being closed.
#[test]
fn a_connection_that_is_answering_is_closed_from_another_thread() {
    let certificates = Certificates::new();
    let config = listener_config(&certificates)
        .timeout(None)
        .message_timeout(None);
    let (mut connection, mut peer) = connected(&certificates, &config);
    peer.write_all(&notify_message(false)).unwrap();
    connection.receive().unwrap().unwrap();
    let closer = connection.closer();
    let replying = thread::spawn(move || connection.reply(&vec![0; 64 << 20]));
    thread::sleep(Duration::from_millis(500));
    assert!(!replying.is_finished(), "nobody read it yet");
    let closed = Instant::now();
    closer.close();
    let error = replying.join().unwrap().unwrap_err();
    let took = closed.elapsed();
    assert!(took < Duration::from_secs(15), "{took:?}");
    assert!(listener::is_closed_here(&error), "{error:?}");
    drop(peer);
}

/// What a client says of a request, for the logs of both sides, arrives in
/// the header: of a call, and of a batch.
#[test]
fn the_client_correlation_value_arrives() {
    let certificates = Certificates::new();
    let listener = Listener::bind("127.0.0.1:0", &listener_config(&certificates)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let serving = thread::spawn(move || {
        let mut connection = listener.accept().unwrap();
        let mut seen = Vec::new();
        while let Some(request) = connection.receive().unwrap() {
            let message = RequestMessage::decode(&ttlv::decode(&request).unwrap()).unwrap();
            seen.push(message.header.client_correlation_value);
            let reply = s2c::respond(&mut Recorder::default(), &request, 0);
            connection.reply(&reply.message).unwrap();
        }
        seen
    });
    let mut client = Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .version(Version::V2_1)
        .connect()
        .unwrap();
    let call = client
        .query([QueryFunction::QueryOperations])
        .client_correlation_value("order-1");
    assert!(call.preview().unwrap().contains("order-1"));
    call.send().unwrap();
    client.discover_versions().send().unwrap();
    let options = CallOptions::new().client_correlation_value("order-2");
    client.send_with(&notify("key-1"), &options).unwrap();
    let mut batch = client.batch().client_correlation_value("order-3");
    batch.add(&notify("key-1")).unwrap();
    batch.add(&notify("key-2")).unwrap();
    batch.send().unwrap();
    drop(client);
    let seen = serving.join().unwrap();
    let seen: Vec<_> = seen.iter().map(Option::as_deref).collect();
    assert_eq!(
        seen,
        [Some("order-1"), None, Some("order-2"), Some("order-3")]
    );
}
