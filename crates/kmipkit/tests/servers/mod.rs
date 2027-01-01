//! Servers on the loopback interface in front of the fake server
//! (`fake/mod.rs`), for the tests of the synchronous client and of the
//! asynchronous one: KMIP over TLS, over HTTPS, and in JSON or XML straight
//! over TLS. They run on threads of their own until the test process ends.
//!
//! The HTTP server is as small as the client's side of it, but written
//! separately: it checks that requests are what the *HTTPS Profiles* of the
//! KMIP profiles ask for and answers in the ways a real server may (keeping
//! the connection, closing it, in chunks).

#![allow(dead_code)]

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;

use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::spec::Operation;
use kmipkit::transport::{Encoding, Transport};
use kmipkit::{Version, codec, ttlv};
use openssl::ssl::{SslAcceptor, SslConnector, SslMethod, SslStream, SslVerifyMode, SslVersion};

use crate::certificates::Certificates;
use crate::fake::FakeServer;
use crate::fake::line::Line;

/// A server on a loopback port, whose state the test can look at.
pub struct Server {
    pub port: u16,
    pub state: Arc<Mutex<FakeServer>>,
    /// What the client [`OTHER_CLIENT`] has, if it is not that.
    pub others: Arc<Mutex<Option<FakeServer>>>,
    /// How many connections it has accepted.
    pub connections: Arc<AtomicUsize>,
    /// How many of them took up a TLS session of another: only those of a
    /// server that gives sessions ([`serve_accepting`]).
    pub resumed: Arc<AtomicUsize>,
    /// How many of them it has closed.
    closed: Arc<AtomicUsize>,
    /// How many more answers it will lose.
    losing: Arc<AtomicUsize>,
    /// How many it will still give before.
    giving: Arc<AtomicUsize>,
}

impl Server {
    /// The next `answers` requests are performed, and their connections
    /// closed without an answer: what a client cannot tell from a request
    /// that never arrived.
    pub fn lose(&self, answers: usize) {
        self.losing.store(answers, Ordering::SeqCst);
    }

    /// The same, after `given` requests more that are answered.
    pub fn lose_after(&self, given: usize, answers: usize) {
        self.giving.store(given, Ordering::SeqCst);
        self.lose(answers);
    }

    /// Waits until the server has closed `connections` in all.
    pub fn wait_closed(&self, connections: usize) {
        wait_for(&self.closed, connections);
    }
}

/// Waits until the server has counted `many`.
pub fn wait_for(count: &AtomicUsize, many: usize) {
    let started = std::time::Instant::now();
    while count.load(Ordering::SeqCst) < many {
        assert!(started.elapsed().as_secs() < 10, "it is never {many}");
        thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// A free port of the loopback interface, and the connections made to it, in
/// the order they come: at `127.0.0.1` and, on a machine with IPv6, at `::1`.
/// `localhost` is both, a client may try `::1` first, and Windows takes two
/// seconds to say that nobody listens there, at every connection.
pub fn listen() -> (u16, mpsc::IntoIter<TcpStream>) {
    let (port, listeners) = loop {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        match TcpListener::bind(("::1", port)) {
            Ok(other) => break (port, vec![listener, other]),
            // Of another program, which `localhost` would reach.
            Err(error) if error.kind() == ErrorKind::AddrInUse => {}
            Err(_) => break (port, vec![listener]),
        }
    };
    let (sender, connections) = mpsc::channel();
    for listener in listeners {
        let sender = sender.clone();
        thread::spawn(move || {
            for connection in listener.incoming().flatten() {
                if sender.send(connection).is_err() {
                    break;
                }
            }
        });
    }
    (port, connections.into_iter())
}

/// A TLS server at [`listen`]'s port that waits `pause` before each handshake and
/// hands each connection to `serve`, on a thread of its own: the port.
pub fn serve_tls(
    certificates: &Certificates,
    pause: std::time::Duration,
    serve: impl Fn(SslStream<TcpStream>) + Clone + Send + 'static,
) -> u16 {
    serve_tls_over(certificates, pause, |tcp| tcp, serve)
}

/// [`serve_tls`] over what `over` makes of each connection.
fn serve_tls_over<S: Read + Write + std::fmt::Debug + Send + 'static>(
    certificates: &Certificates,
    pause: std::time::Duration,
    over: impl Fn(TcpStream) -> S + Send + 'static,
    serve: impl Fn(SslStream<S>) + Clone + Send + 'static,
) -> u16 {
    let acceptor = certificates.acceptor(SslVersion::TLS1_3).build();
    let (port, connections) = listen();
    thread::spawn(move || {
        for tcp in connections {
            thread::sleep(pause);
            let Ok(stream) = acceptor.accept(over(tcp)) else {
                continue;
            };
            let serve = serve.clone();
            thread::spawn(move || serve(stream));
        }
    });
    port
}

/// A connection whose last answer and its end go in one piece, so that whoever has the
/// answer sees that it is the last.
#[derive(Debug)]
struct Ending {
    tcp: TcpStream,
    /// What is kept since it began to end.
    kept: Option<Vec<u8>>,
}

impl Read for Ending {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        self.tcp.read(into)
    }
}

impl Write for Ending {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        match &mut self.kept {
            Some(kept) => kept.write(bytes),
            None => self.tcp.write(bytes),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

impl Drop for Ending {
    fn drop(&mut self) {
        if let Some(kept) = &self.kept {
            let _ = self.tcp.write_all(kept);
        }
    }
}

/// A server over TLS that is at the end of `line`, and closes the connection where
/// it is cut: the port.
pub fn serve_line(certificates: &Certificates, line: &Line) -> u16 {
    serve_lines(certificates, &Arc::new(Mutex::new(line.clone())))
}

/// [`serve_line`] for a test that puts one line after another: each connection is of the
/// one there is when it is opened.
pub fn serve_lines(certificates: &Certificates, current: &Arc<Mutex<Line>>) -> u16 {
    let current = Arc::clone(current);
    serve_tls_over(
        certificates,
        std::time::Duration::ZERO,
        |tcp| Ending { tcp, kept: None },
        move |mut stream| {
            let mut line = current.lock().unwrap().clone();
            while let Some(request) = read_message(&mut stream) {
                let Ok(answer) = line.exchange(&request) else {
                    break;
                };
                let closes = line.closes.load(std::sync::atomic::Ordering::SeqCst);
                if closes {
                    stream.get_mut().kept = Some(Vec::new());
                }
                if stream.write_all(&answer).is_err() || closes {
                    break;
                }
            }
            let _ = stream.shutdown();
            drop(stream);
            line.closes
                .store(false, std::sync::atomic::Ordering::SeqCst);
        },
    )
}

/// Starts a server that serves every connection on a thread of its own and
/// closes each after `requests_per_connection` requests, as a server does
/// with a connection it considers idle. Zero means it never closes one.
pub fn serve(certificates: &Certificates, requests_per_connection: usize) -> Server {
    serve_rewriting(certificates, requests_per_connection, |_, response| {
        response
    })
}

/// A server as [`serve`] makes, that gives TLS sessions and takes them up.
pub fn serve_with_sessions(certificates: &Certificates, tls: SslVersion) -> Server {
    let acceptor = certificates.acceptor_with_sessions(tls).build();
    serve_accepting(move || acceptor.clone(), 0, |_, response| response)
}

/// A server as [`serve`] makes, whose answers name another object than
/// their requests did ([`crate::fake::about_another_object`]): what the
/// tests of `IdentifierCheck` send to.
pub fn serve_other_identifier(certificates: &Certificates) -> Server {
    serve_rewriting(certificates, 0, crate::fake::about_another_object)
}

/// A server as [`serve`] makes, of KMIP 3.0 and with post-quantum keys
/// ([`crate::fake::post_quantum`]), or `None` if this machine has no
/// `openssl` that can do them.
pub fn serve_post_quantum(certificates: &Certificates) -> Option<Server> {
    if !crate::fake::post_quantum::available() {
        return None;
    }
    let server = serve(certificates, 0);
    let mut state = server.state.lock().unwrap();
    state.versions = vec![Version::V3_0];
    state.post_quantum = true;
    drop(state);
    Some(server)
}

/// A server as [`serve_certificates`] makes, of KMIP 3.0, which names every
/// object by a reference ([`crate::fake::FakeServer::refers`]), whose key pairs
/// and signatures are real and whose Encrypt and Decrypt authenticate.
pub fn serve_references(certificates: &Certificates) -> Server {
    let server = serve(certificates, 0);
    let mut state = server.state.lock().unwrap();
    state.versions = vec![Version::V3_0];
    state.issues = true;
    state.stock_certificates(Version::V3_0);
    (state.refers, state.signs_tokens, state.authenticates) = (true, true, true);
    drop(state);
    server
}

/// A server as [`serve_references`] makes, whose links say the *Name* of the
/// object they lead to ([`crate::fake::FakeServer::links_by_name`]).
pub fn serve_links_by_name(certificates: &Certificates) -> Server {
    let server = serve_references(certificates);
    server.state.lock().unwrap().links_by_name = true;
    server
}

/// A server as [`serve`] makes, of KMIP 3.0 and 2.1, whose key pairs and
/// signatures are real ([`crate::fake::jose`]): what the tests of signing
/// tokens send to.
pub fn serve_signing_tokens(certificates: &Certificates) -> Server {
    let server = serve(certificates, 0);
    let mut state = server.state.lock().unwrap();
    state.versions = vec![Version::V3_0, Version::V2_1];
    (state.signs_tokens, state.authenticates) = (true, true);
    drop(state);
    server
}

/// Two servers, of every version, that do as much as this one can and for
/// real where it can: what the programs of `verifications/` run against, the
/// second as the one keys are moved to. Each has the certificate `authority`,
/// for `--issuer`.
pub fn serve_suites(certificates: &Certificates) -> [Server; 2] {
    let server = || {
        let server = serve(certificates, 0);
        let mut state = server.state.lock().unwrap();
        state.versions = vec![Version::V3_0, Version::V2_1, Version::V2_0];
        (state.signs_tokens, state.signs, state.authenticates) = (true, true, true);
        (state.issues, state.computes) = (true, true);
        state.moves = crate::fake::moving::Moves::ExportAndImport;
        state.sends_unreadable_attribute = false;
        state.stock_authority();
        drop(state);
        let mut own = FakeServer::new(&[Version::V3_0, Version::V2_1, Version::V2_0]);
        own.computes = true;
        *server.others.lock().unwrap() = Some(own);
        server
    };
    [server(), server()]
}

/// Runs an example of the crate as a reader does, against the server of
/// `port`, and gives what it prints.
pub fn run_example(name: &str, certificates: &Certificates, port: u16) -> String {
    run_example_with(name, certificates, port, &[])
}

/// [`run_example`], with more variables of the environment.
pub fn run_example_with(
    name: &str,
    certificates: &Certificates,
    port: u16,
    more: &[(&str, String)],
) -> String {
    let output = example_output(name, certificates, port, more);
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).replace("\r\n", "\n");
    assert!(output.status.success(), "{}", text(&output.stderr));
    text(&output.stdout)
}

/// [`run_example_with`], whether it ends well or not.
pub fn example_output(
    name: &str,
    certificates: &Certificates,
    port: u16,
    more: &[(&str, String)],
) -> std::process::Output {
    let folder = std::env::temp_dir().join(format!("kmipkit-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let write = |name: &str, contents: Vec<u8>| {
        std::fs::write(folder.join(name), contents).unwrap();
        folder.join(name)
    };
    let ca = write("ca.pem", certificates.authority.certificate_pem());
    let certificate = write("client.pem", certificates.client.certificate_pem());
    let key = write("client.key", certificates.client.key_pem());
    let wrapping_key = write(
        "wrapping-key.pem",
        crate::fake::wrapping::CLOUD_KEY
            .public_key_to_pem()
            .unwrap(),
    );
    let output = std::process::Command::new(env!("CARGO"))
        .args(["run", "-q", "-p", "kmipkit", "--example", name])
        .env("KMIP_HOST", "localhost")
        .env("KMIP_PORT", port.to_string())
        .env("KMIP_CA", ca)
        .env("KMIP_CERT", certificate)
        .env("KMIP_KEY", key)
        .env("WRAPPING_KEY", wrapping_key)
        .env_remove("KMIP_PROFILE")
        .env_remove("KMIP_CONNECTION")
        .envs(more.iter().map(|(name, value)| (name, value)))
        .output()
        .unwrap();
    std::fs::remove_dir_all(&folder).unwrap();
    output
}

/// The two servers of a transfer ([`crate::fake::moving`]): the source, with
/// some objects of each kind, and the target, with the wrapping key alone.
pub fn serve_transfer(
    certificates: &Certificates,
    moves: crate::fake::moving::Moves,
) -> (Server, Server) {
    use crate::fake::moving;
    let versions = [Version::V2_1];
    let (source, target) = (serve(certificates, 0), serve(certificates, 0));
    *source.state.lock().unwrap() = moving::source(&versions, moves);
    *target.state.lock().unwrap() = moving::with_wrapping_key(&versions, moves, "kek-target");
    for server in [&source, &target] {
        let mut state = server.state.lock().unwrap();
        (state.signs, state.authenticates) = (true, true);
    }
    (source, target)
}

/// A server as [`serve`] makes that is a certificate
/// authority and has some certificates ([`crate::fake::authority`]): what the
/// tests of their expiry and renewal send to.
pub fn serve_certificates(certificates: &Certificates) -> Server {
    let server = serve(certificates, 0);
    let mut state = server.state.lock().unwrap();
    state.issues = true;
    state.stock_certificates(Version::V2_1);
    drop(state);
    server
}

/// A server as [`serve`] makes, whose Encrypt and Decrypt are real, with the
/// KMS key of the vectors of docs/envelope/vectors/suite-2.
pub fn serve_envelope_vectors(certificates: &Certificates) -> Server {
    let server = serve(certificates, 0);
    let mut state = server.state.lock().unwrap();
    state.computes = true;
    state.holds_vector_key();
    drop(state);
    server
}

/// A server as [`serve`] makes, that sends eight bytes nobody asked for
/// after each answer.
pub fn serve_talkative(certificates: &Certificates) -> Server {
    serve_rewriting(certificates, 0, |_, mut response| {
        response.extend([0; 8]);
        response
    })
}

/// A server that reads one request, answers nothing, and is gone: its port is
/// closed before the connection is.
pub fn serve_once(certificates: &Certificates) -> u16 {
    let acceptor = certificates.acceptor(SslVersion::TLS1_3).build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (connection, _) = listener.accept().unwrap();
        let mut stream = acceptor.accept(connection).unwrap();
        read_message(&mut stream).unwrap();
        drop(listener);
    });
    port
}

/// The name in the certificate of a second client.
pub const OTHER_CLIENT: &str = "other";

fn is_other(stream: &SslStream<TcpStream>) -> bool {
    let certificate = stream.ssl().peer_certificate();
    certificate.is_some_and(|certificate| {
        let mut names = certificate.subject_name().entries();
        names.any(|name| name.data().as_slice() == OTHER_CLIENT.as_bytes())
    })
}

/// A server as [`serve`] makes, whose every answer `rewrite` changes, given
/// the request it answers.
fn serve_rewriting(
    certificates: &Certificates,
    requests_per_connection: usize,
    rewrite: fn(&[u8], Vec<u8>) -> Vec<u8>,
) -> Server {
    let acceptor = certificates.acceptor(SslVersion::TLS1_3).build();
    serve_accepting(move || acceptor.clone(), requests_per_connection, rewrite)
}

/// The same, with the TLS that `acceptor` gives for each connection.
pub fn serve_accepting(
    acceptor: impl Fn() -> SslAcceptor + Send + 'static,
    requests_per_connection: usize,
    rewrite: fn(&[u8], Vec<u8>) -> Vec<u8>,
) -> Server {
    let (port, incoming) = listen();
    let state = Arc::new(Mutex::new(FakeServer::new(&[Version::V2_1])));
    let connections = Arc::new(AtomicUsize::new(0));
    let (shared, counter) = (Arc::clone(&state), Arc::clone(&connections));
    let resumed = Arc::<AtomicUsize>::default();
    let taken_up = Arc::clone(&resumed);
    let (closed, losing) = <(Arc<AtomicUsize>, Arc<AtomicUsize>)>::default();
    let (closing, to_lose) = (Arc::clone(&closed), Arc::clone(&losing));
    let giving = Arc::<AtomicUsize>::default();
    let to_give = Arc::clone(&giving);
    let others = Arc::<Mutex<Option<FakeServer>>>::default();
    let of_others = Arc::clone(&others);
    thread::spawn(move || {
        for connection in incoming {
            // Counted before the handshake: a client that connects only to
            // see that the server is there may be gone before it ends.
            counter.fetch_add(1, Ordering::SeqCst);
            let Ok(mut stream) = acceptor().accept(connection) else {
                continue;
            };
            if stream.ssl().session_reused() {
                taken_up.fetch_add(1, Ordering::SeqCst);
            }
            let state = Arc::clone(&shared);
            let (closing, to_lose) = (Arc::clone(&closing), Arc::clone(&to_lose));
            let to_give = Arc::clone(&to_give);
            let of_others = Arc::clone(&of_others);
            thread::spawn(move || {
                let mut served = 0;
                let other = is_other(&stream);
                let answer = |request: &[u8]| match of_others.lock().unwrap().as_mut() {
                    Some(own) if other => own.handle(request),
                    _ => state.lock().unwrap().handle(request),
                };
                while let Some(request) = read_message(&mut stream) {
                    let response = rewrite(&request, answer(&request));
                    if to_give.load(Ordering::SeqCst) > 0 {
                        to_give.fetch_sub(1, Ordering::SeqCst);
                    } else if to_lose.load(Ordering::SeqCst) > 0 {
                        to_lose.fetch_sub(1, Ordering::SeqCst);
                        break;
                    }
                    // A client that stopped waiting is no longer there.
                    if stream.write_all(&response).is_err() {
                        break;
                    }
                    served += 1;
                    if served == requests_per_connection {
                        break;
                    }
                }
                answer_arrives();
                let _ = stream.shutdown();
                drop(stream);
                closing.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    Server {
        port,
        state,
        others,
        connections,
        resumed,
        closed,
        losing,
        giving,
    }
}

pub fn read_message(stream: &mut impl Read) -> Option<Vec<u8>> {
    let mut header = [0; ttlv::HEADER_LEN];
    stream.read_exact(&mut header).ok()?;
    let length = ttlv::message_length(&header, &crate::fake::limits()).ok()?;
    let mut message = vec![0; length];
    message[..ttlv::HEADER_LEN].copy_from_slice(&header);
    stream.read_exact(&mut message[ttlv::HEADER_LEN..]).ok()?;
    Some(message)
}

/// How the test server ends its responses.
#[derive(Clone, Copy)]
pub enum Reply {
    /// With a `Content-Length`, keeping the connection open.
    KeepAlive,
    /// With a `Content-Length`, closing the connection after each one.
    Close,
    /// In chunks.
    Chunked,
    /// Without a length, closing the connection without the TLS notice.
    Abrupt,
    /// As `KeepAlive`, and then the connection is closed all the same,
    /// without a word: what a server does with one left idle. `Seen` then
    /// has `"closed"`.
    Idle,
    /// The request is performed and the connection closed, with no answer.
    Lost,
}

/// What the server saw: the connection and `Content-Type` of each request.
pub type Seen = Arc<Mutex<Vec<(usize, String)>>>;

/// Waits for the client's system to confirm the answer before the connection
/// is closed. Linux that is short of memory does not send the end of a
/// connection with something not confirmed: it goes 200 ms later, and until
/// then no client can know that the server closed it.
fn answer_arrives() {
    thread::sleep(std::time::Duration::from_millis(50));
}

/// Waits until the [`Reply::Idle`] server has closed `connections` in all,
/// and a little more: that the server closed one does not mean that word of
/// it has reached the client, which until then cannot know.
pub fn wait_closed(seen: &Seen, connections: usize) {
    let closed = || {
        let seen = seen.lock().unwrap();
        seen.iter().filter(|(_, what)| what == "closed").count()
    };
    let started = std::time::Instant::now();
    while closed() < connections {
        assert!(started.elapsed().as_secs() < 10, "it closes nothing");
        thread::sleep(std::time::Duration::from_millis(1));
    }
    thread::sleep(std::time::Duration::from_millis(50));
}

/// Translates a message between an encoding and TTLV.
pub fn to_ttlv(encoding: Encoding, message: &[u8]) -> Option<Vec<u8>> {
    let text = || std::str::from_utf8(message).ok();
    let tree = match encoding {
        Encoding::Ttlv => return Some(message.to_vec()),
        Encoding::Json => codec::json::decode(text()?).ok()?,
        Encoding::Xml => codec::xml::decode(text()?).ok()?,
        _ => return None,
    };
    ttlv::encode(&tree).ok()
}

pub fn from_ttlv(encoding: Encoding, message: Vec<u8>) -> Vec<u8> {
    let tree = || ttlv::decode(&message).unwrap();
    match encoding {
        Encoding::Ttlv => message,
        Encoding::Json => codec::json::encode(&tree()).unwrap().into_bytes(),
        Encoding::Xml => codec::xml::encode(&tree()).unwrap().into_bytes(),
        other => panic!("no fake server speaks {other:?}"),
    }
}

/// Starts an HTTPS KMIP server on a free loopback port. It serves
/// connections one after another until the test process ends.
pub fn serve_https(certificates: &Certificates, reply: Reply) -> (u16, Seen) {
    let server = FakeServer::new(&[Version::V3_0, Version::V2_1]);
    serve_https_as(certificates, reply, server)
}

/// Starts an HTTPS server as [`serve_https`] whose every answer has
/// `levels` levels ([`FakeServer::levels`]), in the encoding of the request.
pub fn serve_deep(certificates: &Certificates, levels: usize) -> u16 {
    let mut server = FakeServer::new(&[Version::V2_1]);
    server.levels = levels;
    serve_https_as(certificates, Reply::KeepAlive, server).0
}

/// Starts an HTTPS server that answers as `server` does.
pub fn serve_https_as(
    certificates: &Certificates,
    reply: Reply,
    server: FakeServer,
) -> (u16, Seen) {
    let acceptor = certificates.acceptor(SslVersion::TLS1_3).build();
    serve_https_accepting(acceptor, reply, server)
}

/// The same, with this TLS. `Seen` then has `"resumed"` for a connection that
/// took up a TLS session of another.
pub fn serve_https_accepting(
    acceptor: SslAcceptor,
    reply: Reply,
    mut server: FakeServer,
) -> (u16, Seen) {
    let (port, connections) = listen();
    let seen = Seen::default();
    let log = seen.clone();
    thread::spawn(move || {
        for (connection, tcp) in connections.enumerate() {
            // An answer is two writes: not to wait for the first to be seen.
            let _ = tcp.set_nodelay(true);
            let Ok(stream) = acceptor.accept(tcp) else {
                continue;
            };
            if stream.ssl().session_reused() {
                log.lock().unwrap().push((connection, "resumed".into()));
            }
            let mut stream = BufReader::new(stream);
            let mut idle = false;
            while let Some(request) = read_request(&mut stream) {
                let (status, body) = match answer(&mut server, &request) {
                    Ok(body) => ("200 OK", body),
                    Err(status) => (status, Vec::new()),
                };
                log.lock()
                    .unwrap()
                    .push((connection, request.content_type.clone()));
                if matches!(reply, Reply::Lost) {
                    break;
                }
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {}\r\nCache-Control: no-cache\r\n",
                    request.content_type
                );
                let stream = stream.get_mut();
                let send = |stream: &mut SslStream<TcpStream>| -> std::io::Result<()> {
                    stream.write_all(head.as_bytes())?;
                    match reply {
                        Reply::KeepAlive | Reply::Close | Reply::Idle => {
                            let close = matches!(reply, Reply::Close);
                            let connection = if close { "Connection: close\r\n" } else { "" };
                            let head =
                                format!("Content-Length: {}\r\n{connection}\r\n", body.len());
                            stream.write_all(head.as_bytes())?;
                            stream.write_all(&body)?;
                        }
                        Reply::Abrupt => {
                            stream.write_all(b"\r\n")?;
                            stream.write_all(&body)?;
                        }
                        Reply::Chunked => {
                            stream.write_all(b"Transfer-Encoding: chunked\r\n\r\n")?;
                            for chunk in body.chunks(100) {
                                write!(stream, "{:x}\r\n", chunk.len())?;
                                stream.write_all(chunk)?;
                                stream.write_all(b"\r\n")?;
                            }
                            stream.write_all(b"0\r\n\r\n")?;
                        }
                        Reply::Lost => unreachable!("it has no answer"),
                    }
                    Ok(())
                };
                // A client that hung up wants no answer.
                if send(stream).is_err() {
                    break;
                }
                idle = matches!(reply, Reply::Idle);
                if idle || matches!(reply, Reply::Close | Reply::Abrupt) {
                    break;
                }
            }
            if idle {
                answer_arrives();
            }
            drop(stream);
            if idle {
                log.lock().unwrap().push((connection, "closed".into()));
            }
        }
    });
    (port, seen)
}

/// The header of version 2 of the PROXY protocol: from 192.0.2.7:40312 to 192.0.2.1:5696.
/// Its first 16 bytes end with the length of the rest, 12.
pub const PROXY_HEADER: [u8; 28] = *b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\
    \xc0\0\x02\x07\xc0\0\x02\x01\x9d\x78\x16\x40";

/// Posts to a listener over HTTPS on `port` what `what` says, one request after the
/// answer to another on one connection, and gives those answers, `<status>:<Content-Type>`
/// with a space between two. `unreadable`: a JSON and an XML that cannot be read, and a
/// *Query* in TTLV. `head`: a header with a space before its colon. `large`: the head of a
/// request of more bytes than anything may have. `once`: the *Query* in TTLV; `silent`: the
/// same, after another connection that says nothing and stays until the answer. `balanced`: the
/// *Query*, over a
/// connection that starts, before the TLS, with the header of a balancer ([`PROXY_HEADER`]);
/// `cut`: four bytes of that header, and the end; `slow`: that header, a byte each 50
/// milliseconds. The two are `closed`, and so is a request to a listener that does not let
/// this client in. What every language tests its listener with.
pub fn post_to(certificates: &Certificates, port: u16, what: &str) -> String {
    let requests = match what {
        "unreadable" => vec![
            post("application/json", b"{\"secret\": 1"),
            post("text/xml", b"<A"),
            posted_query(),
        ],
        "head" => vec![b"POST /kmip HTTP/1.1\r\nContent-Length : 4\r\n\r\n".to_vec()],
        "large" => {
            let head = format!(
                "POST /kmip HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                1u64 << 40
            );
            vec![head.into_bytes()]
        }
        "balanced" | "once" | "silent" => vec![posted_query()],
        "cut" | "slow" => {
            let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
            if what == "cut" {
                tcp.write_all(&PROXY_HEADER[..4]).unwrap();
            } else {
                for byte in PROXY_HEADER {
                    if tcp.write_all(&[byte]).is_err() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            return "closed".into();
        }
        _ => panic!("unreadable, head, large, once, silent, balanced, cut or slow, not {what}"),
    };
    let mut tls = SslConnector::builder(SslMethod::tls_client()).unwrap();
    tls.set_verify(SslVerifyMode::NONE);
    tls.set_certificate(&certificates.client.certificate)
        .unwrap();
    tls.set_private_key(&certificates.client.key).unwrap();
    let _silent = (what == "silent").then(|| TcpStream::connect(("127.0.0.1", port)).unwrap());
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    if what == "balanced" {
        tcp.write_all(&PROXY_HEADER).unwrap();
    }
    match tls.build().connect("localhost", tcp) {
        Ok(stream) => answers_to(stream, &requests),
        Err(_) => "closed".into(),
    }
}

/// A request over HTTPS whose body is `body`.
fn post(media: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "POST /kmip HTTP/1.1\r\nHost: localhost\r\nContent-Type: {media}\r\n\
         Cache-Control: no-cache\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

/// A *Query* in TTLV, as a request over HTTPS.
pub fn posted_query() -> Vec<u8> {
    let query = RequestBatchItem::new(Operation::Query, Vec::new());
    let query = RequestMessage::new(Version::V2_1, vec![query]).encode();
    let query = ttlv::encode(&query.unwrap()).unwrap();
    post("application/octet-stream", &query)
}

/// Sends `requests` over `stream`, one after the answer to another, and gives those
/// answers as [`post_to`] does; `closed` in the place of the one that does not come.
pub fn answers_to(stream: impl Read + Write, requests: &[Vec<u8>]) -> String {
    let mut stream = BufReader::new(stream);
    let mut answers = Vec::new();
    for request in requests {
        let sent = stream.get_mut().write_all(request);
        let Some(answer) = sent.ok().and_then(|()| read_request(&mut stream)) else {
            answers.push("closed".to_string());
            break;
        };
        let status = answer
            .line
            .split(' ')
            .nth(1)
            .unwrap_or_default()
            .to_string();
        answers.push(format!("{status}:{}", answer.content_type));
    }
    answers.join(" ")
}

/// An HTTP request, as far as this server cares.
pub struct Request {
    pub line: String,
    pub content_type: String,
    pub cache_control: String,
    pub body: Vec<u8>,
}

pub fn read_request(stream: &mut impl BufRead) -> Option<Request> {
    let mut line = || {
        let mut line = String::new();
        let read = stream.read_line(&mut line).ok()?;
        (read > 0).then(|| line.trim_end().to_string())
    };
    let mut request = Request {
        line: line()?,
        content_type: String::new(),
        cache_control: String::new(),
        body: Vec::new(),
    };
    loop {
        let header = line()?;
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(": ")?;
        match name {
            "Content-Type" => request.content_type = value.to_string(),
            "Cache-Control" => request.cache_control = value.to_string(),
            "Content-Length" => request.body = vec![0; value.parse().ok()?],
            _ => {}
        }
    }
    stream.read_exact(&mut request.body).ok()?;
    Some(request)
}

/// The body of the response to `request`, or the HTTP status that refuses
/// it.
pub fn answer(server: &mut FakeServer, request: &Request) -> Result<Vec<u8>, &'static str> {
    if request.line != "POST /kmip HTTP/1.1" {
        return Err("404 Not Found");
    }
    let encoding = [Encoding::Ttlv, Encoding::Json, Encoding::Xml]
        .into_iter()
        .find(|encoding| encoding.content_type() == request.content_type)
        .ok_or("415 Unsupported Media Type")?;
    if request.cache_control != "no-cache" {
        return Err("400 Bad Request");
    }
    let message = to_ttlv(encoding, &request.body).ok_or("400 Bad Request")?;
    Ok(from_ttlv(encoding, server.handle(&message)))
}

/// Starts a server that speaks `encoding` straight over TLS: a message ends
/// where its document does.
pub fn serve_text(certificates: &Certificates, encoding: Encoding) -> u16 {
    let acceptor = certificates.acceptor(SslVersion::TLS1_3).build();
    let (port, connections) = listen();
    thread::spawn(move || {
        let mut server = FakeServer::new(&[Version::V2_1]);
        for tcp in connections {
            let Ok(mut stream) = acceptor.accept(tcp) else {
                continue;
            };
            let mut received = Vec::new();
            let mut chunk = [0; 4096];
            while let Ok(read @ 1..) = stream.read(&mut chunk) {
                received.extend_from_slice(&chunk[..read]);
                // A document that is not complete does not decode.
                if let Some(request) = to_ttlv(encoding, &received) {
                    let mut response = from_ttlv(encoding, server.handle(&request));
                    response.push(b'\n');
                    if stream.write_all(&response).is_err() {
                        break;
                    }
                    received.clear();
                }
            }
        }
    });
    port
}

/// A request in JSON or XML as TTLV, with the names of every vendor the
/// library has understood too: a client may write a vendor's items by name.
fn vendor_to_ttlv(encoding: Encoding, text: &str) -> Option<Vec<u8>> {
    let mut names = codec::Naming::default();
    names.vendors = kmipkit::vendors::ALL.to_vec();
    let limits = ttlv::Limits::default();
    let tree = match encoding {
        Encoding::Json => codec::json::decode_naming(text, &limits, &names).ok()?,
        _ => codec::xml::decode_naming(text, &limits, &names).ok()?,
    };
    ttlv::encode(&tree).ok()
}

/// Starts a server that reads JSON or XML straight over TLS, whichever
/// each request is in, with the names of the vendors the library has, and answers it with the request as it arrived
/// ([`fake::echo`](crate::fake::echo)), in the same encoding: what the tests
/// of the forms of JSON and XML look at.
pub fn serve_echo(certificates: &Certificates) -> u16 {
    serve_tls(certificates, std::time::Duration::ZERO, |mut stream| {
        let mut received = Vec::new();
        let mut chunk = [0; 4096];
        while let Ok(read @ 1..) = stream.read(&mut chunk) {
            received.extend_from_slice(&chunk[..read]);
            let text = String::from_utf8_lossy(&received).trim().to_string();
            let encoding = if text.starts_with('{') {
                Encoding::Json
            } else {
                Encoding::Xml
            };
            // A document that is not complete does not decode.
            let Some(request) = vendor_to_ttlv(encoding, &text) else {
                continue;
            };
            let mut response = from_ttlv(encoding, crate::fake::echo(&request, &text));
            response.push(b'\n');
            if stream.write_all(&response).is_err() {
                break;
            }
            received.clear();
        }
    })
}

/// What [`serve_unreadable`] answers in JSON: a message that arrives whole
/// and is not KMIP (no tag is called `NoSuchTag`), with a value a test can
/// look for: it must never be in what an error prints.
pub const UNREADABLE_JSON: &[u8] =
    br#"{"tag":"ResponseMessage","value":[{"tag":"NoSuchTag","type":"TextString","value":"hunter2"}]}"#;
/// The same in XML.
pub const UNREADABLE_XML: &[u8] =
    br#"<ResponseMessage><NoSuchTag type="TextString" value="hunter2"/></ResponseMessage>"#;
/// The same in TTLV: a *Response Message* whose header is valid, and whose
/// only item has a type TTLV does not have (0xFF).
pub const UNREADABLE_TTLV: &[u8] = &[
    0x42, 0x00, 0x7B, 0x01, 0x00, 0x00, 0x00, 0x08, 0x42, 0x00, 0x7B, 0xFF, 0x00, 0x00, 0x00, 0x00,
];

/// Starts a server straight over TLS that answers every request with a
/// message that arrives whole and cannot be read, in the encoding of the
/// request: [`UNREADABLE_TTLV`], [`UNREADABLE_JSON`] or [`UNREADABLE_XML`].
/// What the tests of keeping such an answer in the error send to.
pub fn serve_unreadable(certificates: &Certificates) -> u16 {
    serve_tls(certificates, std::time::Duration::ZERO, |mut stream| {
        let mut received = Vec::new();
        let mut chunk = [0; 4096];
        while let Ok(read @ 1..) = stream.read(&mut chunk) {
            received.extend_from_slice(&chunk[..read]);
            let answer = match received.first() {
                Some(b'{') => UNREADABLE_JSON,
                Some(b'<') => UNREADABLE_XML,
                _ => UNREADABLE_TTLV,
            };
            let whole = match received.first() {
                Some(b'{' | b'<') => {
                    let encoding = if answer == UNREADABLE_JSON {
                        Encoding::Json
                    } else {
                        Encoding::Xml
                    };
                    let text = String::from_utf8_lossy(&received).trim().to_string();
                    vendor_to_ttlv(encoding, &text).is_some()
                }
                _ => received
                    .get(..ttlv::HEADER_LEN)
                    .and_then(|header| <&[u8; ttlv::HEADER_LEN]>::try_from(header).ok())
                    .and_then(|header| ttlv::message_length(header, &ttlv::Limits::default()).ok())
                    .is_some_and(|length| received.len() >= length),
            };
            if !whole {
                continue;
            }
            // A line break ends a text, as the other servers do;
            // after TTLV it would start the next message.
            let end: &[u8] = if answer == UNREADABLE_TTLV {
                b""
            } else {
                b"\n"
            };
            if stream.write_all(answer).is_err() || stream.write_all(end).is_err() {
                break;
            }
            received.clear();
        }
    })
}

/// Starts a server straight over TLS that answers each write with `{}`, which is
/// JSON and not a message, and keeps the connection: its port, and how many
/// connections it has had.
pub fn serve_empty_json(certificates: &Certificates) -> (u16, Arc<AtomicUsize>) {
    let connections = Arc::<AtomicUsize>::default();
    let counter = Arc::clone(&connections);
    let port = serve_tls(
        certificates,
        std::time::Duration::ZERO,
        move |mut stream| {
            counter.fetch_add(1, Ordering::SeqCst);
            while let Ok(1..) = stream.read(&mut [0; 4096]) {
                if stream.write_all(b"{}\n").is_err() {
                    break;
                }
            }
        },
    );
    (port, connections)
}

/// Starts a server that answers every request a byte at a time, `pause`
/// apart: each read of the client gets something well within its timeout,
/// and the whole answer takes far longer. What only a bound on the whole
/// exchange stops.
pub fn serve_trickling(certificates: &Certificates, pause: std::time::Duration) -> u16 {
    let acceptor = certificates.acceptor(SslVersion::TLS1_3).build();
    let (port, connections) = listen();
    thread::spawn(move || {
        let mut server = FakeServer::new(&[Version::V2_1]);
        for connection in connections {
            let Ok(mut stream) = acceptor.accept(connection) else {
                continue;
            };
            while let Some(request) = read_message(&mut stream) {
                for byte in server.handle(&request) {
                    if stream
                        .write_all(&[byte])
                        .and_then(|()| stream.flush())
                        .is_err()
                    {
                        break;
                    }
                    thread::sleep(pause);
                }
            }
        }
    });
    port
}

/// The payload that `list`, `crates/kmipkit-ffi/tests/operations.txt`, has for
/// each operation (`Create request 2.1`), in hexadecimal.
pub fn operation_payloads(list: &str) -> std::collections::HashMap<String, String> {
    let mut payloads = std::collections::HashMap::new();
    let mut names = Vec::new();
    for line in list.lines() {
        if let Some(name) = line.strip_prefix('[') {
            let mut words = name.trim_end_matches(']').split(' ');
            let (operation, what) = (words.next().unwrap(), words.next().unwrap());
            let version = |version| format!("{operation} {what} {version}");
            names = words.map(version).collect();
        } else if let Some(payload) = line.strip_prefix("= ") {
            payloads.extend(names.drain(..).map(|name| (name, payload.to_string())));
        }
    }
    payloads
}

/// Starts a server straight over TLS, in TTLV, JSON or XML, that has the
/// whole answer of every operation in each version of KMIP, and gives it to
/// the request that is, byte for byte, the one of the same list; to any other,
/// a failure that says both. A *Poll* whose *Asynchronous Correlation Value*
/// is the name of an operation (`Create`) has the answer of that one. What the
/// tests of the classes of every operation, in each language, send to.
pub fn serve_operations(certificates: &Certificates) -> u16 {
    let list = include_str!("../../../kmipkit-ffi/tests/operations.txt");
    let payloads = Arc::new(operation_payloads(list));
    serve_tls(
        certificates,
        std::time::Duration::ZERO,
        move |mut stream| {
            let mut received = Vec::new();
            let mut chunk = [0; 4096];
            while let Ok(read @ 1..) = stream.read(&mut chunk) {
                received.extend_from_slice(&chunk[..read]);
                let encoding = match received[0] {
                    b'{' => Encoding::Json,
                    b'<' => Encoding::Xml,
                    _ => Encoding::Ttlv,
                };
                // A message that is not complete does not decode.
                let ttlv = match encoding {
                    Encoding::Ttlv => received.clone(),
                    _ => to_ttlv(encoding, received.trim_ascii_end()).unwrap_or_default(),
                };
                let Ok(tree) = ttlv::decode(&ttlv) else {
                    continue;
                };
                let response = operation_answers(&payloads, &tree);
                // To the last byte: also what the list does not have, before the payload.
                assert_eq!(ttlv::encode(&tree).unwrap(), ttlv);
                let mut response = from_ttlv(encoding, response);
                if encoding != Encoding::Ttlv {
                    response.push(b'\n');
                }
                if stream.write_all(&response).is_err() {
                    break;
                }
                received.clear();
            }
        },
    )
}

/// What [`serve_operations`] answers.
fn operation_answers(
    payloads: &std::collections::HashMap<String, String>,
    request: &ttlv::Ttlv,
) -> Vec<u8> {
    use kmipkit::protocol::message::{ResponseBatchItem, ResponseHeader, ResponseMessage};
    use kmipkit::spec::{ResultReason, Tag};
    let hex = |tag, fields: &[ttlv::Ttlv]| -> String {
        let bytes = ttlv::encode(&ttlv::Ttlv::structure(tag, fields.to_vec())).unwrap();
        bytes.iter().map(|byte| format!("{byte:02X}")).collect()
    };
    let request = RequestMessage::decode(request).expect("a request");
    let version = request.header.version;
    let answer = |item: &RequestBatchItem| -> ResponseBatchItem {
        let operation = item.operation.known().expect("an operation");
        let payload = |name: &str, what| payloads.get(&format!("{name} {what} {version}"));
        let give = |name: &str| {
            let hex = payload(name, "response").expect("a response");
            let digit = |at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
            let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(digit).collect();
            let ttlv::Value::Structure(fields) = &ttlv::decode(&bytes).unwrap().value else {
                panic!("not a payload");
            };
            ResponseBatchItem::success(operation, fields.clone())
        };
        let expected = payload(&format!("{operation:?}"), "request");
        let given = hex(Tag::RequestPayload, &item.payload);
        let mut answer = if Some(&given) == expected {
            give(&format!("{operation:?}"))
        } else if operation == Operation::Poll
            && let Some(kmipkit::ttlv::Value::ByteString(name)) =
                item.payload.first().map(|value| &value.value)
        {
            give(std::str::from_utf8(name).expect("the name of an operation"))
        } else {
            let why = format!("{operation:?} is {given}, and not {expected:?}");
            crate::fake::failure(Some(operation), (ResultReason::InvalidMessage, why))
        };
        answer.unique_batch_item_id = item.unique_batch_item_id.clone();
        answer
    };
    let response = ResponseMessage::new(ResponseHeader::new(version, 978_307_200))
        .with(|made| made.batch_items = request.batch_items.iter().map(answer).collect());
    ttlv::encode(&response.encode().expect("a valid response")).unwrap()
}
