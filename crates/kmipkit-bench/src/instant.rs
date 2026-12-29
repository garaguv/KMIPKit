//! A KMIP server that answers at once, so that what is measured against it
//! is the client: the library, TLS and the network, not a key manager.
//!
//! It is the fake server of the library's tests (`fake/mod.rs`) behind a
//! cache. The first request of each shape is answered by the fake server;
//! the answer is kept and given again, as it is, to every later request of
//! the same shape. The shape is the encoding, the length, and a hash of the
//! first 512 bytes and of the last 64: requests the benchmark sends again
//! and again (a *Get* of one key, an *Encrypt* of data of one length, a
//! *Create* without a name) have one shape, and cost the server a lookup.
//!
//! Over TLS it reads TTLV; over HTTPS, TTLV, JSON or XML, as the
//! `Content-Type` says, keeping the connection open. Each connection is
//! served on a thread of its own.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;

use kmipkit::transport::Encoding;
use kmipkit::{Version, codec, ttlv};
use openssl::ssl::{SslAcceptor, SslStream, SslVersion};

use crate::certificates::Certificates;
use crate::fake::FakeServer;

/// The answers, shared by every connection.
pub struct Answers {
    server: Mutex<FakeServer>,
    kept: RwLock<HashMap<Shape, Arc<Vec<u8>>>>,
}

/// What two requests have in common when they get the same answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Shape {
    encoding: u8,
    length: usize,
    head: u64,
    tail: u64,
}

impl Shape {
    fn of(encoding: Encoding, request: &[u8]) -> Shape {
        let hash = |bytes: &[u8]| {
            let mut hasher = DefaultHasher::new();
            bytes.hash(&mut hasher);
            hasher.finish()
        };
        let head = &request[..request.len().min(512)];
        let tail = &request[request.len().saturating_sub(64)..];
        Shape {
            encoding: match encoding {
                Encoding::Ttlv => 0,
                Encoding::Json => 1,
                _ => 2,
            },
            length: request.len(),
            head: hash(head),
            tail: hash(tail),
        }
    }
}

impl Answers {
    /// Answers in KMIP 2.1, the version the benchmark asks for.
    pub fn new() -> Arc<Answers> {
        let mut server = FakeServer::new(&[Version::V2_1, Version::V3_0]);
        // An Encrypt answers with a tag, which an envelope needs.
        server.authenticates = true;
        Arc::new(Answers {
            server: Mutex::new(server),
            kept: RwLock::new(HashMap::new()),
        })
    }

    /// The answer to `request`, in its encoding.
    pub fn answer(&self, encoding: Encoding, request: &[u8]) -> Arc<Vec<u8>> {
        let shape = Shape::of(encoding, request);
        if let Some(answer) = self.kept.read().unwrap().get(&shape) {
            return Arc::clone(answer);
        }
        let answer = Arc::new(self.compute(encoding, request));
        self.kept
            .write()
            .unwrap()
            .insert(shape, Arc::clone(&answer));
        answer
    }

    fn compute(&self, encoding: Encoding, request: &[u8]) -> Vec<u8> {
        let text = || std::str::from_utf8(request).unwrap_or_default();
        let ttlv_request = match encoding {
            Encoding::Ttlv => request.to_vec(),
            Encoding::Json => codec::json::decode(text())
                .ok()
                .and_then(|tree| ttlv::encode(&tree).ok())
                .unwrap_or_default(),
            _ => codec::xml::decode(text())
                .ok()
                .and_then(|tree| ttlv::encode(&tree).ok())
                .unwrap_or_default(),
        };
        let response = self.server.lock().unwrap().handle(&ttlv_request);
        match encoding {
            Encoding::Ttlv => response,
            Encoding::Json => {
                let tree = ttlv::decode(&response).expect("the fake server writes TTLV");
                codec::json::encode(&tree).unwrap().into_bytes()
            }
            _ => {
                let tree = ttlv::decode(&response).expect("the fake server writes TTLV");
                codec::xml::encode(&tree).unwrap().into_bytes()
            }
        }
    }
}

/// The ports a started server listens on.
#[derive(Debug, Clone, Copy)]
pub struct Ports {
    /// KMIP in TTLV over TLS.
    pub tls: u16,
    /// KMIP over HTTPS.
    pub https: u16,
}

/// Starts the server on `address` (`127.0.0.1`, or `0.0.0.0` for another
/// machine), on the ports given (0: any free one). It serves until the
/// program ends.
pub fn start(certificates: &Certificates, address: &str, tls_port: u16, https_port: u16) -> Ports {
    let answers = Answers::new();
    // TLS 1.3, as KMIP 2.1 servers of today offer, with sessions to reuse.
    let acceptor = certificates.acceptor_with_sessions(SslVersion::TLS1_3);
    let acceptor = Arc::new(acceptor.build());
    let tls = TcpListener::bind((address, tls_port)).expect("the TLS port is free");
    let https = TcpListener::bind((address, https_port)).expect("the HTTPS port is free");
    let ports = Ports {
        tls: tls.local_addr().unwrap().port(),
        https: https.local_addr().unwrap().port(),
    };
    listen(tls, Arc::clone(&acceptor), Arc::clone(&answers), serve_tls);
    listen(https, acceptor, answers, serve_https);
    ports
}

fn listen(
    listener: TcpListener,
    acceptor: Arc<SslAcceptor>,
    answers: Arc<Answers>,
    serve: fn(SslStream<TcpStream>, &Answers),
) {
    thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(tcp) = tcp else {
                continue;
            };
            let _ = tcp.set_nodelay(true);
            let (acceptor, answers) = (Arc::clone(&acceptor), Arc::clone(&answers));
            thread::spawn(move || {
                if let Ok(stream) = acceptor.accept(tcp) {
                    serve(stream, &answers);
                }
            });
        }
    });
}

/// TTLV over TLS: messages one after another, each framed by its header.
fn serve_tls(mut stream: SslStream<TcpStream>, answers: &Answers) {
    let limits = ttlv::Limits::default();
    loop {
        let mut header = [0; ttlv::HEADER_LEN];
        if stream.read_exact(&mut header).is_err() {
            return;
        }
        let Ok(length) = ttlv::message_length(&header, &limits) else {
            return;
        };
        let mut message = vec![0; length];
        message[..ttlv::HEADER_LEN].copy_from_slice(&header);
        if stream.read_exact(&mut message[ttlv::HEADER_LEN..]).is_err() {
            return;
        }
        let answer = answers.answer(Encoding::Ttlv, &message);
        if stream.write_all(&answer).is_err() {
            return;
        }
    }
}

/// KMIP over HTTPS: requests one after another on a connection kept open.
fn serve_https(stream: SslStream<TcpStream>, answers: &Answers) {
    let mut reader = BufReader::new(stream);
    loop {
        let mut line = String::new();
        // The request line, then the headers until an empty line.
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let (mut length, mut encoding) = (0usize, Encoding::Ttlv);
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let header = line.trim_end();
            if header.is_empty() {
                break;
            }
            let Some((name, value)) = header.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match name.to_ascii_lowercase().as_str() {
                "content-length" => length = value.parse().unwrap_or(0),
                "content-type" if value.starts_with("application/json") => {
                    encoding = Encoding::Json;
                }
                "content-type" if value.contains("xml") => encoding = Encoding::Xml,
                _ => {}
            }
        }
        let mut body = vec![0; length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        let answer = answers.answer(encoding, &body);
        // Head and body in one write: one TLS record where they fit.
        let mut out = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\n\r\n",
            encoding.content_type(),
            answer.len()
        )
        .into_bytes();
        out.extend_from_slice(&answer);
        if reader.get_mut().write_all(&out).is_err() {
            return;
        }
    }
}
