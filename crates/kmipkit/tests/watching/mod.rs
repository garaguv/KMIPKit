//! A server that says what it saw of each connection: what the client offered
//! of TLS, before the handshake, and the bytes of its requests, after it. It is
//! what the tests of the settings of a connection look at, in every language
//! (`watch` and `seen` of `kmipkit-test-server`).
//!
//! It speaks KMIP 2.1 and 2.0 in the encoding of each request, over TLS or over
//! HTTPS, any path, and has one object: the policy [`POLICY`], an *Opaque Object*
//! of that *Name*.

#![allow(dead_code)]

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use kmipkit::client::Client;
use kmipkit::protocol::message::RequestMessage;
use kmipkit::protocol::objects::{ManagedObject, OpaqueObject};
use kmipkit::transport::Encoding;
use kmipkit::{Version, ttlv};
use openssl::pkcs12::Pkcs12;
use openssl::ssl::{SslStream, SslVersion};

use crate::certificates::{Certificates, KEY_PASSPHRASE};
use crate::fake::{Shared, about_another_object};
use crate::servers::{self, from_ttlv, listen, to_ttlv};

/// Writes in `folder` the files of the test server that the lines of
/// `agility_settings_of_a_connection` name, for a test that does not start it.
pub fn write_files(certificates: &Certificates, folder: &Path) {
    let write = |name: &str, bytes: Vec<u8>| std::fs::write(folder.join(name), bytes).unwrap();
    let (client, server) = (&certificates.client, &certificates.server);
    write("ca.pem", certificates.authority.certificate_pem());
    write("client.pem", client.certificate_pem());
    write("client.key", client.key_pem());
    write("client-encrypted.key", client.encrypted_key_pem());
    let revoked = certificates.authority.revocation_list(&[server], 7);
    write("revoked.crl", revoked);
    let mut archive = Pkcs12::builder();
    archive.pkey(&server.key).cert(&server.certificate);
    // The FIPS provider refuses the MAC that the crate openssl puts in it.
    if let Ok(archive) = archive.build2(KEY_PASSPHRASE) {
        write("server.p12", archive.to_der().unwrap());
    }
}

/// The name of the policy it has.
pub const POLICY: &str = "orders";
const TEXT: &[u8] = b"format: 1\nname: orders\n";

/// What it does that a server should not.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum How {
    Plain,
    /// It gives TLS sessions, and takes them up.
    Sessions,
    /// Its certificate has its name, `kms.example.com`, in the *Common Name* alone.
    CommonName,
    /// It takes the connection and does not say a word.
    Mute,
    /// It reads the requests and does not answer.
    Silent,
    /// It answers a byte at a time, each 5 ms.
    Trickles,
    /// It closes the first connections, so many, as they come.
    Closes(usize),
    /// It loses the first answers, so many, and their connections.
    Loses(usize),
    /// Its answers are about another object than the requests.
    OtherIdentifier,
    /// Its answers cannot be read.
    Unreadable,
    /// *Get Attributes* gives an attribute that is not as KMIP defines it.
    UnreadableAttribute,
    /// Its answers in KMIP 3.0, which it does not have, cannot be read.
    UnreadableVersion,
    /// It writes the names of its tags in JSON in small letters.
    Loose,
    /// Its answers in JSON have a field of Cosmian KMS, by its name.
    Vendor,
}

impl How {
    /// As it is written after `watch`: `plain`, `loses-2`.
    pub fn named(name: &str) -> How {
        match name {
            "plain" => How::Plain,
            "unreadable" => How::Unreadable,
            // To a store, that of a central server: it asks for the name.
            "given" => How::UnreadableAttribute,
            "sessions" => How::Sessions,
            "common-name" => How::CommonName,
            "mute" => How::Mute,
            "silent" => How::Silent,
            "trickles" => How::Trickles,
            "other-identifier" => How::OtherIdentifier,
            "unreadable-version" => How::UnreadableVersion,
            "loose" => How::Loose,
            "vendor" => How::Vendor,
            _ => match name.split_once('-').map(|(what, n)| (what, n.parse())) {
                Some(("closes", Ok(times))) => How::Closes(times),
                Some(("loses", Ok(times))) => How::Loses(times),
                _ => panic!("not something `watch` can be: {name}"),
            },
        }
    }
}

#[derive(Default)]
struct Saw {
    /// The first TLS record of each connection.
    hellos: Vec<Vec<u8>>,
    connections: usize,
    /// Each request, as it came: over HTTPS, with its head.
    requests: Vec<Vec<u8>>,
}

/// The server, and what it saw.
pub struct Watched {
    pub port: u16,
    saw: Arc<Mutex<Saw>>,
}

impl Watched {
    /// What it saw, by the name a test asks for it: see `seen` in the
    /// documentation of `kmipkit-test-server`.
    pub fn seen(&self, what: &str) -> String {
        let saw = self.saw.lock().unwrap();
        let hello = || Hello::read(saw.hellos.last().expect("no connection began TLS"));
        match what.split_once(' ') {
            Some(("asked", part)) => {
                let byte = |at| u8::from_str_radix(&part[at..at + 2], 16).unwrap();
                let part: Vec<u8> = (0..part.len()).step_by(2).map(byte).collect();
                let has = |request: &Vec<u8>| request.windows(part.len()).any(|at| at == part);
                if saw.requests.iter().any(has) {
                    "yes"
                } else {
                    "no"
                }
                .to_string()
            }
            _ => match what {
                "connections" => saw.connections.to_string(),
                "requests" => saw.requests.len().to_string(),
                "versions" => hello().versions(),
                "suites" => list(hello().suites.iter().filter(|suite| is_1_3(**suite))),
                // 00ff is no suite: it says that the client renegotiates well.
                "ciphers" => list(
                    (hello().suites.iter()).filter(|suite| !is_1_3(**suite) && **suite != 0xff),
                ),
                "groups" => list(&hello().numbers(10, 2)),
                "signatures" => list(&hello().numbers(13, 2)),
                "name" => hello().name(),
                // A session of TLS 1.3 is offered as a *Pre-Shared Key*.
                "session" => if hello().extension(41).is_some() {
                    "yes"
                } else {
                    "no"
                }
                .to_string(),
                _ => panic!("not something `seen` can say: {what}"),
            },
        }
    }
}

fn is_1_3(suite: u16) -> bool {
    suite >> 8 == 0x13
}

fn list<'a>(numbers: impl IntoIterator<Item = &'a u16>) -> String {
    let mut text = String::new();
    for number in numbers {
        let comma = if text.is_empty() { "" } else { "," };
        write!(text, "{comma}{number:04x}").unwrap();
    }
    if text.is_empty() {
        "-".to_string()
    } else {
        text
    }
}

/// A *ClientHello* (RFC 8446, section 4.1.2), as far as the tests care.
struct Hello {
    legacy_version: u16,
    suites: Vec<u16>,
    extensions: Vec<(u16, Vec<u8>)>,
}

fn u16s(bytes: &[u8]) -> Vec<u16> {
    let (pairs, _) = bytes.as_chunks::<2>();
    pairs.iter().copied().map(u16::from_be_bytes).collect()
}

impl Hello {
    fn read(record: &[u8]) -> Hello {
        // After the header of the record and that of the message.
        let mut rest = &record[9..];
        let mut take = |length: usize| {
            let (taken, after) = rest.split_at(length);
            rest = after;
            taken
        };
        let legacy_version = u16s(take(2))[0];
        take(32);
        let session = take(1)[0];
        take(session.into());
        let suites = u16s(take(2))[0];
        let suites = u16s(take(suites.into()));
        let compressions = take(1)[0];
        take(compressions.into());
        let mut left = usize::from(u16s(take(2))[0]);
        let mut extensions = Vec::new();
        while left > 0 {
            let head = u16s(take(4));
            extensions.push((head[0], take(head[1].into()).to_vec()));
            left -= 4 + usize::from(head[1]);
        }
        Hello {
            legacy_version,
            suites,
            extensions,
        }
    }

    fn extension(&self, number: u16) -> Option<&[u8]> {
        let mut all = self.extensions.iter();
        all.find(|(each, _)| *each == number)
            .map(|(_, bytes)| &bytes[..])
    }

    /// The numbers of a list that has its length first, in `length` bytes.
    fn numbers(&self, extension: u16, length: usize) -> Vec<u16> {
        self.extension(extension)
            .map(|bytes| u16s(&bytes[length..]))
            .unwrap_or_default()
    }

    /// The versions of TLS it offers, the newest first. TLS 1.2 has no list.
    fn versions(&self) -> String {
        let listed = self.numbers(43, 1);
        if listed.is_empty() {
            return list(&[self.legacy_version]);
        }
        list(&listed)
    }

    /// The name of the server it asks for.
    fn name(&self) -> String {
        let name = self.extension(0).map(|bytes| &bytes[5..]);
        name.map_or("-".into(), |name| String::from_utf8_lossy(name).into())
    }
}

/// The first record of a connection, which stays to be read; none if it ends first.
fn first_record(tcp: &TcpStream) -> Option<Vec<u8>> {
    let mut bytes = vec![0; 5 + (1 << 14)];
    for _ in 0..5_000 {
        let have = tcp.peek(&mut bytes).ok()?;
        if have == 0 {
            return None;
        }
        if have >= 5 {
            let whole = 5 + usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
            if have >= whole {
                bytes.truncate(whole);
                return Some(bytes);
            }
        }
        thread::sleep(Duration::from_millis(1));
    }
    None
}

/// Where the message of a request begins and its encoding, once it is all there.
fn whole(received: &[u8]) -> Option<(usize, Encoding)> {
    let mut start = 0;
    if received.starts_with(b"POST ") {
        start = 4 + received.windows(4).position(|end| end == b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&received[..start]).to_lowercase();
        let (_, length) = head.split_once("content-length: ")?;
        let length: usize = length.split("\r\n").next()?.parse().ok()?;
        if received.len() < start + length {
            return None;
        }
    }
    let message = &received[start..];
    let encoding = match message.first()? {
        b'{' => Encoding::Json,
        b'<' => Encoding::Xml,
        _ => {
            let header = message.get(..ttlv::HEADER_LEN)?.try_into().ok()?;
            let length = ttlv::message_length(header, &ttlv::Limits::default()).ok()?;
            return (message.len() >= length).then_some((start, Encoding::Ttlv));
        }
    };
    to_ttlv(encoding, message).map(|_| (start, encoding))
}

/// Starts it, `how` it does.
pub fn watch(certificates: &Certificates, how: How) -> Watched {
    let mut certificates = certificates.clone();
    if how == How::CommonName {
        certificates = certificates.with_only_a_common_name();
    }
    let acceptor = if how == How::Sessions {
        certificates.acceptor_with_sessions(SslVersion::TLS1_3)
    } else {
        let mut acceptor = certificates.acceptor(SslVersion::TLS1_3);
        let oldest = acceptor.set_min_proto_version(Some(SslVersion::TLS1_2));
        oldest.unwrap();
        acceptor
    };
    let acceptor = acceptor.build();
    let state = Shared::new(&[Version::V2_1, Version::V2_0]);
    state.0.lock().unwrap().sends_unreadable_attribute = how == How::UnreadableAttribute;
    let policy = ManagedObject::OpaqueObject(OpaqueObject {
        opaque_data_type: 0x8000_0001,
        opaque_data_value: TEXT.to_vec().into(),
    });
    Client::over(state.clone(), Version::V2_1)
        .register(policy)
        .name(POLICY)
        .send()
        .unwrap();
    let saw = Arc::<Mutex<Saw>>::default();
    let (port, connections) = listen();
    let kept = Arc::clone(&saw);
    thread::spawn(move || {
        let mut held = Vec::new();
        for (index, tcp) in connections.enumerate() {
            kept.lock().unwrap().connections += 1;
            if matches!(how, How::Closes(times) if index < times) {
                continue;
            }
            if how == How::Mute {
                held.push(tcp);
                continue;
            }
            let (acceptor, state) = (acceptor.clone(), state.clone());
            let saw = Arc::clone(&kept);
            thread::spawn(move || {
                let Some(hello) = first_record(&tcp) else {
                    return;
                };
                saw.lock().unwrap().hellos.push(hello);
                if let Ok(stream) = acceptor.accept(tcp) {
                    serve(stream, how, &state, &saw);
                }
            });
        }
    });
    Watched { port, saw }
}

fn serve(mut stream: SslStream<TcpStream>, how: How, state: &Shared, saw: &Mutex<Saw>) {
    let mut received = Vec::new();
    let mut chunk = [0; 4096];
    while let Ok(read @ 1..) = stream.read(&mut chunk) {
        received.extend_from_slice(&chunk[..read]);
        let Some((start, encoding)) = whole(&received) else {
            continue;
        };
        let many = {
            let mut saw = saw.lock().unwrap();
            saw.requests.push(received.clone());
            saw.requests.len()
        };
        match how {
            How::Loses(times) if many <= times => return,
            How::Silent => {
                received.clear();
                continue;
            }
            _ => {}
        }
        let request = to_ttlv(encoding, &received[start..]).unwrap();
        let mut answer = state.0.lock().unwrap().handle(&request);
        if how == How::OtherIdentifier {
            answer = about_another_object(&request, answer);
        }
        let asked = RequestMessage::decode(&ttlv::decode(&request).unwrap()).unwrap();
        if how == How::UnreadableVersion && asked.header.version == Version::V3_0 {
            answer = servers::UNREADABLE_TTLV.to_vec();
        }
        let mut answer = match encoding {
            Encoding::Json if how == How::Unreadable => servers::UNREADABLE_JSON.to_vec(),
            Encoding::Xml if how == How::Unreadable => servers::UNREADABLE_XML.to_vec(),
            Encoding::Ttlv if how == How::Unreadable => servers::UNREADABLE_TTLV.to_vec(),
            _ => from_ttlv(encoding, answer),
        };
        if let How::Loose | How::Vendor = how {
            let text = String::from_utf8(answer).unwrap();
            let id = r#"{"tag":"UniqueIdentifier""#;
            let other = if how == How::Loose {
                id.to_lowercase()
            } else {
                format!(r#"{{"tag":"CertificateAttributes","value":[]}},{id}"#)
            };
            answer = text.replacen(id, &other, 1).into_bytes();
        }
        if start > 0 {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\n\r\n",
                encoding.content_type(),
                answer.len()
            );
            answer.splice(..0, head.into_bytes());
        } else if encoding != Encoding::Ttlv {
            answer.push(b'\n');
        }
        let pieces = if how == How::Trickles {
            1
        } else {
            answer.len()
        };
        for piece in answer.chunks(pieces) {
            if stream.write_all(piece).is_err() {
                return;
            }
            if how == How::Trickles {
                thread::sleep(Duration::from_millis(5));
            }
        }
        received.clear();
    }
}
