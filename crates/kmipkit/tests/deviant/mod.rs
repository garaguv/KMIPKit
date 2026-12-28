//! A fake server that departs from KMIP in the ways it is told
//! ([`Deviation`]), as real servers do, for the tests of `kmipkit-probe`:
//! KMIP 2.1 and 2.0 over TLS in TTLV and over HTTPS in TTLV, JSON and XML,
//! both ports with the same objects.
//!
//! The library's own reader accepts every form of JSON and XML that KMIP
//! allows, so a server made with it cannot refuse one. This one looks at
//! the text of the request first ([`items`]), and refuses what its
//! deviations say before the library reads it.
//!
//! It also keeps what the probe's tests look at: the operation of every
//! request it received ([`Deviant::operations`]), and its objects, live and
//! destroyed ([`FakeServer::live`], [`FakeServer::records`]); and it can
//! lose the answer to one request ([`Fault`]), as a network does.

#![allow(dead_code)]

use std::io::{BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use kmipkit::codec::{Naming, json, xml};
use kmipkit::protocol::message::{RequestMessage, ResponseHeader, ResponseMessage};
use kmipkit::spec::{Enumeration, Operation, ResultReason, Tag};
use kmipkit::transport::Encoding;
use kmipkit::transport::tls::TlsTransport;
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::vendors::cosmian;
use kmipkit::{Client, Version};
use openssl::ssl::SslVersion;
use serde_json::Value as Json;

use crate::certificates::Certificates;
use crate::fake::{FakeServer, NOW, NameSearch, failure};
use crate::servers::{Request, from_ttlv, read_message, read_request};

/// One way the server departs from KMIP, or is stricter than it asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deviation {
    /// Reads a mask only as a number, not as the names of its bits.
    MasksAsNumbers,
    /// Reads no mask, in any form.
    NoMasks,
    /// Does not read the enumeration names with a `_`, nor `IDPlaceholder`.
    NoUnderscores,
    /// Reads an Integer only in hexadecimal (JSON).
    NumbersInHexadecimal,
    /// Reads a Date-Time only in hexadecimal (JSON).
    DatesInHexadecimal,
    /// Reads a tag only in hexadecimal.
    TagsInHexadecimal,
    /// Reads a Structure only with its type written.
    StructureTypes,
    /// Reads an XML document only with the namespace of KMIP.
    Namespace,
    /// Writes the reasons of its refusals with underscores
    /// (`Invalid_Message`).
    LooseNames,
    /// Answers a version it does not have with that version in the header
    /// and the layout of KMIP 2.x.
    OldLayout,
    /// Does not speak XML: HTTP 422.
    NoXml,
    /// Sends no attribute that is not as KMIP defines it (the fake server
    /// sends one by default).
    ReadableAttributes,
    /// Makes keys already active.
    ActiveKeys,
    /// *Locate* does not look at the *Name* it is asked for: it finds every
    /// object.
    LocateIgnoresNames,
    /// *Locate* finds the objects whose *Name* begins with the one it is
    /// asked for.
    LocateByPrefix,
    /// Refuses *Get Attributes* when the *Name* is asked for.
    NamesRefused,
    /// Ignores the items of a vendor written in hexadecimal in JSON, as if
    /// they were not there.
    JsonExtensionsByName,
    /// Ignores the items of a vendor written by name in XML.
    XmlExtensionsInHexadecimal,
    /// Keeps no *Name* of a certificate.
    NamelessCertificates,
    /// The answer to *Create* names another object, the oldest there.
    CreateNamesAnother,
    /// The answer to *Create Key Pair* names it as the private key.
    KeyPairNamesAnother,
    /// The answer to *Certify* names it.
    CertifyNamesAnother,
    /// Refuses *Destroy* and *Revoke*.
    DestroyRefused,
    /// Refuses *Get*, as one whose keys cannot be exported.
    GetRefused,
    /// Does not say the *State* of an object.
    NoStates,
    /// Reads tags and enumeration values in hexadecimal: XML, only so, and
    /// JSON either of them, but not both in one message.
    HexadecimalNotTogether,
    /// Reads JSON and XML only in KMIP 2.0.
    OldText,
    /// Takes [`SLOW`] to accept a connection, and as much to answer
    /// *Create*.
    Slow,
    /// Its *Result Messages* have a second line, that begins with what clears a
    /// terminal.
    TwoLineMessages,
}

/// What [`Deviation::Slow`] waits: long enough for a program to do
/// something meanwhile.
const SLOW: Duration = Duration::from_millis(400);

impl Deviation {
    /// Every one, with its name on the command line of the test server.
    pub const ALL: [(&'static str, Deviation); 29] = [
        ("masks-as-numbers", Deviation::MasksAsNumbers),
        ("no-masks", Deviation::NoMasks),
        ("no-underscores", Deviation::NoUnderscores),
        ("numbers-in-hexadecimal", Deviation::NumbersInHexadecimal),
        ("dates-in-hexadecimal", Deviation::DatesInHexadecimal),
        ("tags-in-hexadecimal", Deviation::TagsInHexadecimal),
        ("structure-types", Deviation::StructureTypes),
        ("namespace", Deviation::Namespace),
        ("loose-names", Deviation::LooseNames),
        ("old-layout", Deviation::OldLayout),
        ("no-xml", Deviation::NoXml),
        ("readable-attributes", Deviation::ReadableAttributes),
        ("active-keys", Deviation::ActiveKeys),
        ("locate-ignores-names", Deviation::LocateIgnoresNames),
        ("locate-by-prefix", Deviation::LocateByPrefix),
        ("names-refused", Deviation::NamesRefused),
        ("json-extensions-by-name", Deviation::JsonExtensionsByName),
        (
            "xml-extensions-in-hexadecimal",
            Deviation::XmlExtensionsInHexadecimal,
        ),
        ("nameless-certificates", Deviation::NamelessCertificates),
        ("create-names-another", Deviation::CreateNamesAnother),
        ("key-pair-names-another", Deviation::KeyPairNamesAnother),
        ("certify-names-another", Deviation::CertifyNamesAnother),
        ("destroy-refused", Deviation::DestroyRefused),
        ("get-refused", Deviation::GetRefused),
        ("no-states", Deviation::NoStates),
        (
            "hexadecimal-not-together",
            Deviation::HexadecimalNotTogether,
        ),
        ("old-text", Deviation::OldText),
        ("slow", Deviation::Slow),
        ("two-line-messages", Deviation::TwoLineMessages),
    ];

    /// Those of Cosmian KMS 5.30.0
    /// (docs/interop/cosmian-kms-5.31.0.md). It makes its symmetric keys pre-active; with
    /// [`Deviation::ActiveKeys`] the cleanup must revoke, as it must for
    /// the key pairs the probe activates there.
    pub const COSMIAN: &'static [Deviation] = &[
        Deviation::MasksAsNumbers,
        Deviation::NoUnderscores,
        Deviation::LooseNames,
        Deviation::OldLayout,
        Deviation::NoXml,
        Deviation::ActiveKeys,
        Deviation::JsonExtensionsByName,
        Deviation::NamelessCertificates,
    ];

    /// The deviations `list` names, separated by commas; `cosmian` is
    /// those of Cosmian KMS.
    pub fn parse(list: &str) -> Option<Vec<Deviation>> {
        if list == "cosmian" {
            return Some(Deviation::COSMIAN.to_vec());
        }
        list.split(',')
            .filter(|name| !name.is_empty())
            .map(|name| {
                Deviation::ALL
                    .iter()
                    .find(|(known, _)| *known == name)
                    .map(|(_, deviation)| *deviation)
            })
            .collect()
    }
}

/// What happens to the answer to one request: the server has already done
/// what it asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// It never comes, and the connection stays open.
    Hold,
    /// The connection is closed instead.
    Drop,
}

/// What both ports share.
struct Shared {
    server: Mutex<FakeServer>,
    deviations: Vec<Deviation>,
    operations: Mutex<Vec<Operation>>,
    /// The operation whose next answer is lost, and how.
    fault: Mutex<Option<(Operation, Fault)>>,
    /// Whether it was.
    faulted: AtomicBool,
}

/// A running deviant server. It serves until the process ends.
#[derive(Clone)]
pub struct Deviant {
    pub tls_port: u16,
    pub https_port: u16,
    shared: Arc<Shared>,
}

impl Deviant {
    /// Starts one on two loopback ports.
    pub fn start(certificates: &Certificates, deviations: &[Deviation]) -> Deviant {
        let has = |deviation| deviations.contains(&deviation);
        let mut server = FakeServer::new(&[Version::V2_1, Version::V2_0]);
        server.certifies = true;
        server.sends_unreadable_attribute = !has(Deviation::ReadableAttributes);
        server.active_keys = has(Deviation::ActiveKeys);
        server.refuses_names = has(Deviation::NamesRefused);
        server.names_certificates = !has(Deviation::NamelessCertificates);
        server.says_states = !has(Deviation::NoStates);
        server.misnames = [
            (Deviation::CreateNamesAnother, Operation::Create),
            (Deviation::KeyPairNamesAnother, Operation::CreateKeyPair),
            (Deviation::CertifyNamesAnother, Operation::Certify),
        ]
        .into_iter()
        .find_map(|(deviation, operation)| has(deviation).then_some(operation));
        if has(Deviation::DestroyRefused) {
            server.refuses = vec![Operation::Destroy, Operation::Revoke];
        }
        if has(Deviation::GetRefused) {
            server.refuses.push(Operation::Get);
        }
        if has(Deviation::LocateIgnoresNames) {
            server.locates_names = NameSearch::Ignored;
        } else if has(Deviation::LocateByPrefix) {
            server.locates_names = NameSearch::Prefix;
        }
        let shared = Arc::new(Shared {
            server: Mutex::new(server),
            deviations: deviations.to_vec(),
            operations: Mutex::default(),
            fault: Mutex::default(),
            faulted: AtomicBool::new(false),
        });
        let (tls, https) = (Arc::clone(&shared), Arc::clone(&shared));
        let slow = has(Deviation::Slow);
        Deviant {
            tls_port: listen(certificates, slow, move |mut stream| {
                while let Some(request) = read_message(&mut stream) {
                    let Some(answer) = tls.answer(&request) else {
                        return;
                    };
                    if stream.write_all(&answer).is_err() {
                        return;
                    }
                }
            }),
            https_port: listen(certificates, slow, move |stream| {
                let mut stream = BufReader::new(stream);
                while let Some(request) = read_request(&mut stream) {
                    let (status, body) = match https.answer_http(&request) {
                        Ok(Some(body)) => ("200 OK", body),
                        Ok(None) => return,
                        Err(status) => (status, Vec::new()),
                    };
                    // In one write: two would wait for each other's
                    // acknowledgement.
                    let mut answer = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {}\r\nContent-Length: {}\r\n\r\n",
                        request.content_type,
                        body.len()
                    )
                    .into_bytes();
                    answer.extend(body);
                    if stream.get_mut().write_all(&answer).is_err() {
                        return;
                    }
                }
            }),
            shared,
        }
    }

    /// The server of a scenario of the probe
    /// (`crates/kmipkit-probe/tests/scenarios`), from its line `server`:
    /// the deviations, then `lose-create` if the answer to the first
    /// *Create* is to be lost, `left` if a run was killed there before, and
    /// `vendor-only` or `anonymous` if it says of itself who makes it and
    /// nothing else, or nothing at all.
    /// It says otherwise that it is Cosmian KMS 5.30.0, and has two keys that are not of
    /// the run, one with the name of another run's. `None`: not such a
    /// line.
    pub fn scenario(certificates: &Certificates, line: &str) -> Option<Scenario> {
        let mut words = line.split_whitespace();
        let deviations = Deviation::parse(words.next()?)?;
        let words: Vec<&str> = words.collect();
        let known = ["lose-create", "left", "vendor-only", "anonymous"];
        if words.iter().any(|word| !known.contains(word)) {
            return None;
        }
        let server = Deviant::start(certificates, &deviations);
        if words.contains(&"anonymous") {
            server.state().identity("", "", "");
        } else if words.contains(&"vendor-only") {
            server.state().identity("Acme Inc.", "", "");
        } else {
            server.state().identity("cosmian", "Cosmian KMS", "5.30.0");
        }
        server.create(certificates, &["backups", "kmipkit-probe-ffffffff-1"]);
        let before = server.state().live();
        if words.contains(&"left") {
            server.create(certificates, &["kmipkit-probe-ab12cd34-1"]);
        }
        if words.contains(&"lose-create") {
            server.lose(Operation::Create, Fault::Drop);
        }
        let asked = server.operations().len();
        Some(Scenario {
            server,
            before,
            asked,
        })
    }

    /// Makes an AES key with each name, as a client of the server.
    pub fn create(&self, certificates: &Certificates, names: &[&str]) {
        let config = certificates.config().server_name("localhost");
        let transport = TlsTransport::connect("127.0.0.1", self.tls_port, &config).unwrap();
        let mut client = Client::over(transport, Version::V2_1);
        for name in names {
            client.create_aes_key(256).name(*name).send().unwrap();
        }
    }

    /// Whether the objects of `before` ([`FakeServer::live`]) are as they
    /// were, and no request to revoke or destroy one of them was received.
    pub fn untouched(&self, before: &[String]) -> bool {
        let live = self.state().live();
        let mut asked = self.asked_for(Operation::Revoke);
        asked.extend(self.asked_for(Operation::Destroy));
        before.iter().all(|object| {
            let id = object.split(':').next().unwrap();
            live.contains(object) && !asked.iter().any(|asked| asked == id)
        })
    }

    /// The server's objects and what it says of itself.
    pub fn state(&self) -> MutexGuard<'_, FakeServer> {
        self.shared.server.lock().unwrap()
    }

    /// The operation of every request received, oldest first, with those
    /// refused for their form.
    pub fn operations(&self) -> Vec<Operation> {
        self.shared.operations.lock().unwrap().clone()
    }

    /// The *Unique Identifier* of every request for `operation` that the
    /// server read, oldest first.
    pub fn asked_for(&self, operation: Operation) -> Vec<String> {
        self.state()
            .received
            .iter()
            .flat_map(|message| &message.batch_items)
            .filter(|item| item.operation == operation)
            .flat_map(|item| &item.payload)
            .filter(|field| field.tag == Tag::UniqueIdentifier)
            .filter_map(|field| match &field.value {
                Value::TextString(id) => Some(id.clone()),
                _ => None,
            })
            .collect()
    }

    /// The next answer to `operation` is lost.
    pub fn lose(&self, operation: Operation, fault: Fault) {
        self.shared.faulted.store(false, Ordering::SeqCst);
        *self.shared.fault.lock().unwrap() = Some((operation, fault));
    }

    /// Whether the answer [`Deviant::lose`] asked for was lost.
    pub fn lost(&self) -> bool {
        self.shared.faulted.load(Ordering::SeqCst)
    }
}

/// A server as a scenario of the probe starts it, and how it was.
pub struct Scenario {
    pub server: Deviant,
    before: Vec<String>,
    asked: usize,
}

impl Scenario {
    /// How the server is now, in a line: `untouched` or `TOUCHED`, for the
    /// objects that are not of the run; how many others it has that can be
    /// used; how many records of destroyed ones; and the operations it was
    /// asked for, each once, in order of name.
    pub fn state(&self) -> String {
        let others = if self.server.untouched(&self.before) {
            "untouched"
        } else {
            "TOUCHED"
        };
        let live = self.server.state().live();
        let left = live.iter().filter(|o| !self.before.contains(o)).count();
        let records = self.server.state().records().len();
        let mut asked: Vec<String> = self.server.operations()[self.asked..]
            .iter()
            .map(|operation| format!("{operation:?}"))
            .collect();
        asked.sort_unstable();
        asked.dedup();
        format!("{others} {left} {records} {}", asked.join(","))
    }
}

type Stream = openssl::ssl::SslStream<std::net::TcpStream>;

/// A TLS listener on a free loopback port, each connection on a thread of
/// its own: the port. Also on `::1` where it can: a program that connects to
/// `localhost` tries it first, and Windows takes two seconds to say that
/// nothing listens, in each of the hundred connections of a run.
/// If `slow`, each waits [`SLOW`] before its handshake.
fn listen(
    certificates: &Certificates,
    slow: bool,
    serve: impl Fn(Stream) + Clone + Send + 'static,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let listeners = [Some(listener), TcpListener::bind(("::1", port)).ok()];
    for listener in listeners.into_iter().flatten() {
        let acceptor = certificates.acceptor(SslVersion::TLS1_3).build();
        let serve = serve.clone();
        thread::spawn(move || {
            for connection in listener.incoming() {
                if slow {
                    thread::sleep(SLOW);
                }
                let Ok(Ok(stream)) = connection.map(|tcp| acceptor.accept(tcp)) else {
                    continue;
                };
                let serve = serve.clone();
                thread::spawn(move || serve(stream));
            }
        });
    }
    port
}

impl Shared {
    fn has(&self, deviation: Deviation) -> bool {
        self.deviations.contains(&deviation)
    }

    /// The answer to a request in TTLV; `None` when the connection is to be
    /// closed instead.
    fn answer(&self, request: &[u8]) -> Option<Vec<u8>> {
        let tree = ttlv::decode(request).ok();
        let message = tree
            .as_ref()
            .and_then(|tree| RequestMessage::decode(tree).ok());
        let operations: Vec<Operation> = message
            .iter()
            .flat_map(|message| &message.batch_items)
            .filter_map(|item| item.operation.known())
            .collect();
        self.operations.lock().unwrap().extend(&operations);
        if self.has(Deviation::Slow) && operations.contains(&Operation::Create) {
            thread::sleep(SLOW);
        }
        let old_layout = self.has(Deviation::OldLayout)
            && message.is_some_and(|message| message.header.version == Version::V3_0);
        let answer = self.server.lock().unwrap().handle(request);
        let answer = if old_layout {
            in_old_layout(&answer)
        } else if self.has(Deviation::TwoLineMessages) {
            in_two_lines(&answer)
        } else {
            answer
        };
        let mut fault = self.fault.lock().unwrap();
        let lost = fault.filter(|(operation, _)| operations.contains(operation));
        let Some((_, how)) = lost else {
            return Some(answer);
        };
        *fault = None;
        drop(fault);
        self.faulted.store(true, Ordering::SeqCst);
        if how == Fault::Hold {
            loop {
                thread::park();
            }
        }
        None
    }

    /// The body of the answer to an HTTP request, or the status that
    /// refuses it.
    fn answer_http(&self, request: &Request) -> Result<Option<Vec<u8>>, &'static str> {
        if request.line != "POST /kmip HTTP/1.1" {
            return Err("404 Not Found");
        }
        let encoding = [Encoding::Ttlv, Encoding::Json, Encoding::Xml]
            .into_iter()
            .find(|encoding| encoding.content_type() == request.content_type)
            .ok_or("415 Unsupported Media Type")?;
        if encoding == Encoding::Xml && self.has(Deviation::NoXml) {
            return Err("422 Unprocessable Entity");
        }
        if encoding == Encoding::Ttlv {
            return Ok(self.answer(&request.body));
        }
        let text = String::from_utf8(request.body.clone()).map_err(|_| "400 Bad Request")?;
        let message = self.read(encoding, &text).ok_or("400 Bad Request")?;
        let answer = match self.refuses(encoding, &text) {
            Some(why) => Some(self.refusal(&message, why)),
            None => self.answer(&message),
        };
        Ok(answer.map(|answer| {
            let body = from_ttlv(encoding, answer);
            if self.has(Deviation::LooseNames) {
                loose(String::from_utf8(body).unwrap()).into_bytes()
            } else {
                body
            }
        }))
    }

    /// A request in JSON or XML as TTLV, with the names of Cosmian's items
    /// understood, and without those the deviations ignore.
    fn read(&self, encoding: Encoding, text: &str) -> Option<Vec<u8>> {
        let mut names = Naming::default();
        names.vendors = vec![&cosmian::VENDOR];
        let limits = ttlv::Limits::default();
        let tree = match encoding {
            Encoding::Json => json::decode_naming(text, &limits, &names),
            _ => xml::decode_naming(text, &limits, &names),
        };
        let mut tree = tree.ok()?;
        let hexadecimal = items(encoding, text)
            .iter()
            .any(|item| item.tag.starts_with("0x54"));
        let ignored = match encoding {
            Encoding::Json => hexadecimal && self.has(Deviation::JsonExtensionsByName),
            _ => !hexadecimal && self.has(Deviation::XmlExtensionsInHexadecimal),
        };
        if ignored {
            without_extensions(&mut tree);
        }
        ttlv::encode(&tree).ok()
    }

    /// Why the deviations refuse the form of a request, if one does.
    fn refuses(&self, encoding: Encoding, text: &str) -> Option<String> {
        let hexadecimal = |value: &str| value.starts_with("0x");
        // The only mask the probe sends, by its tag in hexadecimal.
        let usage_mask = format!("0x{:06X}", Tag::CryptographicUsageMask.value());
        let minor = format!("0x{:06X}", Tag::ProtocolVersionMinor.value());
        if self.has(Deviation::HexadecimalNotTogether) {
            let items = items(encoding, text);
            let mut items = items.iter().filter(|item| item.tag != "RequestMessage");
            let tags = items.clone().any(|item| hexadecimal(&item.tag));
            let values = items.any(|item| item.kind == "Enumeration" && hexadecimal(&item.value));
            let refused = match encoding {
                Encoding::Json => tags && values,
                _ => !(tags && values),
            };
            if refused {
                return Some("hexadecimal is not read like this".into());
            }
        }
        for item in items(encoding, text) {
            let Item {
                tag,
                kind,
                value,
                number,
            } = &item;
            let mask = kind == "Integer" && (tag.contains("Mask") || *tag == usage_mask);
            let deviation = if mask && self.has(Deviation::NoMasks) {
                Some("masks are not supported")
            } else if mask && !number && !hexadecimal(value) && self.has(Deviation::MasksAsNumbers)
            {
                Some("a mask is a number")
            } else if kind == "Enumeration"
                && !hexadecimal(value)
                && (value.contains('_') || value == "IDPlaceholder")
                && self.has(Deviation::NoUnderscores)
            {
                Some("unknown enumeration value")
            } else if kind == "Integer"
                && *number
                && self.has(Deviation::NumbersInHexadecimal)
                // The version of the header and the Batch Count too: a
                // server that reads no number reads no message, unless it
                // reads those.
                && !tag.starts_with("ProtocolVersion")
                && tag != "BatchCount"
            {
                Some("an integer is in hexadecimal")
            } else if kind == "DateTime"
                && !hexadecimal(value)
                && self.has(Deviation::DatesInHexadecimal)
            {
                Some("a date is in hexadecimal")
            } else if !hexadecimal(tag)
                && tag != "RequestMessage"
                && self.has(Deviation::TagsInHexadecimal)
            {
                Some("a tag is in hexadecimal")
            } else if (tag == "ProtocolVersionMinor" || *tag == minor)
                && value != "0"
                && self.has(Deviation::OldText)
            {
                Some("only KMIP 2.0")
            } else if kind.is_empty()
                && tag != "RequestMessage"
                && self.has(Deviation::StructureTypes)
            {
                Some("a structure has a type")
            } else {
                None
            };
            if let Some(why) = deviation {
                return Some(format!("{why}: {tag} {value}"));
            }
        }
        if encoding == Encoding::Xml && self.has(Deviation::Namespace) && !text.contains("xmlns=") {
            return Some("the document has no namespace".into());
        }
        None
    }

    /// *Invalid Message* to every request of `message`, whose operations
    /// count as received.
    fn refusal(&self, message: &[u8], why: String) -> Vec<u8> {
        let message = ttlv::decode(message)
            .ok()
            .and_then(|tree| RequestMessage::decode(&tree).ok());
        let Some(message) = message else {
            return self.server.lock().unwrap().handle(&[]);
        };
        self.operations.lock().unwrap().extend(
            message
                .batch_items
                .iter()
                .filter_map(|item| item.operation.known()),
        );
        let items = message.batch_items.iter().map(|item| {
            let mut refused = failure(
                item.operation.known(),
                (ResultReason::InvalidMessage, why.clone()),
            );
            refused
                .unique_batch_item_id
                .clone_from(&item.unique_batch_item_id);
            refused
        });
        let version = if message.header.version == Version::V3_0 {
            Version::V2_1
        } else {
            message.header.version
        };
        let response = ResponseMessage {
            header: ResponseHeader::new(version, NOW),
            batch_items: items.collect(),
        };
        ttlv::encode(&response.encode().expect("valid response")).expect("encodable response")
    }
}

/// Takes out of `item` every item of a vendor.
fn without_extensions(item: &mut Ttlv) {
    if let Value::Structure(fields) = &mut item.value {
        fields.retain(|field| !field.tag.is_extension());
        fields.iter_mut().for_each(without_extensions);
    }
}

/// `answer`, in the layout of the version it has, with KMIP 3.0 in its
/// header.
fn in_old_layout(answer: &[u8]) -> Vec<u8> {
    fn visit(item: &mut Ttlv) {
        match (item.tag.known(), &mut item.value) {
            (Some(Tag::ProtocolVersionMajor), value) => *value = Value::Integer(3),
            (Some(Tag::ProtocolVersionMinor), value) => *value = Value::Integer(0),
            (_, Value::Structure(fields)) => fields.iter_mut().for_each(visit),
            _ => {}
        }
    }
    let mut tree = ttlv::decode(answer).expect("the fake server's own answer");
    visit(&mut tree);
    ttlv::encode(&tree).expect("encodable response")
}

/// `answer`, with a second line in every *Result Message*.
fn in_two_lines(answer: &[u8]) -> Vec<u8> {
    fn visit(item: &mut Ttlv) {
        match (item.tag.known(), &mut item.value) {
            (Some(Tag::ResultMessage), Value::TextString(text)) => {
                text.push_str("\n\u{1b}[2Ja second line");
            }
            (_, Value::Structure(fields)) => fields.iter_mut().for_each(visit),
            _ => {}
        }
    }
    let mut tree = ttlv::decode(answer).expect("the fake server's own answer");
    visit(&mut tree);
    ttlv::encode(&tree).expect("encodable response")
}

/// `text` with the names of the reasons of a refusal written with
/// underscores, as Cosmian KMS writes them.
fn loose(text: String) -> String {
    [
        ("\"InvalidMessage\"", "\"Invalid_Message\""),
        ("\"ItemNotFound\"", "\"Item_Not_Found\""),
        ("\"InvalidField\"", "\"Invalid_Field\""),
    ]
    .into_iter()
    .fold(text, |text, (standard, written)| {
        text.replace(standard, written)
    })
}

/// One item of a request as its text has it.
#[derive(Debug, PartialEq)]
struct Item {
    tag: String,
    /// The type; empty if not written.
    kind: String,
    /// The value as text; empty for a structure.
    value: String,
    /// Whether the value is a number in decimal.
    number: bool,
}

/// Every item of the request, as it is written: nothing is translated.
fn items(encoding: Encoding, text: &str) -> Vec<Item> {
    let mut items = Vec::new();
    match encoding {
        Encoding::Json => {
            if let Ok(tree) = serde_json::from_str(text) {
                json_items(&tree, &mut items);
            }
        }
        _ => xml_items(text, &mut items),
    }
    items
}

fn json_items(item: &Json, items: &mut Vec<Item>) {
    let text = |name: &str| item[name].as_str().unwrap_or_default().to_string();
    items.push(Item {
        tag: text("tag"),
        kind: text("type"),
        value: match &item["value"] {
            Json::String(value) => value.clone(),
            Json::Array(_) => String::new(),
            other => other.to_string(),
        },
        number: item["value"].is_number(),
    });
    for child in item["value"].as_array().into_iter().flatten() {
        json_items(child, items);
    }
}

/// The elements of an XML document the library wrote: no comments, no
/// CDATA, values in attributes.
fn xml_items(text: &str, items: &mut Vec<Item>) {
    for element in text.split('<').skip(1) {
        if element.starts_with(['/', '?']) {
            continue;
        }
        let element = element.split('>').next().unwrap_or_default();
        let name = element.split([' ', '/', '\n']).next().unwrap_or_default();
        let attribute = |name: &str| {
            element
                .split_once(&format!(" {name}=\""))
                .and_then(|(_, rest)| rest.split('"').next())
                .unwrap_or_default()
                .to_string()
        };
        // An element called TTLV has its tag in an attribute.
        let tag = if name == "TTLV" {
            attribute("tag")
        } else {
            name.to_string()
        };
        items.push(Item {
            tag,
            kind: attribute("type"),
            value: attribute("value"),
            number: attribute("value").parse::<i64>().is_ok(),
        });
    }
}

/// Text of both encodings is seen as it is written.
#[test]
fn the_text_is_seen_as_written() {
    let item = |tag: &str, kind: &str, value: &str, number| Item {
        tag: tag.into(),
        kind: kind.into(),
        value: value.into(),
        number,
    };
    let json = r#"{"tag":"RequestPayload","value":[
        {"tag":"MaximumItems","type":"Integer","value":1},
        {"tag":"0x42002C","type":"Integer","value":"Encrypt|Decrypt"}]}"#;
    assert_eq!(
        items(Encoding::Json, json),
        [
            item("RequestPayload", "", "", false),
            item("MaximumItems", "Integer", "1", true),
            item("0x42002C", "Integer", "Encrypt|Decrypt", false),
        ]
    );
    let xml = r#"<?xml version="1.0"?><RequestPayload xmlns="u"><KeyFormatType type="Enumeration" value="PKCS_8"/><TTLV tag="0x420092" type="Structure"></TTLV></RequestPayload>"#;
    assert_eq!(
        items(Encoding::Xml, xml),
        [
            item("RequestPayload", "", "", false),
            item("KeyFormatType", "Enumeration", "PKCS_8", false),
            item("0x420092", "Structure", "", false),
        ]
    );
    assert!(kmipkit::codec::json::decode(json).is_ok());
}
