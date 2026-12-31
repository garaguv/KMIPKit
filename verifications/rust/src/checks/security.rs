//! What a server must refuse, and that it goes on attending. A few messages of
//! each kind, one after the other: this looks for what is missing, and does not
//! try to bring a server down. What it finds goes to the maker of the server
//! first, in private.

use std::cell::Cell;
use std::io::{Error as IoError, ErrorKind as IoKind, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use kmipkit::client::Client;
use kmipkit::codec::{json, xml};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, RevocationReason};
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{Operation, QueryFunction, RevocationReasonCode, State, Tag};
use kmipkit::transport::Encoding;
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Error, ErrorKind};
use openssl::pkcs12::Pkcs12;
use openssl::ssl::{
    HandshakeError, SslConnector, SslFiletype, SslMethod, SslStream, SslVerifyMode, SslVersion,
};

use crate::harness::{
    Area, Checked, Fail, Identity, Outcome, Reach, Session, Transport, ensure, https_path,
};
use crate::kit;
use crate::local;
use crate::options::option;

/// How long an answer, or the end of the connection, is waited for.
const WAIT: Duration = Duration::from_secs(10);

/// The levels of the message that is too deep.
const LEVELS: usize = 10_000;

pub fn run(s: &mut Session) {
    tls(s);
    clients(s);
    messages(s);
}

// --- TLS -------------------------------------------------------------------

fn tls(s: &mut Session) {
    const AREA: Area = Area::SecurityTls;
    for (row, version) in [
        ("TLS 1.0 is refused", SslVersion::TLS1),
        ("TLS 1.1 is refused", SslVersion::TLS1_1),
    ] {
        // [security-tls/old-version]
        // A handshake that offers only that old version of TLS has to be refused. That is what
        // passes.
        // It makes 2 checks: TLS 1.0 is refused | TLS 1.1 is refused.
        // No message here: what is tried is the handshake.
        s.check_once(
            AREA,
            row,
            "nothing newer offered",
            "A TLS handshake that offers only that version, after a Query that works",
            &[],
            |s| {
                attends(s)?;
                old_version(s, version)
            },
        );
    }
    let sent = "Locate, of a name nobody has, without a credential, after a Query that works";
    // [security-tls/a-client-without-a-certificate]
    // A client that shows no certificate and sends no Credential has to be refused, in the
    // handshake or in its first request.
    // KMIP: Authentication (9.4).
    // No message here: what is tried is who is let in; the request is a Query.
    s.check_once(
        AREA,
        "A client without a certificate is refused",
        "nor a credential",
        sent,
        &[],
        |s| refused(s, Identity::None),
    );
    // [security-tls/a-certificate-of-another-authority]
    // A client whose certificate is of an authority made here, which the server does not know, has
    // to be refused.
    // KMIP: Authentication (9.4).
    // No message here: what is tried is who is let in; the request is a Query.
    s.check_once(
        AREA,
        "A certificate of another authority is refused",
        "one made here",
        sent,
        &[],
        |s| {
            let key = local::ec(openssl::nid::Nid::X9_62_PRIME256V1);
            let name = s.name();
            let certificate = local::ok(local::certificate(key, &name))?;
            let certificate = local::ok(openssl::x509::X509::from_der(&certificate))?;
            refused(
                s,
                Identity::Pem(
                    local::ok(certificate.to_pem())?,
                    local::ok(key.private_key_to_pem_pkcs8())?,
                ),
            )
        },
    );
    // [security-tls/a-certificate-that-has-ended-is-refused]
    // A client whose certificate has ended has to be refused.
    // KMIP: Authentication (9.4).
    // No message here: what is tried is who is let in; the request is a Query.
    s.check_once(
        AREA,
        "A certificate that has ended is refused",
        "that of --ended-cert",
        sent,
        &["--ended-cert"],
        |s| refused(s, files("ended")),
    );
}

/// The certificate and the key of `--<which>-cert` and `--<which>-key`.
fn files(which: &str) -> Identity {
    let file = |what: &str| option(&format!("{which}-{what}")).expect("a check needs it");
    Identity::Files(file("cert"), file("key"))
}

/// That the server attends whom it must, or its refusals say nothing.
fn attends(s: &mut Session) -> Checked {
    s.reconnect();
    let asked = [QueryFunction::QueryServerInformation];
    s.go("Query", |c| c.query(asked)).map(|_| ())
}

fn old_version(s: &mut Session, version: SslVersion) -> Checked {
    let mut connector = connector(true)?;
    // What OpenSSL itself asks of a connection leaves these versions out.
    local::ok(connector.set_cipher_list("ALL:@SECLEVEL=0"))?;
    local::ok(connector.set_min_proto_version(Some(version)))?;
    local::ok(connector.set_max_proto_version(Some(version)))?;
    let error = match connector.build().connect(&server_name(), socket(s)?) {
        Ok(stream) => {
            return Err(Fail::wrong(format!(
                "the server accepted {}",
                stream.ssl().version_str()
            )));
        }
        Err(HandshakeError::SetupFailure(error)) => error.to_string(),
        Err(HandshakeError::Failure(half) | HandshakeError::WouldBlock(half)) => {
            let error = half.into_error();
            if error.io_error().is_some_and(is_timeout) {
                return Err(silent("the handshake"));
            }
            error.to_string()
        }
    };
    // Said here, before anything was sent.
    for own in ["no protocols available", "no ciphers available"] {
        if error.contains(own) {
            let why = "the OpenSSL of this program does not have that version";
            return Err(Fail(Outcome::NotRun(why.into())));
        }
    }
    s.note(format!("refused: {error}"));
    Ok(())
}

/// That a client with this identity, and no credential, is not attended.
fn refused(s: &mut Session, identity: Identity) -> Checked {
    attends(s)?;
    let name = s.name();
    let client = s.builder_to(&Reach {
        identity: Some(identity),
        no_credential: true,
        ..Reach::default()
    });
    match client
        .connect()
        .and_then(|mut c| c.locate().name(&name).send())
    {
        Ok(_) => Err(Fail::wrong(
            "the server answered it: Success. Anybody who reaches the server is attended",
        )),
        Err(error) => match error.kind() {
            ErrorKind::Server | ErrorKind::Connection | ErrorKind::Tls | ErrorKind::Http => {
                s.note(format!("refused: {error}"));
                Ok(())
            }
            ErrorKind::Timeout => Err(silent("the request")),
            _ => Err(Session::fail("Locate", error)),
        },
    }
}

fn silent(what: &str) -> Fail {
    Fail::wrong(format!(
        "the server neither answered {what} nor closed the connection"
    ))
}

// --- A second client -------------------------------------------------------

/// What the second client tries on the key of the first, by its identifier and
/// its name, and what it got if the server attended it.
type Attempt = fn(&mut Client, &Identifier, &str) -> Result<Option<String>, Error>;

const ATTEMPTS: &[(&str, Attempt)] = &[
    ("Locate", |c, _, name| {
        let found = c.locate().name(name).send()?;
        Ok((!found.unique_identifiers.is_empty()).then(|| "it found the key".into()))
    }),
    ("Get", |c, id, _| {
        let got = c.get(id).send();
        got.map(|_| Some("it got the key".into()))
    }),
    ("Get Attributes", |c, id, _| {
        let read = c.get_attributes(id).send()?.attributes.len();
        Ok(Some(format!("it read {read} attributes of the key")))
    }),
    ("Encrypt", |c, id, _| {
        let done = c.encrypt(id, [7; 16]).parameters(kit::gcm()).send();
        done.map(|_| Some("it encrypted with the key".into()))
    }),
    ("Add Attribute", |c, id, _| {
        let done = c.add_attribute(id, Attribute::Comment("not its own".into()));
        done.send().map(|_| Some("it changed the key".into()))
    }),
    ("Revoke", |c, id, _| {
        let reason = RevocationReason {
            code: RevocationReasonCode::CessationOfOperation.into(),
            message: None,
        };
        let done = c.revoke(id, reason).send();
        done.map(|_| Some("it revoked the key".into()))
    }),
    ("Destroy", |c, id, _| {
        let done = c.destroy(id).send();
        done.map(|_| Some("it destroyed the key".into()))
    }),
];

fn clients(s: &mut Session) {
    for (row, attempt) in ATTEMPTS {
        // [security-clients/key-of-the-first]
        // A second client is refused that operation on a key of the first, and the key is as it
        // was. That is what passes.
        // It makes 7 checks: Locate | Get | Get Attributes | Encrypt | and more.
        // No message here: the message is the one of that operation, with the certificate of
        // another client.
        s.check_if(
            Area::SecurityClients,
            row,
            "a key of the first client",
            &format!(
                "Create, Activate; {row}, with the certificate of --other-cert and no credential; \
                 Get Attributes (State)"
            ),
            &["--other-cert"],
            |s| second_client(s, row, *attempt),
        );
    }
}

fn second_client(s: &mut Session, step: &str, attempt: Attempt) -> Checked {
    let name = s.name();
    let made = s.go("Create", |c| {
        c.create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .name(&name)
    })?;
    let id = made.unique_identifier;
    s.track(&id);
    kit::activate(s, &id)?;
    let other = s.builder_to(&Reach {
        identity: Some(files("other")),
        no_credential: true,
        ..Reach::default()
    });
    let attended = other.connect().and_then(|mut c| {
        c.query([QueryFunction::QueryServerInformation]).send()?;
        Ok(c)
    });
    let mut other =
        attended.map_err(|error| Session::fail("Query, as the second client", error))?;
    let got = attempt(&mut other, &id, &name);
    match got {
        Ok(None) => {}
        Ok(Some(what)) => return Err(Fail::wrong(format!("{what}, which is not its own"))),
        Err(error) if error.kind() == ErrorKind::Server => s.note(format!("refused: {error}")),
        Err(error) => return Err(Session::fail(step, error)),
    }
    // Refused, and done all the same?
    kit::expect_state(s, &id, State::Active)
}

// --- Messages --------------------------------------------------------------

/// A message that is wrong, as it is sent.
struct Bad {
    bytes: Vec<u8>,
    /// What the *Content-Length* says, over HTTPS.
    says: usize,
    /// Whether the client says that it has no more to send, since the server
    /// waits for the rest otherwise, and does well.
    ends: bool,
}

impl Bad {
    fn whole(bytes: Vec<u8>) -> Checked<Bad> {
        let says = bytes.len();
        let ends = false;
        Ok(Bad { bytes, says, ends })
    }

    fn cut(mut bytes: Vec<u8>, at: usize) -> Checked<Bad> {
        let (says, ends) = (bytes.len(), true);
        bytes.truncate(at);
        Ok(Bad { bytes, says, ends })
    }
}

const TWO_GB: usize = 0x7FFF_FFF8;

type Make = fn(&mut Session) -> Checked<Bad>;

const MESSAGES: &[(&str, Make)] = &[
    ("Cut: its first four bytes", |s| {
        Bad::cut(question(s, None)?, 4)
    }),
    ("Cut: half of it", |s| {
        let question = question(s, None)?;
        let half = question.len() / 2;
        Bad::cut(question, half)
    }),
    ("Too long: it says that it has 2 GB", |s| {
        let mut bytes = question(s, None)?;
        if encoding(s) == Encoding::Ttlv {
            bytes[4..8].copy_from_slice(&(TWO_GB as u32).to_be_bytes());
        }
        let (says, ends) = (TWO_GB, true);
        Ok(Bad { bytes, says, ends })
    }),
    ("Too long: a text of 8 MB", |s| {
        Bad::whole(question(s, Some("a".repeat(8 << 20)))?)
    }),
    ("Too deep: 10,000 structures", |s| {
        Bad::whole(match encoding(s) {
            Encoding::Ttlv => (0..LEVELS)
                .flat_map(|level| {
                    let inside = 8 * (LEVELS - 1 - level) as u32;
                    let head = [0x42, 0x00, 0x78, 0x01];
                    head.into_iter().chain(inside.to_be_bytes())
                })
                .collect(),
            Encoding::Json => {
                let open = r#"{"tag":"RequestMessage","type":"Structure","value":["#;
                (open.repeat(LEVELS) + &"]}".repeat(LEVELS)).into_bytes()
            }
            _ => {
                let (open, close) = ("<RequestMessage>", "</RequestMessage>");
                (open.repeat(LEVELS) + &close.repeat(LEVELS)).into_bytes()
            }
        })
    }),
    ("Wrong length: an item longer than its structure", |s| {
        only_ttlv(s)?;
        let mut bytes = question(s, None)?;
        // The last one is an enumeration, *Query Function*: 16 bytes.
        let length = bytes.len() - 12;
        bytes[length..length + 4].copy_from_slice(&64u32.to_be_bytes());
        Bad::whole(bytes)
    }),
    ("Wrong length: an Integer of 8 bytes", |s| {
        only_ttlv(s)?;
        let mut bytes = question(s, None)?;
        let at = integer(&bytes);
        bytes[at + 4..at + 8].copy_from_slice(&8u32.to_be_bytes());
        Bad::whole(bytes)
    }),
    ("Wrong length: a negative one", |s| {
        only_ttlv(s)?;
        let mut bytes = question(s, None)?;
        let at = integer(&bytes);
        bytes[at + 4..at + 8].copy_from_slice(&(-8i32).to_be_bytes());
        Bad::whole(bytes)
    }),
];

/// Where an *Integer* of a message is: its *Protocol Version Minor*.
fn integer(message: &[u8]) -> usize {
    let tag = [0x42, 0x00, 0x6B, 0x02];
    let mut places = message.windows(4);
    let place = places.position(|bytes| bytes == tag);
    place.expect("a Protocol Version")
}

fn only_ttlv(s: &Session) -> Checked {
    let has_lengths = encoding(s) == Encoding::Ttlv;
    let why = "JSON and XML have no lengths";
    has_lengths
        .then_some(())
        .ok_or_else(|| Fail(Outcome::NotRun(why.into())))
}

fn encoding(s: &Session) -> Encoding {
    match s.config.transport {
        Transport::JsonHttps => Encoding::Json,
        Transport::XmlHttps => Encoding::Xml,
        _ => Encoding::Ttlv,
    }
}

/// A *Query* that is right, with this *Client Correlation Value*.
fn question(s: &Session, correlation: Option<String>) -> Checked<Vec<u8>> {
    let function = QueryFunction::QueryServerInformation as u32;
    let asked = Ttlv::new(Tag::QueryFunction, Value::Enumeration(function));
    let item = RequestBatchItem::new(Operation::Query, vec![asked]);
    let mut message = RequestMessage::new(s.version(), vec![item]);
    message.header.client_correlation_value = correlation;
    let wrong = |error: String| Fail::wrong(format!("the request cannot be written: {error}"));
    let item = message.encode().map_err(|error| wrong(error.to_string()))?;
    match encoding(s) {
        Encoding::Ttlv => ttlv::encode(&item).map_err(|error| wrong(error.to_string())),
        Encoding::Json => json::encode(&item)
            .map(String::into_bytes)
            .map_err(|error| wrong(error.to_string())),
        _ => xml::encode(&item)
            .map(String::into_bytes)
            .map_err(|error| wrong(error.to_string())),
    }
}

fn messages(s: &mut Session) {
    // The message after which the server attended nobody.
    let gone: Cell<Option<&str>> = Cell::new(None);
    for &(row, make) in MESSAGES {
        // [security-messages/sent-once]
        // A message that is wrong is refused or its connection closed, and the server goes on
        // attending the others. That is what passes.
        // It makes 8 checks: Cut: its first four bytes | Cut: half of it | Too long: it says that
        // it has 2 GB | Too long: a text of 8 MB | and more.
        // No message here: the message is not KMIP: it is cut, too long, too deep or with a wrong
        // length.
        s.check_once(
            Area::SecurityMessages,
            row,
            "sent once, with a connection of another client open",
            "The message, over a new connection; then a Query over the one that was open, and over \
             another new one",
            &[],
            |s| {
                if let Some(row) = gone.get() {
                    let why = format!("the server attends nobody since \"{row}\"");
                    return Err(Fail(Outcome::NotRun(why)));
                }
                let bad = make(s)?;
                let begun = Instant::now();
                let mut open = connected(s)?;
                let answer = say(s, &mut connected(s)?, &bad)?;
                let took = begun.elapsed();
                let kept = asks(s, &mut open);
                let again = attends_again(s);
                if again.is_none() {
                    gone.set(Some(row));
                    return Err(Fail::wrong(format!(
                        "after it the server attends nobody: a new Query had no answer in {} seconds",
                        WAIT.as_secs()
                    )));
                }
                ensure(again == Some(0), || {
                    "after it the server did not attend a new connection at first, and did later: \
                     it may have started again"
                        .into()
                })?;
                if let Err(why) = kept
                    // Or it is one that closes a connection nobody uses for as long.
                    && stays_open(s, took)
                {
                    return Err(Fail::wrong(format!(
                        "after it the server closed the connection of another client: {why}"
                    )));
                }
                let Some(answer) = answer else {
                    return Err(silent("it"));
                };
                s.note(answer);
                Ok(())
            },
        );
    }
}

/// Whether a new connection is attended: how many times it was not before, and
/// nothing if it was not in [`WAIT`].
fn attends_again(s: &Session) -> Option<u32> {
    let begun = Instant::now();
    let mut failed = 0;
    loop {
        if connected(s).is_ok_and(|mut stream| asks(s, &mut stream).is_ok()) {
            return Some(failed);
        }
        if begun.elapsed() > WAIT {
            return None;
        }
        failed += 1;
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Whether a connection that says nothing for so long is still attended.
fn stays_open(s: &Session, long: Duration) -> bool {
    connected(s).is_ok_and(|mut stream| {
        std::thread::sleep(long);
        asks(s, &mut stream).is_ok()
    })
}

/// A right *Query* over this connection, which has to be answered.
fn asks(s: &Session, stream: &mut SslStream<TcpStream>) -> Result<(), String> {
    let question = question(s, None).and_then(Bad::whole);
    let question = question.map_err(|Fail(outcome)| outcome.to_string())?;
    match say(s, stream, &question).map_err(|Fail(outcome)| outcome.to_string())? {
        Some(answer) if answer.contains("Success") => Ok(()),
        Some(other) => Err(other),
        None => Err("no answer".into()),
    }
}

/// Sends a message and says what the server did: what it answered or that it
/// closed the connection, and nothing if it did neither.
fn say(s: &Session, stream: &mut SslStream<TcpStream>, bad: &Bad) -> Checked<Option<String>> {
    let https = s.config.transport != Transport::TtlvTls;
    let mut sent = Vec::new();
    if https {
        let path = https_path();
        let content = encoding(s).content_type();
        let (host, length) = (server_name(), bad.says);
        sent = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: {content}\r\n\
             Content-Length: {length}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
    }
    sent.extend(&bad.bytes);
    // A server may answer, or close, before it has read everything.
    let _ = stream.write_all(&sent).and_then(|()| stream.flush());
    if bad.ends {
        let _ = stream.shutdown();
        let _ = stream.get_ref().shutdown(Shutdown::Write);
    }
    let begun = Instant::now();
    let mut answer = Vec::new();
    let mut part = [0; 4096];
    let closed = loop {
        if !https && whole(&answer) || answer.len() > 1 << 25 {
            break false;
        }
        match stream.read(&mut part) {
            Ok(0) => break true,
            Ok(read) => answer.extend(&part[..read]),
            Err(error) if is_timeout(&error) => break false,
            Err(_) => break true,
        }
        if begun.elapsed() > WAIT {
            break false;
        }
    };
    Ok(match (answer.is_empty(), closed) {
        (true, true) => Some("it closed the connection".into()),
        (true, false) => None,
        (false, _) => Some(format!("it answered {}", summary(s, &answer))),
    })
}

/// Whether there is a TTLV message whole.
fn whole(answer: &[u8]) -> bool {
    let length = |bytes: &[u8]| u32::from_be_bytes(bytes.try_into().expect("four bytes"));
    answer.len() >= 8 && answer.len() - 8 >= length(&answer[4..8]) as usize
}

/// The *Result Status* and *Result Reason* of an answer, or the first line of
/// HTTP if it has none.
fn summary(s: &Session, answer: &[u8]) -> String {
    let mut body = answer;
    let mut line = String::new();
    if s.config.transport != Transport::TtlvTls {
        let end = answer.windows(4).position(|bytes| bytes == b"\r\n\r\n");
        let (head, rest) = answer.split_at(end.map_or(answer.len(), |end| end + 4));
        let head = String::from_utf8_lossy(head);
        line = head.lines().next().unwrap_or_default().into();
        body = rest;
    }
    let text = || std::str::from_utf8(body).ok();
    let item = match encoding(s) {
        Encoding::Ttlv => ttlv::decode(body).ok(),
        Encoding::Json => text().and_then(|text| json::decode(text).ok()),
        _ => text().and_then(|text| xml::decode(text).ok()),
    };
    let message = item.and_then(|item| ResponseMessage::decode(&item).ok());
    match message
        .as_ref()
        .and_then(|message| message.batch_items.first())
    {
        Some(item) => match &item.result_reason {
            Some(reason) => format!("{}: {reason}", item.result_status),
            None => item.result_status.to_string(),
        },
        None if line.is_empty() => "something that is not KMIP".into(),
        None => line,
    }
}

// --- A connection without the library --------------------------------------

fn connected(s: &Session) -> Checked<SslStream<TcpStream>> {
    let connector = connector(false)?.build();
    connector
        .connect(&server_name(), socket(s)?)
        .map_err(|error| {
            Fail(Outcome::Transport {
                step: "the handshake".into(),
                error: error.to_string(),
            })
        })
}

/// A connector as the options say. A handshake that is to be refused looks at
/// no certificate: nothing is sent over it.
fn connector(refused: bool) -> Checked<openssl::ssl::SslConnectorBuilder> {
    let mut connector = local::ok(SslConnector::builder(SslMethod::tls_client()))?;
    if refused || option("insecure").is_some() {
        connector.set_verify(SslVerifyMode::NONE);
    }
    if let Some(ca) = option("ca") {
        local::ok(connector.set_ca_file(ca))?;
    }
    if let (Some(certificate), Some(key)) = (option("cert"), option("key")) {
        local::ok(connector.set_certificate_chain_file(certificate))?;
        local::ok(connector.set_private_key_file(key, SslFiletype::PEM))?;
    }
    if let Some(archive) = option("pkcs12") {
        let archive = local::ok(Pkcs12::from_der(&local::io(std::fs::read(archive))?))?;
        let password = option("pkcs12-password").unwrap_or_default();
        let parts = local::ok(archive.parse2(&password))?;
        if let Some(certificate) = &parts.cert {
            local::ok(connector.set_certificate(certificate))?;
        }
        if let Some(key) = &parts.pkey {
            local::ok(connector.set_private_key(key))?;
        }
        for between in parts.ca.into_iter().flatten() {
            local::ok(connector.add_extra_chain_cert(between))?;
        }
    }
    Ok(connector)
}

fn server_name() -> String {
    let name = option("server-name").or_else(|| option("host"));
    name.expect("--host was checked when the run started")
}

fn socket(s: &Session) -> Checked<TcpStream> {
    let host = option("host").expect("--host was checked when the run started");
    let connected = (host.as_str(), s.config.transport.port())
        .to_socket_addrs()
        .and_then(|addresses| {
            let mut last = IoError::from(IoKind::AddrNotAvailable);
            for address in addresses {
                match TcpStream::connect_timeout(&address, WAIT) {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last = error,
                }
            }
            Err(last)
        });
    let stream = local::io(connected)?;
    local::io(stream.set_read_timeout(Some(WAIT)))?;
    local::io(stream.set_write_timeout(Some(WAIT)))?;
    Ok(stream)
}

fn is_timeout(error: &IoError) -> bool {
    matches!(error.kind(), IoKind::WouldBlock | IoKind::TimedOut)
}
