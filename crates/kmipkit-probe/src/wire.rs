//! How the probe reaches the server: the library's own transports, each
//! wrapped so that every exchange can be written to a transcript; or a
//! transcript played back, so that a run can be repeated without the server.
//!
//! The boundary is the library's [`Transport`]: what goes in is the request
//! in TTLV and how JSON and XML are written for it (the [`Naming`]); what
//! comes out is the answer in TTLV, with its text when it was JSON or XML,
//! or the transport's error. Everything the probe decides comes from what
//! the client makes of that, so a transcript played back gives the same
//! decisions.
//!
//! A transcript never holds a credential nor key material. The
//! *Authentication* of every request is taken out before it is written (and
//! before a request is compared with one played back). Every Byte String and
//! Big Integer, whatever its tag, is written as zeros, but those known to be
//! public; and so is everything inside the items that hold secrets
//! ([`SECRET`]). What cannot be read cannot be seen to be harmless: such an
//! answer is left out, and the transcript says so.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use kmipkit::codec::{self, Naming};
use kmipkit::spec::{Enumeration as _, Tag};
use kmipkit::transport::https::HttpsTransport;
use kmipkit::transport::tls::{TlsConfig, TlsTransport};
use kmipkit::transport::{self, Encoding, Received, Transport};
use kmipkit::ttlv::{self, Limits, Ttlv, Value};
use serde_json::{Value as Json, json};

/// One way of talking to the server: a transport and the encoding of its
/// messages. The names are those of `--transports`, as in `kmipkit-verify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Channel {
    /// TTLV straight over TLS (`ttlv-tls`, port 5696 by default).
    TtlvTls,
    /// TTLV in HTTPS requests (`ttlv-https`, port 5696 and path `/kmip`).
    TtlvHttps,
    /// JSON in HTTPS requests (`json-https`).
    JsonHttps,
    /// XML in HTTPS requests (`xml-https`).
    XmlHttps,
}

impl Channel {
    /// Every channel, in the order of the report.
    pub const ALL: &[Channel] = &[
        Channel::TtlvTls,
        Channel::TtlvHttps,
        Channel::JsonHttps,
        Channel::XmlHttps,
    ];

    /// The name in `--transports`.
    pub fn key(self) -> &'static str {
        match self {
            Channel::TtlvTls => "ttlv-tls",
            Channel::TtlvHttps => "ttlv-https",
            Channel::JsonHttps => "json-https",
            Channel::XmlHttps => "xml-https",
        }
    }

    /// The channel named `key` in `--transports`.
    pub fn from_key(key: &str) -> Option<Channel> {
        Channel::ALL
            .iter()
            .copied()
            .find(|channel| channel.key() == key)
    }

    /// How the report names it.
    pub fn label(self) -> &'static str {
        match self {
            Channel::TtlvTls => "TTLV/TLS",
            Channel::TtlvHttps => "TTLV/HTTPS",
            Channel::JsonHttps => "JSON/HTTPS",
            Channel::XmlHttps => "XML/HTTPS",
        }
    }

    /// The encoding of its messages.
    pub fn encoding(self) -> Encoding {
        match self {
            Channel::TtlvTls | Channel::TtlvHttps => Encoding::Ttlv,
            Channel::JsonHttps => Encoding::Json,
            Channel::XmlHttps => Encoding::Xml,
        }
    }

    /// Whether its messages are JSON or XML, which the settings of a
    /// profile are about.
    pub fn is_text(self) -> bool {
        self.encoding() != Encoding::Ttlv
    }

    /// Whether it is HTTPS.
    pub fn is_https(self) -> bool {
        self != Channel::TtlvTls
    }
}

/// Where the server is and how to reach it.
#[derive(Debug, Clone)]
pub(crate) struct Address {
    pub host: String,
    pub tls_port: u16,
    pub https_port: u16,
    pub https_path: String,
    pub tls: TlsConfig,
}

/// The transcript of a run: what went to the server and what came back,
/// in order, one JSON object per line. [`Transcript::text`] is what is
/// written to a file; [`Transcript::parse`] reads it back.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Transcript {
    entries: Vec<Json>,
}

impl Transcript {
    /// The first line of a transcript file.
    const HEADER: &'static str = "kmipkit-probe transcript 1";

    /// The transcript as text: a first line that says what it is, then one
    /// JSON object per line.
    pub fn text(&self) -> String {
        let mut text = format!("{}\n", Transcript::HEADER);
        for entry in &self.entries {
            text.push_str(&entry.to_string());
            text.push('\n');
        }
        text
    }

    /// Reads a transcript written by [`text`](Transcript::text).
    pub fn parse(text: &str) -> Result<Transcript, String> {
        let mut lines = text.lines();
        if lines.next() != Some(Transcript::HEADER) {
            return Err(format!(
                "not a transcript: the first line is not `{}`",
                Transcript::HEADER
            ));
        }
        let mut entries = Vec::new();
        for (number, line) in lines.enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: Json = serde_json::from_str(line)
                .map_err(|error| format!("line {}: {error}", number + 2))?;
            entries.push(entry);
        }
        Ok(Transcript { entries })
    }

    /// How many exchanges and connections it holds.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it holds nothing.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// What happens to the exchanges: written down, or played back.
enum Mode {
    /// Nothing is kept.
    Live,
    /// Every exchange is added to a transcript.
    Recording(Transcript),
    /// The answers come from a transcript, in order; `mismatch` says where
    /// the run first asked something the transcript does not have.
    Replaying {
        transcript: Transcript,
        next: usize,
        mismatch: Option<String>,
    },
}

/// How the probe opens connections: to the server, or to a transcript.
#[derive(Clone)]
pub(crate) struct Link {
    address: Address,
    mode: Arc<Mutex<Mode>>,
}

impl Link {
    pub fn live(address: Address, record: bool) -> Link {
        let mode = if record {
            Mode::Recording(Transcript::default())
        } else {
            Mode::Live
        };
        Link {
            address,
            mode: Arc::new(Mutex::new(mode)),
        }
    }

    pub fn replay(address: Address, transcript: Transcript) -> Link {
        Link {
            address,
            mode: Arc::new(Mutex::new(Mode::Replaying {
                transcript,
                next: 0,
                mismatch: None,
            })),
        }
    }

    /// The transcript recorded so far, if this link records.
    pub fn transcript(&self) -> Option<Transcript> {
        match &*self.mode.lock().unwrap_or_else(|e| e.into_inner()) {
            Mode::Recording(transcript) => Some(transcript.clone()),
            _ => None,
        }
    }

    /// Where a run played back first differed from its transcript, if it
    /// did; and whether it used every entry of it.
    pub fn replay_mismatch(&self) -> Option<String> {
        match &*self.mode.lock().unwrap_or_else(|e| e.into_inner()) {
            Mode::Replaying {
                transcript,
                next,
                mismatch,
            } => mismatch.clone().or_else(|| {
                (*next != transcript.len()).then(|| {
                    format!(
                        "the run used {next} of the {} entries of the transcript",
                        transcript.len()
                    )
                })
            }),
            _ => None,
        }
    }

    /// Opens a connection over `channel`, without sending anything.
    pub fn open(&self, channel: Channel) -> Result<Box<dyn Transport>, transport::Error> {
        let mut mode = self.mode.lock().unwrap_or_else(|e| e.into_inner());
        if let Mode::Replaying { .. } = &*mode {
            let entry = json!({ "open": channel.key() });
            return match replay(&mut mode, &entry) {
                Ok(answer) => match answer.get("error") {
                    Some(error) => Err(error_from_json(error, channel.encoding())),
                    None => Ok(Box::new(Played {
                        channel,
                        mode: Arc::clone(&self.mode),
                    })),
                },
                Err(error) => Err(error),
            };
        }
        // Connecting writes lines of the logs, for a function of the program.
        drop(mode);
        let opened = self.connect(channel);
        let mut mode = self.mode.lock().unwrap_or_else(|e| e.into_inner());
        if let Mode::Recording(transcript) = &mut *mode {
            let mut entry = json!({ "open": channel.key() });
            if let Err(error) = &opened {
                entry["error"] = error_to_json(error);
            }
            transcript.entries.push(entry);
        }
        let inner = opened?;
        Ok(Box::new(Recorded {
            inner,
            channel,
            mode: Arc::clone(&self.mode),
        }))
    }

    fn connect(&self, channel: Channel) -> Result<Box<dyn Transport>, transport::Error> {
        let address = &self.address;
        let encoding = channel.encoding();
        Ok(if channel.is_https() {
            Box::new(
                HttpsTransport::connect(&address.host, address.https_port, &address.tls)?
                    .with_path(address.https_path.clone())
                    .with_encoding(encoding),
            )
        } else {
            Box::new(
                TlsTransport::connect(&address.host, address.tls_port, &address.tls)?
                    .with_encoding(encoding),
            )
        })
    }
}

/// Takes the next entry of the transcript, which must be `expected`
/// (compared without its answer), and gives it whole.
fn replay(mode: &mut Mode, expected: &Json) -> Result<Json, transport::Error> {
    let Mode::Replaying {
        transcript,
        next,
        mismatch,
    } = mode
    else {
        unreachable!("only a link that replays replays");
    };
    let fail = |mismatch: &mut Option<String>, what: String| {
        if mismatch.is_none() {
            *mismatch = Some(what.clone());
        }
        transport::Error::Configuration(format!("transcript: {what}"))
    };
    let Some(entry) = transcript.entries.get(*next) else {
        return Err(fail(
            mismatch,
            format!("the run went on after its end, with {expected}"),
        ));
    };
    let asked = |entry: &Json| {
        let mut asked = entry.clone();
        if let Some(map) = asked.as_object_mut() {
            map.remove("error");
            map.remove("ttlv");
            map.remove("text");
            map.remove("omitted");
        }
        asked
    };
    if asked(entry) != *expected {
        return Err(fail(
            mismatch,
            format!(
                "entry {} is {}, and the run asked {expected}",
                *next + 1,
                asked(entry)
            ),
        ));
    }
    *next += 1;
    Ok(entry.clone())
}

/// A connection to the server whose exchanges a transcript may record.
struct Recorded {
    inner: Box<dyn Transport>,
    channel: Channel,
    mode: Arc<Mutex<Mode>>,
}

impl Recorded {
    fn record(
        &self,
        naming: Option<&Naming>,
        request: &[u8],
        result: &Result<Received, transport::Error>,
    ) {
        let mut mode = self.mode.lock().unwrap_or_else(|e| e.into_inner());
        if let Mode::Recording(transcript) = &mut *mode {
            let mut entry = exchange_entry(self.channel, naming, request);
            match result {
                Ok(received) => {
                    match without_secrets(&received.ttlv) {
                        Some(ttlv) => entry["ttlv"] = Json::String(hex(&ttlv)),
                        None => entry["omitted"] = OMITTED.into(),
                    }
                    if let Some((_, text)) = &received.text {
                        match text_without_secrets(self.channel, naming, text) {
                            Some(text) => entry["text"] = Json::String(text),
                            None => entry["omitted"] = OMITTED.into(),
                        }
                    }
                }
                Err(error) => entry["error"] = error_to_json(error),
            }
            transcript.entries.push(entry);
        }
    }
}

impl Transport for Recorded {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        self.exchange_keeping_text(request)
            .map(|received| received.ttlv)
    }

    fn exchange_keeping_text(&mut self, request: &[u8]) -> Result<Received, transport::Error> {
        let result = self.inner.exchange_keeping_text(request);
        self.record(None, request, &result);
        result
    }

    fn exchange_naming(
        &mut self,
        request: &[u8],
        naming: &Naming,
    ) -> Result<Received, transport::Error> {
        let result = self.inner.exchange_naming(request, naming);
        self.record(Some(naming), request, &result);
        result
    }

    fn encoding(&self) -> Option<Encoding> {
        self.inner.encoding()
    }
}

/// A connection whose answers come from a transcript.
struct Played {
    channel: Channel,
    mode: Arc<Mutex<Mode>>,
}

impl Played {
    fn play(&self, naming: Option<&Naming>, request: &[u8]) -> Result<Received, transport::Error> {
        let mut mode = self.mode.lock().unwrap_or_else(|e| e.into_inner());
        let entry = replay(&mut mode, &exchange_entry(self.channel, naming, request))?;
        if let Some(error) = entry.get("error") {
            return Err(error_from_json(error, self.channel.encoding()));
        }
        let ttlv = entry
            .get("ttlv")
            .and_then(Json::as_str)
            .and_then(unhex)
            .unwrap_or_default();
        let text = entry
            .get("text")
            .and_then(Json::as_str)
            .map(|text| (self.channel.encoding(), text.as_bytes().to_vec()));
        Ok(Received { ttlv, text })
    }
}

impl Transport for Played {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        self.play(None, request).map(|received| received.ttlv)
    }

    fn exchange_keeping_text(&mut self, request: &[u8]) -> Result<Received, transport::Error> {
        self.play(None, request)
    }

    fn exchange_naming(
        &mut self,
        request: &[u8],
        naming: &Naming,
    ) -> Result<Received, transport::Error> {
        self.play(Some(naming), request)
    }

    fn encoding(&self) -> Option<Encoding> {
        Some(self.channel.encoding())
    }
}

/// The entry of an exchange, without its answer.
fn exchange_entry(channel: Channel, naming: Option<&Naming>, request: &[u8]) -> Json {
    let mut entry = json!({
        "send": channel.key(),
        "request": without_secrets(request).map(|request| hex(&request)),
    });
    if let Some(naming) = naming {
        entry["naming"] = Json::String(naming_text(naming));
    }
    entry
}

/// How JSON and XML are written, as a short text that is the same for the
/// same naming.
pub(crate) fn naming_text(naming: &Naming) -> String {
    let mut parts: Vec<String> = naming
        .vendors
        .iter()
        .map(|vendor| format!("vendor={}", vendor.product))
        .collect();
    let flags = [
        (naming.vendor_names, "vendor_names"),
        (naming.hexadecimal_enumerations, "hexadecimal_enumerations"),
        (naming.hexadecimal_tags, "hexadecimal_tags"),
        (naming.mask_numbers, "mask_numbers"),
        (naming.hexadecimal_numbers, "hexadecimal_numbers"),
        (naming.hexadecimal_date_times, "hexadecimal_date_times"),
        (naming.structure_types, "structure_types"),
        (naming.xml_namespace, "xml_namespace"),
        (naming.strict_reading, "strict_reading"),
    ];
    parts.extend(
        flags
            .iter()
            .filter(|(on, _)| *on)
            .map(|(_, name)| (*name).to_string()),
    );
    parts.join(",")
}

/// What an entry says when an answer, or its text, could not be read.
const OMITTED: &str = "it could not be read, so it may have a key: it is not kept";

/// The items that hold a secret, or whose parts may: nothing inside one is
/// kept.
const SECRET: [Tag; 21] = [
    Tag::Authentication,
    Tag::Credential,
    Tag::CredentialValue,
    Tag::Password,
    Tag::KeyValue,
    Tag::KeyMaterial,
    Tag::OpaqueDataValue,
    Tag::Data,
    Tag::OneTimePassword,
    Tag::Ticket,
    Tag::TicketValue,
    Tag::ServerHashedPassword,
    Tag::HashedPassword,
    Tag::SaltedPassword,
    Tag::OtpSeed,
    Tag::HashedUsernamePassword,
    Tag::HashedPasswordUsername,
    Tag::DerivationData,
    Tag::InputKeyMaterial,
    Tag::Random,
    Tag::Seed,
];

/// The items whose bytes are public and that the probe reads: a certificate,
/// and the number of a request in its message.
const PUBLIC: [Tag; 2] = [Tag::CertificateValue, Tag::UniqueBatchItemId];

/// The message `bytes` without anything that may be secret, or `None` if it
/// cannot be read.
fn without_secrets(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut tree = ttlv::decode(bytes).ok()?;
    hide_secrets(&mut tree);
    ttlv::encode(&tree).ok()
}

/// Takes the *Authentication* out of a message, and everything that may be
/// secret out of the rest.
fn hide_secrets(message: &mut Ttlv) {
    if let Value::Structure(parts) = &mut message.value {
        for part in parts.iter_mut() {
            if let Value::Structure(fields) = &mut part.value {
                fields.retain(|field| field.tag.known() != Some(Tag::Authentication));
            }
        }
    }
    hide(message, false);
}

/// What is written in place of a text that may be secret.
const HIDDEN: &str = "(hidden)";

/// Writes as zeros every Byte String and Big Integer of `item` but those of
/// [`PUBLIC`], and every value inside one of [`SECRET`], or `inside`.
fn hide(item: &mut Ttlv, inside: bool) {
    let tag = item.tag.known();
    let is = |tags: &[Tag]| tag.is_some_and(|tag| tags.contains(&tag));
    let inside = inside || is(&SECRET);
    let public = is(&PUBLIC) && !inside;
    match &mut item.value {
        Value::Structure(children) => {
            for child in children.iter_mut() {
                hide(child, inside);
            }
        }
        Value::ByteString(bytes) | Value::BigInteger(bytes) if !public => bytes.fill(0),
        _ if !inside => {}
        // The whole value is replaced: the old one is erased when dropped.
        Value::TextString(_) => item.value = Value::TextString(HIDDEN.into()),
        Value::Identifier(_) => item.value = Value::Identifier(HIDDEN.into()),
        Value::Reference(_) => item.value = Value::Reference(HIDDEN.into()),
        Value::NameReference(_) => item.value = Value::NameReference(HIDDEN.into()),
        Value::Integer(number) => *number = 0,
        Value::LongInteger(number) | Value::DateTime(number) | Value::DateTimeExtended(number) => {
            *number = 0;
        }
        Value::Interval(number) => *number = 0,
        Value::ByteString(_) | Value::BigInteger(_) => {}
        // What the kind of a credential or the form of a key is.
        Value::Enumeration(_) | Value::Boolean(_) => {}
        // A type this version does not know.
        other => *other = Value::TextString(HIDDEN.into()),
    }
}

/// The text of an answer in JSON or XML: as it arrived if it has nothing
/// that may be secret, nor anything the reader passed over, and else written
/// again without it; `None` if it cannot be read with the names of its
/// exchange.
fn text_without_secrets(channel: Channel, naming: Option<&Naming>, text: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(text).ok()?;
    let limits = Limits::default();
    let mut naming = naming.cloned().unwrap_or_default();
    naming.strict_reading = false;
    let is_json = channel.encoding() == Encoding::Json;
    let tree = if is_json {
        codec::json::decode_naming(text, &limits, &naming)
    } else {
        codec::xml::decode_naming(text, &limits, &naming)
    }
    .ok()?;
    let mut hidden = tree.clone();
    hide_secrets(&mut hidden);
    if hidden == tree && nothing_passed_over(text, is_json) {
        return Some(text.to_string());
    }
    if is_json {
        codec::json::encode_naming(&hidden, &naming)
    } else {
        codec::xml::encode_naming(&hidden, &naming)
    }
    .ok()
}

/// Whether all that `text`, which was read, says is in what was read: no
/// member of an object twice in JSON (the last one counts), nor a comment or
/// a processing instruction in XML.
fn nothing_passed_over(text: &str, is_json: bool) -> bool {
    fn members(json: &Json) -> usize {
        match json {
            Json::Object(object) => object.len() + object.values().map(members).sum::<usize>(),
            Json::Array(items) => items.iter().map(members).sum(),
            _ => 0,
        }
    }
    if !is_json {
        let text = text.trim_start_matches('\u{feff}');
        let body = match text.strip_prefix("<?xml ") {
            Some(declared) => declared.split_once("?>").map_or("", |(_, body)| body),
            None => text,
        };
        return !body.contains("<!") && !body.contains("<?");
    }
    let (mut colons, mut quoted, mut escaped) = (0, false, false);
    for byte in text.bytes() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => quoted = !quoted,
            b':' if !quoted => colons += 1,
            _ => {}
        }
    }
    serde_json::from_str(text).is_ok_and(|json| members(&json) == colons)
}

/// What an error says (`said`) of an answer, without the values it quotes if
/// it is about an item that holds a secret, which `about` or itself names.
/// (It never quotes a Byte String or a Big Integer; a key written with
/// another type it might.)
pub(crate) fn without_quotes(about: &str, said: &str) -> String {
    let secret = |tag: &Tag| [about, said].iter().any(|t| t.contains(tag.wire_name()));
    if !SECRET.iter().any(secret) {
        return said.to_string();
    }
    let mut out = String::new();
    let (mut quoted, mut escaped) = (false, false);
    for c in said.chars() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => {
                if !quoted {
                    out.push_str(HIDDEN);
                }
                quoted = !quoted;
            }
            _ if !quoted => out.push(c),
            _ => {}
        }
    }
    out
}

fn error_to_json(error: &transport::Error) -> Json {
    match error {
        transport::Error::Configuration(message)
        | transport::Error::Setting {
            reason: message, ..
        } => {
            json!({ "kind": "configuration", "message": message })
        }
        transport::Error::Io(error) => {
            json!({ "kind": "io", "io": format!("{:?}", error.kind()), "message": error.to_string() })
        }
        transport::Error::Handshake(message) => json!({ "kind": "handshake", "message": message }),
        transport::Error::Framing(error) => {
            json!({ "kind": "framing", "message": error.to_string() })
        }
        transport::Error::Encoding(message) => json!({ "kind": "encoding", "message": message }),
        // Not the answer: it could not be read, and may have a key.
        transport::Error::DecodeText { error, .. } => json!({
            "kind": "decode_text",
            "path": error.path,
            "message": without_quotes(&error.path, &error.message),
        }),
        transport::Error::Http(message) => json!({ "kind": "http", "message": message }),
        other => json!({ "kind": "other", "message": other.to_string() }),
    }
}

fn error_from_json(error: &Json, encoding: Encoding) -> transport::Error {
    let text = |key: &str| {
        error
            .get(key)
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string()
    };
    match text("kind").as_str() {
        "configuration" => transport::Error::Configuration(text("message")),
        "io" => {
            let kind = match text("io").as_str() {
                "ConnectionRefused" => std::io::ErrorKind::ConnectionRefused,
                "TimedOut" => std::io::ErrorKind::TimedOut,
                "ConnectionReset" => std::io::ErrorKind::ConnectionReset,
                "ConnectionAborted" => std::io::ErrorKind::ConnectionAborted,
                "BrokenPipe" => std::io::ErrorKind::BrokenPipe,
                "UnexpectedEof" => std::io::ErrorKind::UnexpectedEof,
                _ => std::io::ErrorKind::Other,
            };
            transport::Error::Io(std::io::Error::new(kind, text("message")))
        }
        "handshake" => transport::Error::Handshake(text("message")),
        "encoding" => transport::Error::Encoding(text("message")),
        "decode_text" => transport::Error::DecodeText {
            encoding,
            error: codec::Error::new(text("path"), text("message")),
            answer: None,
        },
        "http" => transport::Error::Http(text("message")),
        // Framing and anything else: a failure of the connection, which is
        // what the client makes of them.
        _ => transport::Error::Io(std::io::Error::other(text("message"))),
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_goes_both_ways() {
        let bytes = [0u8, 1, 0xab, 0xff];
        assert_eq!(hex(&bytes), "0001abff");
        assert_eq!(unhex("0001abff").unwrap(), bytes);
        assert!(unhex("abc").is_none());
    }

    /// Opening a connection writes lines of the logs, which go to a function
    /// of the program's: the link is not locked then.
    #[test]
    fn no_line_is_written_with_the_link_locked() {
        type Line = (Arc<Mutex<Mode>>, Vec<bool>);
        static LOOKED: Mutex<Option<Line>> = Mutex::new(None);
        struct Looks;
        impl log::Log for Looks {
            fn enabled(&self, _: &log::Metadata<'_>) -> bool {
                true
            }
            fn log(&self, _: &log::Record<'_>) {
                if let Some((mode, free)) = LOOKED.lock().unwrap().as_mut() {
                    free.push(mode.try_lock().is_ok());
                }
            }
            fn flush(&self) {}
        }
        log::set_logger(&Looks).unwrap();
        log::set_max_level(log::LevelFilter::Trace);

        let link = Link::live(
            Address {
                host: "localhost".to_owned(),
                tls_port: 1,
                https_port: 1,
                https_path: "/kmip".to_owned(),
                tls: TlsConfig::default(),
            },
            true,
        );
        *LOOKED.lock().unwrap() = Some((Arc::clone(&link.mode), Vec::new()));
        for channel in [Channel::TtlvTls, Channel::JsonHttps] {
            assert!(link.open(channel).is_err(), "nothing listens on port 1");
        }
        let (_, free) = LOOKED.lock().unwrap().take().unwrap();
        assert!(free.len() > 1, "no line was written");
        assert!(free.iter().all(|free| *free), "{free:?}");
        assert_eq!(link.transcript().unwrap().len(), 2);
    }

    /// A message of an answer with `payload`.
    fn answer(payload: Vec<Ttlv>) -> Ttlv {
        let payload = Ttlv::structure(Tag::ResponsePayload, payload);
        let item = Ttlv::structure(Tag::BatchItem, vec![payload]);
        Ttlv::structure(Tag::ResponseMessage, vec![item])
    }

    const KEY: &str = "a key that nobody may see";

    /// The places a key or a password can be in a message.
    fn secrets() -> Vec<Ttlv> {
        let bytes = || Value::ByteString(KEY.as_bytes().to_vec());
        let text = || Value::TextString(KEY.into());
        let inside = |tag: Tag, value: Value| {
            let material = Ttlv::new(tag, value);
            Ttlv::structure(Tag::KeyValue, vec![material])
        };
        vec![
            inside(Tag::KeyMaterial, bytes()),
            inside(Tag::KeyMaterial, text()),
            inside(
                Tag::KeyMaterial,
                Value::Structure(vec![Ttlv::new(
                    Tag::Modulus,
                    Value::BigInteger(KEY.as_bytes()[..24].to_vec()),
                )]),
            ),
            Ttlv::new(Tag::OpaqueDataValue, bytes()),
            Ttlv::new(Tag::Data, bytes()),
            Ttlv::new(Tag::Password, text()),
            Ttlv::new(Tag::TicketValue, text()),
            Ttlv::new(Tag::Password, Value::Reference(KEY.into())),
            Ttlv::new(Tag::Password, Value::NameReference(KEY.into())),
            Ttlv::new(Tag::ServerHashedPassword, text()),
            Ttlv::new(Tag::OtpSeed, text()),
            Ttlv::structure(Tag::CredentialValue, vec![Ttlv::new(Tag::Username, text())]),
            // Bytes nobody said anything of.
            Ttlv::new(Tag::IvCounterNonce, bytes()),
        ]
    }

    fn has_the_key(written: &str) -> bool {
        let lower = written.to_lowercase();
        let start = &KEY[..20];
        lower.contains(start) || lower.contains(&hex(start.as_bytes()))
    }

    #[test]
    fn no_secret_is_kept() {
        for secret in secrets() {
            let message = answer(vec![secret.clone()]);
            let bytes = ttlv::encode(&message).unwrap();
            assert!(has_the_key(&hex(&bytes)));
            let kept = hex(&without_secrets(&bytes).unwrap());
            assert!(!has_the_key(&kept), "{secret:?}");
            for (channel, text) in [
                (Channel::JsonHttps, codec::json::encode(&message).unwrap()),
                (Channel::XmlHttps, codec::xml::encode(&message).unwrap()),
            ] {
                let kept = text_without_secrets(channel, None, text.as_bytes()).unwrap();
                assert!(!has_the_key(&kept), "{kept}");
                // With a name the reader does not know, as that of an item
                // of a vendor.
                let unread = text.replace("ResponsePayload", "SomethingElse");
                let kept = text_without_secrets(channel, None, unread.as_bytes());
                assert_eq!(kept, None);
            }
            // Cut short, or not TTLV at all.
            assert_eq!(without_secrets(&bytes[..bytes.len() - 8]), None);
            assert_eq!(without_secrets(KEY.as_bytes()), None);
        }
    }

    /// What has nothing to hide is kept as it arrived, and a certificate is
    /// public.
    #[test]
    fn the_rest_is_kept() {
        let message = answer(vec![
            Ttlv::new(Tag::UniqueIdentifier, Value::TextString("id 1".into())),
            Ttlv::new(Tag::CertificateValue, Value::ByteString(vec![7; 8])),
        ]);
        let bytes = ttlv::encode(&message).unwrap();
        assert_eq!(without_secrets(&bytes).unwrap(), bytes);
        let text = format!(" {}", codec::json::encode(&message).unwrap());
        let kept = text_without_secrets(Channel::JsonHttps, None, text.as_bytes());
        assert_eq!(kept.unwrap(), text);
    }

    /// What the reader passes over is not kept either: the first of two
    /// members, a comment.
    #[test]
    fn what_is_passed_over_is_not_kept() {
        let message = answer(vec![Ttlv::new(Tag::Data, Value::ByteString(vec![0; 2]))]);
        let key = hex(KEY.as_bytes());
        let json = codec::json::encode(&message).unwrap();
        let json = json.replace(
            r#""value":"0000""#,
            &format!(r#""value":"{key}","value":"0000""#),
        );
        let xml = codec::xml::encode(&message).unwrap();
        let xml = xml.replacen("<BatchItem", &format!("<!-- {KEY} --><BatchItem"), 1);
        for (channel, text) in [(Channel::JsonHttps, json), (Channel::XmlHttps, xml)] {
            assert!(has_the_key(&text), "{text}");
            let kept = text_without_secrets(channel, None, text.as_bytes()).unwrap();
            assert!(!has_the_key(&kept), "{kept}");
        }
    }

    /// An answer that could not be read is not in the transcript, and what
    /// the error says of it has no key written with another type.
    #[test]
    fn an_answer_that_is_not_read_is_not_kept() {
        let key = "QUJDREVGR0hJSktMTU5PUA==";
        let text = format!(r#"{{"tag":"KeyMaterial","type":"Integer","value":"{key}"}}"#);
        let error = codec::json::decode(&text).unwrap_err();
        assert!(!error.to_string().contains(key), "{error}");
        let entry = error_to_json(&transport::Error::DecodeText {
            encoding: Encoding::Json,
            error: error.clone(),
            answer: Some(transport::UnreadAnswer::new(
                Encoding::Json,
                text.as_bytes(),
            )),
        });
        assert!(!entry.to_string().contains(key), "{entry}");
        let said = without_quotes("", &error.to_string());
        assert!(!said.contains(key), "{said}");
        assert!(said.starts_with("KeyMaterial"), "{said}");
        let ticket = "ResponseHeader/TicketValue: invalid \"s3cr3t\"";
        assert!(!without_quotes("", ticket).contains("s3cr3t"));
        let other = "UniqueIdentifier: invalid \"7\"";
        assert_eq!(without_quotes("", other), other);
    }

    /// Every way a connection ends is played back as it was.
    #[test]
    fn an_error_is_played_back() {
        use std::io::ErrorKind;
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
            ErrorKind::UnexpectedEof,
            ErrorKind::TimedOut,
        ] {
            let entry = error_to_json(&transport::Error::Io(kind.into()));
            let transport::Error::Io(error) = error_from_json(&entry, Encoding::Ttlv) else {
                panic!("{entry}");
            };
            assert_eq!(error.kind(), kind);
        }
    }
}
