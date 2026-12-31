//! Messages over HTTPS: each request is the body of an HTTP `POST`, and its
//! response the body of the answer (KMIP profiles, *HTTPS Profiles*).
//!
//! The profile asks little of HTTP, and this module implements just that, on
//! the same OpenSSL connection as [`tls`](super::tls): HTTP/1.1, `POST` to a
//! path (`/kmip` unless set), the `Content-Type` of the message's
//! [`Encoding`], `Content-Length` and `Cache-Control: no-cache`. The
//! connection is kept open between requests and reopened if the server
//! closes it after a response.
//!
//! ```no_run
//! use kmipkit::transport::Encoding;
//! use kmipkit::transport::https::HttpsTransport;
//! use kmipkit::transport::tls::TlsConfig;
//!
//! let config = TlsConfig::new().ca_file("ca.pem");
//! let transport = HttpsTransport::connect("kms.example.com", 5696, &config)?
//!     .with_path("/kmip")
//!     .with_encoding(Encoding::Json);
//! # Ok::<(), kmipkit::transport::Error>(())
//! ```

use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::time::{Duration, Instant};

use openssl::ssl::SslStream;

use zeroize::Zeroizing;

use super::encoding::read_growing;
use super::lines::without_query;
use super::tls::{TlsConfig, TlsDetails, still_open};
use super::{Encoding, Error, Received, Transport};
use crate::codec::{Naming, quoted_value};
use crate::ttlv::Limits;

/// The path KMIP servers receive requests on.
pub const DEFAULT_PATH: &str = "/kmip";

/// The longest status line or header line accepted, and the most of them
/// (headers and trailers together).
pub(super) const MAX_LINE: usize = 8 * 1024;
const MAX_HEADERS: usize = 100;

/// The most interim answers (`100 Continue`...) skipped before a response.
pub(super) const MAX_INTERIM: usize = 10;

/// An HTTPS connection to a KMIP server.
pub struct HttpsTransport {
    host: String,
    port: u16,
    config: TlsConfig,
    path: String,
    encoding: Encoding,
    names: Naming,
    /// `None` after the server closed the connection.
    stream: Option<SslStream<super::tls::Socket>>,
    /// What TLS agreed on for the last connection opened.
    details: TlsDetails,
    /// [`Transport::limit_next_exchange`].
    next_limit: Option<Option<Duration>>,
    /// [`Transport::open_until`].
    open_until: Option<Instant>,
    /// [`Transport::keep_connection`].
    keeps: bool,
}

impl HttpsTransport {
    /// Opens a connection to `host:port` and completes the TLS handshake.
    /// Requests go to [`DEFAULT_PATH`] in TTLV until told otherwise.
    pub fn connect(host: &str, port: u16, config: &TlsConfig) -> Result<HttpsTransport, Error> {
        let stream = config.open(host, port)?;
        Ok(HttpsTransport {
            details: TlsDetails::of(stream.ssl()),
            stream: Some(stream),
            next_limit: None,
            open_until: None,
            keeps: false,
            host: host.to_string(),
            port,
            config: config.clone().opened_by(None),
            path: DEFAULT_PATH.to_string(),
            encoding: Encoding::Ttlv,
            names: Naming::default(),
        })
    }

    /// Sends requests to this path instead of `/kmip`.
    pub fn with_path(mut self, path: impl Into<String>) -> HttpsTransport {
        self.path = path.into();
        self
    }

    /// Writes and reads messages in `encoding` instead of TTLV.
    pub fn with_encoding(mut self, encoding: Encoding) -> HttpsTransport {
        self.encoding = encoding;
        self
    }

    /// Says which vendors' names are read in JSON and XML messages, and
    /// whether their items are written by name instead of in hexadecimal
    /// (see [`Naming`]). Nothing changes in TTLV.
    pub fn with_naming(mut self, names: Naming) -> HttpsTransport {
        self.names = names;
        self
    }

    /// The head of the request for a body of `length` bytes.
    fn head(&self, length: usize) -> Result<String, Error> {
        request_head(&self.path, &self.host, self.port, self.encoding, length)
    }
}

/// A request target in the settings of a client: its `{:?}` has no query,
/// which may hold a credential.
#[derive(Clone)]
pub(crate) struct Target(pub(crate) String);

impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        without_query(&self.0).fmt(f)
    }
}

/// The head of the request that carries a message of `length` bytes in
/// `encoding` to `path`.
pub(super) fn request_head(
    path: &str,
    host: &str,
    port: u16,
    encoding: Encoding,
    length: usize,
) -> Result<String, Error> {
    // A line break in the path would let it add headers of its own.
    let valid = path.starts_with('/') && path.bytes().all(|byte| byte.is_ascii_graphic());
    if !valid {
        return Err(Error::Configuration(format!(
            "{:?} is not an HTTP path",
            without_query(path)
        )));
    }
    // Nor may the host break the line, nor hold a port of its own.
    super::tls::check_host(host)?;
    // An IPv6 address goes in brackets, so that its colons are not taken
    // for the one before the port, and the `%` before its zone is written
    // `%25` (RFC 9110 §7.2, RFC 3986 §3.2.2, RFC 6874 §2).
    let host = if super::tls::is_ipv6(host) {
        format!("[{}]", host.replace('%', "%25"))
    } else {
        host.to_string()
    };
    Ok(format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}:{port}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {length}\r\n\
         Cache-Control: no-cache\r\n\
         Pragma: no-cache\r\n\
         Connection: keep-alive\r\n\r\n",
        encoding.content_type(),
    ))
}

impl Drop for HttpsTransport {
    fn drop(&mut self) {
        if let Some(stream) = &mut self.stream {
            super::tls::say_goodbye(stream);
        }
    }
}

impl Transport for HttpsTransport {
    fn encoding(&self) -> Option<Encoding> {
        Some(self.encoding)
    }

    /// Those of the last connection opened: each request may open another,
    /// with the same settings.
    fn tls_details(&self) -> Option<TlsDetails> {
        Some(self.details.clone())
    }

    fn limit_next_exchange(&mut self, limit: Option<Duration>) -> bool {
        self.next_limit = Some(limit);
        true
    }

    fn open_until(&mut self, until: Instant) {
        self.open_until = Some(until);
    }

    fn keep_connection(&mut self) {
        self.keeps = true;
    }

    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, Error> {
        let received = self.exchange_keeping_text(request)?;
        drop(received.text.map(|(_, text)| Zeroizing::new(text)));
        Ok(received.ttlv)
    }

    fn exchange_keeping_text(&mut self, request: &[u8]) -> Result<Received, Error> {
        self.exchange_as(request, None)
    }

    fn exchange_naming(&mut self, request: &[u8], naming: &Naming) -> Result<Received, Error> {
        self.exchange_as(request, Some(naming))
    }
}

impl HttpsTransport {
    /// One exchange, writing and reading JSON and XML as `naming` says, or
    /// as the transport was told.
    fn exchange_as(&mut self, request: &[u8], naming: Option<&Naming>) -> Result<Received, Error> {
        // Taken first: it is for this exchange, whatever happens to it.
        let limit = self
            .next_limit
            .take()
            .unwrap_or(self.config.time_for_exchange());
        let until = self.open_until.take();
        let keeps = std::mem::take(&mut self.keeps);
        let names = naming.unwrap_or(&self.names);
        let limits = self.config.response_limits();
        let body = self.encoding.write(request, names)?;
        let head = self.head(body.len())?;
        // Nothing follows a body: no encoding says otherwise.
        let kept = self
            .stream
            .take()
            .and_then(|mut kept| still_open(&mut kept, Encoding::Ttlv).then_some(kept));
        let mut stream = match kept {
            Some(stream) => stream,
            None if keeps => return Err(crate::client::connection_lost()),
            None => {
                let config = match until {
                    Some(_) => &self.config.clone().opened_by(until),
                    None => &self.config,
                };
                let stream = config.open(&self.host, self.port)?;
                self.details = TlsDetails::of(stream.ssl());
                stream
            }
        };
        // The connection is dropped, and so closed, if this fails.
        let deadline = super::tls::deadline(limit);
        stream.get_mut().set_deadline(deadline)?;
        stream.write_all(head.as_bytes())?;
        stream.write_all(&body)?;
        stream.flush()?;
        super::lines::posted(&self.path, body.len(), self.encoding);

        let response = Response::read(&mut stream, &limits)?;
        stream.get_mut().set_deadline(None)?;
        super::lines::answered(&response);
        let keep_alive = response.keep_alive;
        // After an answer that is not a message the connection is closed.
        let message = response.message(self.encoding);
        if keep_alive && message.is_ok() {
            self.stream = Some(stream);
        } else {
            super::tls::say_goodbye(&mut stream);
        }
        let message = message?;
        self.encoding.read_keeping_text(message, &limits, names)
    }
}

impl fmt::Debug for HttpsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpsTransport")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("path", &without_query(&self.path))
            .field("encoding", &self.encoding)
            .field("connected", &self.stream.is_some())
            .finish()
    }
}

/// An HTTP response. Its body is erased when dropped: it is a KMIP message,
/// which can hold keys, whatever the status.
pub(super) struct Response {
    pub(super) status: u16,
    pub(super) reason: String,
    pub(super) body: Zeroizing<Vec<u8>>,
    /// Whether the server keeps the connection open for another request.
    pub(super) keep_alive: bool,
    /// As [`Rest::cut`].
    pub(super) cut: bool,
}

impl Response {
    /// Reads one response. Without a length, its body is everything until
    /// the server closes the connection.
    ///
    /// Interim answers (`1xx` but `101`), which a server may send before
    /// the response even unasked, are read and skipped, as HTTP requires of
    /// a client (RFC 9110 §15.2). `101 Switching Protocols` is a response,
    /// and not a KMIP message.
    pub(super) fn read(stream: &mut impl Read, limits: &Limits) -> Result<Response, Error> {
        // Nothing follows a response until the next request is sent: a
        // connection on which something does is not used again.
        let mut reader = BufReader::new(stream);
        let mut interim = 0;
        let (status, reason, version) = loop {
            let (status, reason, version) = status(&read_line(&mut reader)?)?;
            if !is_interim(status) {
                break (status, reason, version);
            }
            interim_seen(&mut interim)?;
            Head::read(&mut reader, &version)?;
        };
        if status != 200 {
            return Ok(Response::without_body(status, reason));
        }
        let rest = Rest::read(&mut reader, &version, true, limits)?;
        Ok(Response {
            status,
            reason,
            body: rest.body,
            // What came after it is lost with the reader.
            keep_alive: rest.keep_alive && reader.buffer().is_empty(),
            cut: rest.cut,
        })
    }

    /// A response whose body is not read: any but a 200, whose status says
    /// already that it is not a message. The rest of it may be cut, never
    /// end, or not exist (101, 204 and 304 have none, whatever their headers
    /// say), and the connection is not used again.
    pub(super) fn without_body(status: u16, reason: String) -> Response {
        Response {
            status,
            reason,
            body: Zeroizing::default(),
            keep_alive: false,
            cut: false,
        }
    }

    /// The KMIP message of the response, in `encoding`, or why it has none.
    ///
    /// A body that ended with a connection closed without the TLS notice
    /// may have been cut by anybody: it is taken only if the message itself
    /// says that it is whole, and is a lost connection otherwise.
    pub(super) fn message(self, encoding: Encoding) -> Result<Zeroizing<Vec<u8>>, Error> {
        if self.status != 200 {
            return Err(Error::Http(format!(
                "the server answered {} {}",
                self.status, self.reason
            )));
        }
        if self.cut && !encoding.is_whole(&self.body) {
            return Err(Error::Io(std::io::ErrorKind::UnexpectedEof.into()));
        }
        Ok(self.body)
    }
}

/// Whether a response with `status` is an interim one, which another
/// follows: `1xx`, but `101 Switching Protocols`, after which the connection
/// is no longer HTTP.
pub(super) fn is_interim(status: u16) -> bool {
    (100..200).contains(&status) && status != 101
}

/// Counts one more interim answer, of which at most [`MAX_INTERIM`] are
/// skipped.
pub(super) fn interim_seen(seen: &mut usize) -> Result<(), Error> {
    *seen += 1;
    if *seen > MAX_INTERIM {
        return Err(Error::Http(format!(
            "more than {MAX_INTERIM} interim answers (1xx) before the response"
        )));
    }
    Ok(())
}

/// The status, the reason and the HTTP version of the first line of a
/// response.
pub(super) fn status(status_line: &str) -> Result<(u16, String, String), Error> {
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    let digits = |text: &str| text.bytes().all(|byte| byte.is_ascii_digit());
    let minor = version.strip_prefix("HTTP/1.").unwrap_or_default();
    let status = parts
        .next()
        .filter(|status| status.len() == 3 && digits(status))
        .and_then(|status| status.parse().ok())
        .filter(|status| (100..600).contains(status));
    let (true, Some(status)) = (minor.len() == 1 && digits(minor), status) else {
        // It can be a piece of a message, key and all: a long one is not quoted.
        return Err(Error::Http(format!(
            "not an HTTP response: the line {}",
            quoted_value(status_line)
        )));
    };
    let reason = parts.next().unwrap_or_default().to_string();
    Ok((status, reason, version.to_string()))
}

/// What the headers of an HTTP message say about what follows them. Reading
/// the lines and the body is the caller's; what they mean is decided here,
/// for the synchronous transport and the asynchronous one alike.
pub(super) struct Head {
    /// The value of `Content-Type`.
    pub(super) content_type: String,
    length: Option<usize>,
    /// Whether there was a `Transfer-Encoding`: `chunked`, the only one read.
    chunked: bool,
    /// Whether the message is of HTTP/1.0, which has no `Transfer-Encoding`.
    old: bool,
    /// Whether the sender keeps the connection open for another message.
    pub(super) keep_alive: bool,
    /// Whether a `Connection` header said `close`, which wins.
    close: bool,
    /// Whether the sender waits for a `100 Continue` before it sends the body
    /// (`Expect: 100-continue`, RFC 9110 §10.1.1).
    pub(super) waits: bool,
    /// How many header and trailer lines were read.
    headers: usize,
}

/// How the body of an HTTP message ends.
pub(super) enum Body {
    /// After this many bytes (`Content-Length`).
    Sized(usize),
    /// After the chunk of size zero (`Transfer-Encoding: chunked`).
    Chunked,
    /// When the sender closes the connection.
    ToTheEnd,
    /// There is none.
    Empty,
}

impl Head {
    /// The head of a message whose first line said `version` (`HTTP/1.0`
    /// or `HTTP/1.1`), before any header.
    pub(super) fn new(version: &str) -> Head {
        Head {
            content_type: String::new(),
            length: None,
            chunked: false,
            old: version == "HTTP/1.0",
            keep_alive: version != "HTTP/1.0",
            close: false,
            waits: false,
            headers: 0,
        }
    }

    /// Reads the head of a message whose first line said `version`.
    pub(super) fn read(reader: &mut impl BufRead, version: &str) -> Result<Head, Error> {
        let mut head = Head::new(version);
        loop {
            let line = read_line(reader)?;
            if line.is_empty() {
                return Ok(head);
            }
            head.header(&line)?;
        }
    }

    /// Takes one header line.
    pub(super) fn header(&mut self, line: &str) -> Result<(), Error> {
        let (name, value) = self.counted(line)?;
        match name.to_ascii_lowercase().as_str() {
            "content-type" => self.content_type = value.to_string(),
            "content-length" => {
                let parsed = number(value, 10)
                    .ok_or_else(|| Error::Http(format!("invalid Content-Length {value:?}")))?;
                // Which one to believe is what a smuggled message relies on
                // (RFC 9112 §6.3): neither.
                if self.length.is_some_and(|length| length != parsed) {
                    return Err(Error::Http("Content-Length headers that disagree".into()));
                }
                self.length = Some(parsed);
            }
            "transfer-encoding" => {
                // "MUST treat the message as if the framing is faulty"
                // (RFC 9112 §6.1): who sent it on may not know the header.
                if self.old {
                    return Err(Error::Http("a Transfer-Encoding in HTTP/1.0".into()));
                }
                // Any other coding would leave the body unread or undecoded.
                if self.chunked || !value.eq_ignore_ascii_case("chunked") {
                    return Err(Error::Http(format!(
                        "a Transfer-Encoding that is not chunked, once: {value:?}"
                    )));
                }
                self.chunked = true;
            }
            "connection" => {
                for option in value.split(',').map(str::trim) {
                    if option.eq_ignore_ascii_case("close") {
                        self.close = true;
                    } else if option.eq_ignore_ascii_case("keep-alive") {
                        self.keep_alive = true;
                    }
                }
                self.keep_alive &= !self.close;
            }
            // HTTP/1.0 has no such answer (RFC 9110 §10.1.1).
            "expect" if !self.old => {
                self.waits |= value
                    .split(',')
                    .any(|member| member.trim().eq_ignore_ascii_case("100-continue"));
            }
            _ => {}
        }
        Ok(())
    }

    /// Takes one trailer line, after the last chunk: counted with the
    /// headers, and otherwise ignored.
    pub(super) fn trailer(&mut self, line: &str) -> Result<(), Error> {
        self.counted(line).map(drop)
    }

    /// The name and the value of a header or trailer line, counted against
    /// [`MAX_HEADERS`].
    ///
    /// A name with white space is refused, and not a header nobody knows:
    /// `Content-Length : 5`, or a line that starts with a space and so goes on
    /// with the one before (RFC 9112 §5.1 and §5.2). Another reader may take
    /// it for the header it looks like, and see the message end elsewhere.
    fn counted<'a>(&mut self, line: &'a str) -> Result<(&'a str, &'a str), Error> {
        let Some((name, value)) = line.split_once(':') else {
            return Err(Error::Http(format!(
                "not an HTTP header: the line {}",
                quoted_value(line)
            )));
        };
        if name.is_empty() || name.contains(char::is_whitespace) {
            return Err(Error::Http(format!(
                "not the name of a header: the text {}",
                quoted_value(name)
            )));
        }
        if self.headers == MAX_HEADERS {
            return Err(Error::Http("too many headers".into()));
        }
        self.headers += 1;
        // The white space of HTTP and no other: a vertical tab is a part of
        // the value.
        Ok((name, value.trim_matches([' ', '\t'])))
    }

    /// How the body ends, once every header was taken: what
    /// `Content-Length` says or the chunks of a chunked transfer; with
    /// neither, everything until the connection closes if `to_the_end` (a
    /// response), nothing otherwise (a request).
    ///
    /// A message with both a `Content-Length` and a `Transfer-Encoding` is
    /// refused: RFC 9112 §6.3 says it "ought to be handled as an error",
    /// since the two ends may not agree on where it ends.
    pub(super) fn body(&mut self, to_the_end: bool, limits: &Limits) -> Result<Body, Error> {
        if self.chunked && self.length.is_some() {
            return Err(Error::Http(
                "both a Content-Length and a Transfer-Encoding".into(),
            ));
        }
        if self.chunked {
            return Ok(Body::Chunked);
        }
        match self.length {
            Some(length) if length > limits.size() => Err(too_large(limits)),
            Some(length) => Ok(Body::Sized(length)),
            None if to_the_end => {
                self.keep_alive = false;
                Ok(Body::ToTheEnd)
            }
            None => Ok(Body::Empty),
        }
    }
}

/// A length as HTTP writes it: digits alone, without the sign the standard
/// library takes.
fn number(text: &str, radix: u32) -> Option<usize> {
    if text.starts_with('+') {
        return None;
    }
    usize::from_str_radix(text, radix).ok()
}

/// The size of the chunk a chunk line announces, for a body that has
/// `read` bytes already.
pub(super) fn chunk_size(line: &str, read: usize, limits: &Limits) -> Result<usize, Error> {
    let size = line.split(';').next().unwrap_or_default();
    let size = size.trim_matches([' ', '\t']);
    let size = number(size, 16).ok_or_else(|| {
        Error::Http(format!(
            "invalid chunk size: the line {}",
            quoted_value(line)
        ))
    })?;
    if size > limits.size() - read {
        return Err(too_large(limits));
    }
    Ok(size)
}

/// Checks the line that follows the data of a chunk, which must be empty:
/// a chunk longer than its size said is not skipped over.
pub(super) fn chunk_end(line: &str) -> Result<(), Error> {
    if line.is_empty() {
        Ok(())
    } else {
        Err(Error::Http("a chunk is longer than its size says".into()))
    }
}

/// Makes room for `size` more bytes at the end of `body`, without leaving
/// a copy behind, and returns where they go.
pub(super) fn grow(body: &mut Zeroizing<Vec<u8>>, size: usize) -> std::ops::Range<usize> {
    let start = body.len();
    super::reserve_erasing(body, size);
    body.resize(start + size, 0);
    start..start + size
}

pub(super) fn too_large(limits: &Limits) -> Error {
    Error::Http(format!(
        "the message is larger than {} bytes",
        limits.size()
    ))
}

/// Whether `error` is [`too_large`].
pub(super) fn is_too_large(error: &Error, limits: &Limits) -> bool {
    matches!((error, too_large(limits)), (Error::Http(why), Error::Http(large)) if *why == large)
}

/// What follows the first line of an HTTP message, request or response.
pub(super) struct Rest {
    /// Erased when dropped: it is a KMIP message.
    pub(super) body: Zeroizing<Vec<u8>>,
    /// Whether the sender keeps the connection open for another message.
    pub(super) keep_alive: bool,
    /// Whether the body ended because the connection did, without the TLS
    /// notice: nothing says that it is whole.
    pub(super) cut: bool,
}

impl Rest {
    /// Reads the headers and the body of a message whose first line said
    /// `version` (see [`Head`]).
    pub(super) fn read(
        reader: &mut impl BufRead,
        version: &str,
        to_the_end: bool,
        limits: &Limits,
    ) -> Result<Rest, Error> {
        let mut head = Head::read(reader, version)?;
        let ends = head.body(to_the_end, limits)?;
        Rest::read_body(reader, head, &ends, limits)
    }

    /// Reads the body that follows `head` and ends as `ends` says.
    pub(super) fn read_body(
        reader: &mut impl BufRead,
        mut head: Head,
        ends: &Body,
        limits: &Limits,
    ) -> Result<Rest, Error> {
        // A body grows as it arrives, whatever length it announces, and
        // leaves no copy behind.
        let mut body = Zeroizing::new(Vec::new());
        let mut cut = false;
        match *ends {
            Body::Chunked => loop {
                let size = chunk_size(&read_line(reader)?, body.len(), limits)?;
                if size == 0 {
                    // Trailers, if any, up to the empty line.
                    loop {
                        let line = read_line(reader)?;
                        if line.is_empty() {
                            break;
                        }
                        head.trailer(&line)?;
                    }
                    break;
                }
                read_growing(reader, &mut body, size)?;
                chunk_end(&read_line(reader)?)?;
            },
            Body::Sized(length) => read_growing(reader, &mut body, length)?,
            Body::ToTheEnd => {
                let mut chunk = Zeroizing::new([0; 8192]);
                loop {
                    let read = match reader.read(&mut chunk[..]) {
                        Ok(0) => break,
                        Ok(read) => read,
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(error) if super::tls::closed_without_notice(&error) => {
                            cut = true;
                            break;
                        }
                        Err(error) => return Err(error.into()),
                    };
                    if read > limits.size() - body.len() {
                        return Err(too_large(limits));
                    }
                    super::append_erasing(&mut body, &chunk[..read]);
                }
            }
            Body::Empty => {}
        }
        Ok(Rest {
            body,
            keep_alive: head.keep_alive,
            cut,
        })
    }
}

/// Reads one line of the head of a message, without its line break.
pub(super) fn read_line(reader: &mut impl BufRead) -> Result<String, Error> {
    let mut line = Vec::new();
    let limit = MAX_LINE as u64 + 1;
    reader.by_ref().take(limit).read_until(b'\n', &mut line)?;
    text_line(line)
}

/// A line of the head of a message as it was read, at most
/// [`MAX_LINE`]` + 1` bytes: its text without the line break, or why it is
/// not one.
pub(super) fn text_line(mut line: Vec<u8>) -> Result<String, Error> {
    if line.last() != Some(&b'\n') {
        return Err(if line.len() > MAX_LINE {
            Error::Http("a header line is too long".into())
        } else {
            Error::Io(std::io::ErrorKind::UnexpectedEof.into())
        });
    }
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    // Another reader may see two lines here (RFC 9112 §2.2).
    if line.contains(&b'\r') {
        return Err(Error::Http("a carriage return within a line".into()));
    }
    String::from_utf8(line).map_err(|_| Error::Http("the head of the message is not text".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(response: &str) -> Result<Response, Error> {
        Response::read(&mut response.as_bytes(), &Limits::default())
    }

    #[test]
    fn the_body_is_what_content_length_says() {
        let response =
            read("HTTP/1.1 200 OK\r\ncontent-LENGTH: 4\r\nX: y\r\n\r\nbodyextra").unwrap();
        assert_eq!((response.status, response.reason.as_str()), (200, "OK"));
        assert_eq!(*response.body, b"body");
        // What follows it belongs to nothing: the connection is not kept.
        assert!(!response.keep_alive);

        let closing = read("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        assert!(!closing.unwrap().keep_alive);
        // HTTP/1.0 closes unless it says otherwise; line breaks may be bare.
        assert!(
            !read("HTTP/1.0 200 OK\nContent-Length: 0\n\n")
                .unwrap()
                .keep_alive
        );
        let kept = read("HTTP/1.0 200 OK\r\nConnection: Keep-Alive\r\nContent-Length: 0\r\n\r\n");
        assert!(kept.unwrap().keep_alive);
        // It is a list, in one header or several, where `close` wins.
        for options in ["X-Id, Close", "close\r\nConnection: keep-alive"] {
            let closing = read(&format!(
                "HTTP/1.1 200 OK\r\nConnection: {options}\r\nContent-Length: 0\r\n\r\n"
            ));
            assert!(!closing.unwrap().keep_alive, "{options:?}");
        }
    }

    /// A body the connection was closed under, without the TLS notice, is a
    /// message only if it is whole by what it says itself.
    #[test]
    fn a_body_that_may_have_been_cut_is_taken_only_if_it_is_whole() {
        let tree = crate::ttlv::Ttlv::structure(crate::spec::Tag::ResponseMessage, Vec::new());
        let ttlv = crate::ttlv::encode(&crate::ttlv::Ttlv::structure(
            crate::spec::Tag::ResponseMessage,
            vec![tree.clone()],
        ))
        .unwrap();
        let json = br#"{"tag":"ResponseMessage","value":[{"tag":"}","value":[]}]}"#;
        let xml = b"<ResponseMessage><ResponseHeader/></ResponseMessage>";
        for (encoding, whole) in [
            (Encoding::Ttlv, &ttlv[..]),
            (Encoding::Json, &json[..]),
            (Encoding::Xml, &xml[..]),
        ] {
            let message = |body: &[u8]| {
                let mut response = Response::without_body(200, String::new());
                response.body = Zeroizing::new(body.to_vec());
                response.cut = true;
                response.message(encoding)
            };
            assert!(message(whole).is_ok(), "{encoding:?}");
            for end in 0..whole.len() {
                let Err(Error::Io(error)) = message(&whole[..end]) else {
                    panic!("{encoding:?}: {end} bytes are not the message");
                };
                assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
            }
            assert!(message(&[whole, b"{"].concat()).is_err(), "{encoding:?}");
        }
    }

    /// Without a length they would be read until the server closes.
    #[test]
    fn a_status_other_than_200_ends_with_its_headers() {
        for head in [
            "503 Service Unavailable\r\nContent-Length: 9\r\n",
            "500 Internal Server Error\r\n",
            "204 No Content\r\n",
            "304 Not Modified\r\nContent-Length: 9\r\n",
        ] {
            let head = format!("HTTP/1.1 {head}\r\n");
            // Reading on is an error here, as a timeout is on a connection.
            let mut stream = head.as_bytes().chain(Silent);
            let response = Response::read(&mut stream, &Limits::default()).unwrap();
            assert!(!response.keep_alive);
            assert!(matches!(
                response.message(Encoding::Ttlv),
                Err(Error::Http(_))
            ));
        }
    }

    /// A server that keeps the connection open and says nothing more.
    struct Silent;

    impl Read for Silent {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::TimedOut.into())
        }
    }

    #[test]
    fn chunked_and_unsized_bodies_are_read() {
        let chunked = read(concat!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "4;name=value\r\nbody\r\nA\r\n0123456789\r\n0\r\nTrailer: x\r\n\r\n"
        ))
        .unwrap();
        assert_eq!(*chunked.body, b"body0123456789");
        assert!(chunked.keep_alive);

        let unsized_body = read("HTTP/1.1 200 OK\r\n\r\nto the end").unwrap();
        assert_eq!(*unsized_body.body, b"to the end");
        assert!(!unsized_body.keep_alive);
    }

    #[test]
    fn a_status_line_that_is_not_one_is_refused() {
        for line in [
            "HTTP/1. 200 OK",
            "HTTP/1.x 200 OK",
            "HTTP/1.11 200 OK",
            "HTTP/1.1 +200 OK",
            "HTTP/1.1 0200 OK",
            "HTTP/1.1 099 OK",
            "HTTP/1.1 600 OK",
        ] {
            let answer = read(&format!("{line}\r\nContent-Length: 0\r\n\r\n"));
            assert!(matches!(answer, Err(Error::Http(_))), "{line}");
        }
        assert!(read("HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n").is_ok());
    }

    #[test]
    fn interim_answers_are_skipped() {
        let response = read(concat!(
            "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/1.1 102 Processing\r\nX: y\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody"
        ))
        .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(*response.body, b"body");
        // 101 ends HTTP on the connection: it is the answer, and not a
        // message.
        let switching = read("HTTP/1.1 101 Switching Protocols\r\n\r\n").unwrap();
        assert!(switching.message(Encoding::Ttlv).is_err());
        let endless = "HTTP/1.1 100 Continue\r\n\r\n".repeat(MAX_INTERIM + 1);
        assert!(matches!(read(&endless), Err(Error::Http(reason)) if reason.contains("interim")));
    }

    #[test]
    fn the_host_is_written_as_http_wants_it() {
        let head = |host| request_head("/kmip", host, 5696, Encoding::Ttlv, 0);
        assert!(head("::1").unwrap().contains("\r\nHost: [::1]:5696\r\n"));
        assert!(
            head("fe80::1%eth0")
                .unwrap()
                .contains("\r\nHost: [fe80::1%25eth0]:5696\r\n")
        );
        assert!(
            head("192.0.2.1")
                .unwrap()
                .contains("\r\nHost: 192.0.2.1:5696\r\n")
        );
        assert!(
            head("kms.example.com")
                .unwrap()
                .contains("\r\nHost: kms.example.com:5696\r\n")
        );
        let bad = [
            "kms\r\nX-Injected: 1",
            "kms example",
            "",
            // A port is a setting of its own, and an IPv6 address has no
            // brackets: written so, it would be bracketed twice.
            "kms.example.com:5696",
            "[::1]",
            "[::1]:5696",
            "::g",
            "fe80::1%",
            "kms.example.com/kmip",
            "kms?x",
            "kms#x",
            "user@kms",
            "kms%41",
        ];
        for bad in bad {
            let refused = head(bad);
            assert!(matches!(&refused, Err(Error::Configuration(_))), "{bad:?}");
            assert!(
                refused
                    .unwrap_err()
                    .to_string()
                    .contains("is not a host name")
            );
        }
        let port = head("kms.example.com:5696").unwrap_err().to_string();
        assert!(port.contains("the port is a setting of its own"), "{port}");
    }

    #[test]
    fn what_is_not_http_or_too_large_is_refused() {
        let http = |response: &str| match read(response) {
            Err(Error::Http(reason)) => reason,
            other => panic!("{:?}", other.map(|response| response.status)),
        };
        assert!(http("SSH-2.0-OpenSSH\r\n\r\n").starts_with("not an HTTP response"));
        assert!(http("HTTP/1.1 abc\r\n\r\n").starts_with("not an HTTP response"));
        // A line that can be a piece of a message is not quoted, wherever it is.
        let key = "0123456789abcdef0123456789ABCDEF";
        let ok = "HTTP/1.1 200 OK\r\n";
        for response in [
            format!("{key}\r\n\r\n"),
            format!("{ok}{key}\r\n\r\n"),
            format!("{ok}value=\"{key}\" : \r\n\r\n"),
            format!("{ok}Transfer-Encoding: chunked\r\n\r\n{key}\r\n"),
        ] {
            let reason = http(&response);
            assert!(!reason.contains("89abcdef"), "{reason}");
            assert!(reason.contains("characters (not shown)"), "{reason}");
        }
        assert!(http("SSH-2.0-OpenSSH\r\n\r\n").contains("SSH-2.0-OpenSSH"));
        assert!(http("HTTP/1.1 200 OK\r\nno colon\r\n\r\n").starts_with("not an HTTP header"));
        assert!(http("HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n").starts_with("invalid"));
        assert!(
            http("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nxyz\r\n")
                .starts_with("invalid chunk")
        );
        assert_eq!(
            http(&format!("HTTP/1.1 200 {}\r\n\r\n", "a".repeat(MAX_LINE))),
            "a header line is too long"
        );
        let many = "X: y\r\n".repeat(MAX_HEADERS + 1);
        assert_eq!(
            http(&format!("HTTP/1.1 200 OK\r\n{many}\r\n")),
            "too many headers"
        );

        let small = Limits {
            max_message_size: 8,
            ..Limits::default()
        };
        for response in [
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n01234\r\n4\r\n",
            "HTTP/1.1 200 OK\r\n\r\n012345678",
        ] {
            let result = Response::read(&mut response.as_bytes(), &small);
            assert!(matches!(result, Err(Error::Http(reason)) if reason.contains("larger")));
        }
        // Where the end of a message is not certain, it is refused.
        for (response, reason) in [
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 2\r\n\r\nbody",
                "disagree",
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
                "both",
            ),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbodyGARBAGE\r\n0\r\n\r\n",
                "longer than its size",
            ),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
                "not chunked",
            ),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n",
                "not chunked",
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: +4\r\n\r\nbody",
                "invalid Content-Length",
            ),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+4\r\nbody\r\n0\r\n\r\n",
                "invalid chunk",
            ),
        ] {
            assert!(http(response).contains(reason), "{response:?}");
        }
        // And so are the headers another reader may read otherwise (RFC 9112
        // §2.2, §5.1, §5.2, §6.1 and §6.3), here and in a trailer.
        for (header, reason) in [
            ("Content-Length : 4", "not the name of a header"),
            ("Content-Length\t: 4", "not the name of a header"),
            ("Transfer-Encoding : chunked", "not the name of a header"),
            (": 4", "not the name of a header"),
            (" : 4", "not the name of a header"),
            ("X: y\r\n Content-Length: 4", "not the name of a header"),
            ("X: y\r\n\tfolded", "not an HTTP header"),
            ("X: y\rContent-Length: 4", "carriage return"),
            ("Content-Length: 4\r", "carriage return"),
            ("Content-Length: -4", "invalid Content-Length"),
            ("Content-Length: 4, 4", "invalid Content-Length"),
            ("Content-Length: 4 4", "invalid Content-Length"),
            ("Content-Length: \u{b}4", "invalid Content-Length"),
            ("Content-Length:", "invalid Content-Length"),
            ("Transfer-Encoding: \u{b}chunked", "not chunked"),
            ("Transfer-Encoding: chunked, chunked", "not chunked"),
        ] {
            let response = format!("HTTP/1.1 200 OK\r\n{header}\r\n\r\nbody");
            assert!(http(&response).contains(reason), "{response:?}");
        }
        let trailer = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX : y\r\n\r\n";
        assert!(http(trailer).contains("not the name of a header"));
        let old = "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(http(old).contains("in HTTP/1.0"));
        // White space after the colon, or none, is as HTTP has it.
        for header in ["Content-Length:4", "Content-Length: \t 4 \t"] {
            let response = read(&format!("HTTP/1.1 200 OK\r\n{header}\r\n\r\nbody"));
            assert_eq!(*response.unwrap().body, b"body", "{header:?}");
        }
        // The same length twice is one length.
        let twice = read("HTTP/1.1 200 OK\r\nContent-Length: 4\r\ncontent-length: 4\r\n\r\nbody");
        assert_eq!(*twice.unwrap().body, b"body");
        // Trailers count with the headers.
        let trailers = "X: y\r\n".repeat(MAX_HEADERS);
        let response =
            format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n{trailers}\r\n");
        assert_eq!(http(&response), "too many headers");

        // A response cut short is a connection failure.
        assert!(matches!(
            read("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc"),
            Err(Error::Io(_))
        ));
        assert!(matches!(
            read("HTTP/1.1 200 OK\r\nContent-"),
            Err(Error::Io(_))
        ));
    }
}
