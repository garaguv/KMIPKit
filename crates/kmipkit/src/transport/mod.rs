//! Moving the bytes of a message to a server and back.
//!
//! A [`Transport`] sends one encoded request and returns the encoded
//! response; it knows nothing about what the bytes mean. The layers below
//! never do I/O, so everything that can block or fail on the network is here.
//!
//! - [`tls`]: messages straight over TLS, the transport every KMIP server
//!   must offer (port 5696).
//! - [`https`]: each message as the body of an HTTP `POST` over TLS.
//!
//! - [`listener`]: accepting the connections a server opens to send its own
//!   requests (see [`s2c`](crate::s2c)), over TLS or HTTPS.
//!
//! With the feature `tokio`, `transport::aio` has the same two transports for the
//! asynchronous client.
//!
//! All write messages in TTLV unless set to another [`Encoding`] (JSON or
//! XML); whichever they use on the connection, they take and return TTLV.
//!
//! Anything that implements [`Transport`] can be given to
//! [`Client::over`](crate::Client::over): a test double, a tunnel, a
//! transport this library does not have.

#[cfg(feature = "tokio")]
pub mod aio;
mod encoding;
pub mod https;
mod lines;
pub mod listener;
mod sessions;
pub mod tls;
mod unread;

pub use encoding::Encoding;
pub use unread::UnreadAnswer;

use std::fmt;
use std::io;
use std::time::{Duration, Instant};

use crate::codec::{self, Naming};
use crate::ttlv;

/// What the reason of an [`Error::Configuration`] starts with when it is of a
/// transport of a program, in the other languages. Not part of the API.
#[doc(hidden)]
pub const NOTHING_SENT: &str = "the transport sent nothing";

/// A way of exchanging messages with one server.
///
/// A transport can be moved to another thread (`Send`), so that a
/// [`Client`](crate::Client) can: that is what lets a
/// [`Pool`](crate::client::Pool) share connections between threads.
pub trait Transport: Send {
    /// Sends `request` and returns the response to it.
    ///
    /// If its connection is lost it fails, and does not open another by itself: the
    /// library cannot see that, and a [`purge`](crate::Client::purge) would destroy
    /// an object through a connection on which nobody looked at it.
    ///
    /// After an error the connection is in an unknown state and must not be
    /// used again, except after three errors that leave it as it was:
    /// [`Error::Configuration`], [`Error::Encoding`] (nothing was sent) and
    /// [`Error::DecodeText`] (the answer was read whole). A
    /// [`Client`](crate::Client) drops its transport after any other error,
    /// and keeps it after those three; a transport of its own returns them
    /// only when that holds.
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, Error>;

    /// Like [`exchange`](Transport::exchange), keeping the response as it
    /// was written on the connection when that was JSON or XML: the client
    /// gives it to the application beside the typed response.
    ///
    /// The default is for transports that only carry TTLV.
    fn exchange_keeping_text(&mut self, request: &[u8]) -> Result<Received, Error> {
        let ttlv = self.exchange(request)?;
        Ok(Received { ttlv, text: None })
    }

    /// Like [`exchange_keeping_text`](Transport::exchange_keeping_text),
    /// writing and reading JSON and XML for this exchange as `naming` says
    /// instead of as the transport was told: for a call with settings of
    /// its own ([`client::Settings`](crate::client::Settings)).
    ///
    /// The default, for transports that only carry TTLV, ignores `naming`.
    fn exchange_naming(&mut self, request: &[u8], naming: &Naming) -> Result<Received, Error> {
        let _ = naming;
        self.exchange_keeping_text(request)
    }

    /// The same connection as a [`Responder`], if the server can send
    /// requests on it once the two ends exchange roles (*Set Endpoint
    /// Role*). `None`, the default, for transports that only work one way.
    fn responder(&mut self) -> Option<&mut dyn Responder> {
        None
    }

    /// For the next exchange only, `limit` is the time it may take, instead
    /// of the one the connection was made with
    /// ([`TlsConfig::exchange_timeout`](tls::TlsConfig::exchange_timeout));
    /// `None` is no limit. Returns whether the transport can: the default,
    /// for a transport of a program's own, cannot, and a call that asks for
    /// it fails before anything is sent
    /// ([`Call::timeout`](crate::client::Call::timeout)).
    fn limit_next_exchange(&mut self, limit: Option<Duration>) -> bool {
        let _ = limit;
        false
    }

    /// The next exchange opens no connection after `until`: for a transport
    /// that opens another inside an exchange.
    #[doc(hidden)]
    fn open_until(&mut self, until: Instant) {
        let _ = until;
    }

    /// The next exchange opens no connection: it goes on the one there is or does
    /// not leave. For a transport that opens another inside an exchange.
    #[doc(hidden)]
    fn keep_connection(&mut self) {}

    /// The encoding the messages travel in on the connection, if the
    /// transport knows it. The client tells it with a refusal of the server
    /// ([`client::Sent`](crate::client::Sent)), for a hint that fits how
    /// the request was written. `None`, the default: not known.
    fn encoding(&self) -> Option<Encoding> {
        None
    }

    /// What TLS agreed on for the connection, if the transport has one
    /// open ([`TlsDetails`](tls::TlsDetails)). `None`, the default: not
    /// TLS, or not known.
    fn tls_details(&self) -> Option<tls::TlsDetails> {
        None
    }

    /// Whether a connection kept since an earlier exchange can carry
    /// another, as far as can be seen without writing or waiting: the other
    /// end has not closed it, and nothing nobody asked for has arrived on
    /// it, which would be read as the next answer. After `false` it must
    /// not be used again.
    ///
    /// A client asks it only of a connection it opened, since only then can
    /// it open another: never of a transport of a program's own.
    #[doc(hidden)]
    fn can_be_reused(&mut self) -> bool {
        true
    }
}

/// A response, as [`Transport::exchange_keeping_text`] returns it. Both
/// parts hold whatever secrets the response does: erasing them is up to
/// whoever takes them. `{:?}` shows only their lengths.
pub struct Received {
    /// The response in TTLV.
    pub ttlv: Vec<u8>,
    /// The response as it was written on the connection and its encoding,
    /// if that was not TTLV.
    pub text: Option<(Encoding, Vec<u8>)>,
}

impl fmt::Debug for Received {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = self.text.as_ref();
        f.debug_struct("Received")
            .field(
                "ttlv",
                &format_args!("<redacted>, {} bytes", self.ttlv.len()),
            )
            .field("text", &text.map(|(encoding, text)| (encoding, text.len())))
            .finish()
    }
}

/// A connection on which the other end sends the requests: the reverse of a
/// [`Transport`].
pub trait Responder {
    /// Waits for the next request. `None` if the other end closed the
    /// connection instead of sending one.
    fn receive(&mut self) -> Result<Option<Vec<u8>>, Error>;

    /// Sends the response to the request just received. After
    /// [`Error::Encoding`] nothing was sent, and another can be: XML has no way
    /// to write some characters.
    fn reply(&mut self, response: &[u8]) -> Result<(), Error>;

    /// The limits the requests received are read within: those the
    /// connection was made with ([`TlsConfig::limits`](tls::TlsConfig::limits),
    /// [`ListenerConfig::limits`](listener::ListenerConfig::limits)).
    /// [`s2c::serve`](crate::s2c::serve) decodes each request within them.
    /// The default, for a responder of a program's own, is
    /// [`Limits::default`](crate::ttlv::Limits::default).
    fn limits(&self) -> crate::ttlv::Limits {
        crate::ttlv::Limits::default()
    }

    /// How JSON and XML requests are read, and the responses written, from
    /// now on; `None`, as the connection was told when it was made. What
    /// [`Client::serve`](crate::Client::serve) says first, for the settings
    /// and vendors the client was given since. The default, for a responder
    /// that does not translate messages, ignores it.
    fn set_naming(&mut self, naming: Option<Naming>) {
        let _ = naming;
    }
}

impl<T: Transport + ?Sized> Transport for Box<T> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, Error> {
        (**self).exchange(request)
    }

    fn exchange_keeping_text(&mut self, request: &[u8]) -> Result<Received, Error> {
        (**self).exchange_keeping_text(request)
    }

    fn exchange_naming(&mut self, request: &[u8], naming: &Naming) -> Result<Received, Error> {
        (**self).exchange_naming(request, naming)
    }

    fn responder(&mut self) -> Option<&mut dyn Responder> {
        (**self).responder()
    }

    fn limit_next_exchange(&mut self, limit: Option<Duration>) -> bool {
        (**self).limit_next_exchange(limit)
    }

    fn open_until(&mut self, until: Instant) {
        (**self).open_until(until);
    }

    fn keep_connection(&mut self) {
        (**self).keep_connection();
    }

    fn encoding(&self) -> Option<Encoding> {
        (**self).encoding()
    }

    fn tls_details(&self) -> Option<tls::TlsDetails> {
        (**self).tls_details()
    }

    fn can_be_reused(&mut self) -> bool {
        (**self).can_be_reused()
    }
}

/// A failure to exchange a message.
///
/// The text of [`Configuration`](Error::Configuration),
/// [`Setting`](Error::Setting), [`Handshake`](Error::Handshake) and [`Encoding`](Error::Encoding) is one
/// line that says everything: what is wrong, for a person, and after
/// `: error:` the technical detail, if there is any (OpenSSL's errors, what
/// the system said, where in the message). `Display` writes it whole, and
/// the client's error has the two apart
/// ([`kmipkit::Error::detail`](crate::Error::detail)).
///
/// The enum is `#[non_exhaustive]`: a `match` on it needs a `_` arm, and a
/// variant added later is not a breaking change.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// What the program asked for is not usable: a host that is not a name
    /// or an address alone (one with a port), an HTTP path that is not one...
    /// Nothing was sent. A setting of TLS is [`Setting`](Error::Setting).
    Configuration(String),
    /// A setting of TLS is not usable: a certificate or key file that cannot
    /// be read, a key of another certificate, a rejected cipher list...
    /// Nothing was sent. Its kind is the one of
    /// [`Configuration`](Error::Configuration).
    /// [`TlsConfig::check`](tls::TlsConfig::check) finds it without
    /// connecting. From 1.5.0 on.
    Setting {
        /// Which: the name the setting has in the languages that give every
        /// one a name, such as `"key_passphrase"`, `"certificate_file"` or
        /// `"certificate_pem"`. The list is in `docs/tls-recipes.md`.
        setting: &'static str,
        /// What is wrong with it. Never a secret.
        reason: String,
    },
    /// The connection could not be opened, or failed or timed out while in
    /// use.
    Io(io::Error),
    /// The TLS handshake failed: the server's certificate was not accepted,
    /// the server rejected ours, or no protocol version or cipher suite is
    /// shared.
    Handshake(String),
    /// What the server sent does not start like a KMIP message, or is larger
    /// than the limit.
    Framing(ttlv::DecodeError),
    /// A message could not be written in the JSON or XML encoding of the
    /// connection: XML cannot hold every character a text may have, and
    /// neither holds a structure nested deeper than the limit. Nothing was
    /// sent.
    Encoding(String),
    /// What the other end sent arrived whole but is not a KMIP message in
    /// the JSON or XML encoding of the connection. A
    /// [`Client`](crate::Client) reports such a response as
    /// [`Error::DecodeText`](crate::Error::DecodeText), with the other
    /// responses that cannot be read: the exchange itself worked. A request
    /// of the server ([`Client::serve`](crate::Client::serve), a listener)
    /// keeps this error.
    DecodeText {
        /// The encoding of the connection.
        encoding: Encoding,
        /// What is wrong, and where in the message.
        error: codec::Error,
        /// The start of the answer, up to [`UnreadAnswer::MAX`] bytes, when
        /// the transport read it for a client
        /// ([`Transport::exchange_keeping_text`],
        /// [`Transport::exchange_naming`]): the client keeps it in its own
        /// error only if it was told to
        /// ([`ClientBuilder::keep_unread_answer`](crate::client::ClientBuilder::keep_unread_answer)),
        /// and erases it otherwise. `None` for a request of the server.
        /// It can hold secrets, and neither `Display` nor `Debug` shows it.
        answer: Option<UnreadAnswer>,
    },
    /// The server did not answer the HTTP request with a KMIP message: a
    /// status other than 200, or not HTTP at all.
    Http(String),
    /// The [`Listener`](listener::Listener) was closed
    /// ([`Listener::close`](listener::Listener::close)): what
    /// [`accept`](listener::Listener::accept) returns from then on,
    /// including an `accept` that was waiting. Not a failure: the end of
    /// accepting.
    ListenerClosed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Everything, on one line: a client's error has the sentence and
        // the technical detail apart.
        let reason = match self {
            Error::Configuration(reason)
            | Error::Setting { reason, .. }
            | Error::Handshake(reason)
            | Error::Encoding(reason) => {
                return write!(f, "{}: {}", self.what_failed(), codec::OneLine(reason));
            }
            _ => self.detail(),
        };
        match reason {
            Some(detail) => write!(f, "{}: {detail}", self.summary()),
            None => f.write_str(&self.summary()),
        }
    }
}

impl Error {
    fn setting(setting: &'static str, reason: String) -> Error {
        debug_assert!(tls::SETTINGS.contains(&setting), "{setting}");
        Error::Setting { setting, reason }
    }

    /// What went wrong, as one sentence for a person, without the technical
    /// detail ([`Error::detail`]): what the client's error says after
    /// `KMIPKit: `.
    pub(crate) fn summary(&self) -> String {
        let summary = match self {
            Error::Configuration(reason)
            | Error::Setting { reason, .. }
            | Error::Handshake(reason)
            | Error::Encoding(reason) => {
                format!("{}: {}", self.what_failed(), apart(reason).0)
            }
            Error::Io(error) => io_summary(error),
            Error::DecodeText { encoding, .. } => {
                format!("{} in {}", self.what_failed(), encoding.name())
            }
            Error::Http(reason) => format!("{}: {reason}", self.what_failed()),
            Error::Framing(_) | Error::ListenerClosed => self.what_failed().to_string(),
        };
        codec::OneLine(summary).to_string()
    }

    /// What the message of the error starts with.
    fn what_failed(&self) -> &'static str {
        match self {
            Error::Configuration(_) | Error::Setting { .. } => "a setting cannot be used",
            Error::Io(_) => "the connection failed",
            Error::Handshake(_) => "the TLS handshake failed",
            Error::Framing(_) | Error::DecodeText { .. } => "the answer is not a KMIP message",
            Error::Encoding(_) => "the message cannot be written",
            Error::Http(_) => "the HTTPS exchange failed",
            Error::ListenerClosed => "the listener was closed",
        }
    }

    /// The technical detail of the failure, if there is any: OpenSSL's
    /// errors, what the system said, where in the message. Never a secret.
    pub(crate) fn detail(&self) -> Option<String> {
        let detail = match self {
            Error::Configuration(reason)
            | Error::Setting { reason, .. }
            | Error::Handshake(reason)
            | Error::Encoding(reason) => apart(reason).1.map(str::to_string),
            Error::Io(error)
                if crate::client::is_closed_client(error) || listener::is_closed_here_io(error) =>
            {
                None
            }
            Error::Io(error) => Some(error.to_string()),
            Error::Framing(error) => Some(error.to_string()),
            Error::DecodeText { error, .. } => Some(error.to_string()),
            Error::Http(_) | Error::ListenerClosed => None,
        };
        detail.map(|detail| codec::OneLine(detail).to_string())
    }
}

/// What the technical detail of a reason starts with, after a colon: as
/// OpenSSL's errors do by themselves (`error:0A000086:SSL routines:...`).
const DETAIL: &str = "error:";

/// `summary` and its technical `detail` on one line, the text of
/// [`Error::Configuration`], [`Error::Setting`], [`Error::Handshake`] and
/// [`Error::Encoding`]:
/// `<summary>: error:<detail>`. [`apart`] gives the two back: a summary that
/// has the separator in it (a file's name can) has its colon escaped.
pub(crate) fn with_detail(summary: impl fmt::Display, detail: impl fmt::Display) -> String {
    let summary = codec::OneLine(summary)
        .to_string()
        .replace(&format!(": {DETAIL}"), &format!("\\u{{3a}} {DETAIL}"));
    let detail = codec::OneLine(detail).to_string();
    let mark = if detail.starts_with(DETAIL) {
        ""
    } else {
        "error: "
    };
    format!("{summary}: {mark}{detail}")
}

/// The sentence of a reason and its technical detail, if it has any
/// ([`with_detail`]).
fn apart(reason: &str) -> (&str, Option<&str>) {
    let at = reason
        .match_indices(": ")
        .map(|(at, _)| at)
        .find(|at| reason[at + 2..].starts_with(DETAIL));
    match at {
        Some(at) => {
            let detail = &reason[at + 2..];
            // The mark of a detail that has none of its own is not said.
            let detail = detail.strip_prefix("error: ").unwrap_or(detail);
            (&reason[..at], Some(detail))
        }
        None => (reason, None),
    }
}

/// A sentence for a failed connection, from the kind of its I/O error and
/// where it was being opened to, if it says ([`Opening`]).
fn io_summary(error: &io::Error) -> String {
    if crate::client::is_closed_client(error) || listener::is_closed_here_io(error) {
        return error.to_string();
    }
    if listener::is_message_too_slow(error) {
        return "a message did not pass whole in time".to_string();
    }
    if listener::is_not_before_tls(error) {
        return "what comes before the TLS handshake did not arrive whole".to_string();
    }
    if listener::is_accept_timeout_io(error) {
        return "no server connected to the listener in time".to_string();
    }
    let opening = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Opening>());
    match (opening, error.kind()) {
        (Some(opening), io::ErrorKind::NotFound) => {
            format!("could not find the address of {}", opening.host)
        }
        (Some(opening), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
            format!("could not connect to {} in time", opening.address())
        }
        (Some(opening), kind) => {
            // The system's words for the kind (`connection refused`), but
            // for the kinds that say nothing.
            let why = kind.to_string();
            if kind == io::ErrorKind::Other || why.contains("uncategorized") {
                format!("could not connect to {}", opening.address())
            } else {
                format!("could not connect to {} ({why})", opening.address())
            }
        }
        (None, io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
            "the server did not answer in time".to_string()
        }
        (
            None,
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe,
        ) => "the other end closed the connection".to_string(),
        (None, _) => match error.get_ref() {
            Some(inner) => match inner.downcast_ref::<tls::TlsFailure>() {
                Some(failure) => failure.summary.clone(),
                None if inner.is::<openssl::ssl::Error>() => "the connection failed".to_string(),
                // A transport of the program's own: its words are for a
                // person too.
                None => {
                    let said = inner.to_string();
                    let first = said.lines().next().unwrap_or_default();
                    format!("the connection failed: {first}")
                }
            },
            None => "the connection failed".to_string(),
        },
    }
}

/// Where a connection that could not be opened was being opened to: what
/// the I/O error of [`opening`] carries, so that its message can name it.
#[derive(Debug)]
pub(crate) struct Opening {
    host: String,
    port: u16,
    error: io::Error,
}

impl Opening {
    fn address(&self) -> String {
        if self.port == 0 {
            // A connection of the program, which has no address here.
            self.host.clone()
        } else if tls::is_ipv6(&self.host) {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl fmt::Display for Opening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.address(), self.error)
    }
}

/// Whether an I/O error was met while the connection was being opened, so
/// that no request was written.
pub(crate) fn is_opening(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<Opening>())
}

/// The time that a request had ended before it could be sent: nothing says that there is
/// no connection.
#[derive(Debug)]
pub(crate) struct Late;

impl fmt::Display for Late {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the time it was given ended before it was sent")
    }
}

impl std::error::Error for Late {}

/// Whether `error` is of a request that came [`Late`].
pub(crate) fn is_late(error: &io::Error) -> bool {
    let opening = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Opening>());
    let inner = opening.and_then(|opening| opening.error.get_ref());
    inner.is_some_and(|inner| inner.is::<Late>())
}

impl std::error::Error for Opening {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// The error of a connection to `host:port` that could not be opened, of
/// the same kind, naming where it was being opened to. Any other error as
/// it is.
pub(crate) fn opening(host: &str, port: u16, error: Error) -> Error {
    match error {
        Error::Io(error) => Error::Io(io::Error::new(
            error.kind(),
            Opening {
                host: host.to_string(),
                port,
                error,
            },
        )),
        error => error,
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(error) => Some(error),
            Error::Framing(error) => Some(error),
            Error::DecodeText { error, .. } => Some(error),
            Error::Configuration(_)
            | Error::Setting { .. }
            | Error::Handshake(_)
            | Error::Encoding(_)
            | Error::Http(_)
            | Error::ListenerClosed => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Error {
        // One kind for a connection the other end closed, whatever the
        // version of OpenSSL calls it.
        let closed = tls::closed_without_notice(&error);
        let error = tls::without_source_lines(error);
        if closed {
            return Error::Io(io::Error::new(io::ErrorKind::UnexpectedEof, error));
        }
        Error::Io(error)
    }
}

/// Makes room in `buffer` for `additional` more bytes without leaving a copy
/// of what it holds behind. A `Vec` that grows moves its bytes and frees the
/// old allocation as it is; here the bytes move to a larger buffer and the
/// old one is erased. The new one is at least twice as large, so that
/// growing a byte at a time costs no more than `Vec` does.
pub(crate) fn reserve_erasing(buffer: &mut zeroize::Zeroizing<Vec<u8>>, additional: usize) {
    let needed = buffer.len().saturating_add(additional);
    if needed <= buffer.capacity() {
        return;
    }
    let mut larger = Vec::with_capacity(needed.max(buffer.capacity().saturating_mul(2)));
    larger.extend_from_slice(buffer);
    // The old buffer is erased as it is dropped.
    *buffer = zeroize::Zeroizing::new(larger);
}

/// Appends `bytes` to `buffer` without leaving a copy behind
/// ([`reserve_erasing`]).
pub(crate) fn append_erasing(buffer: &mut zeroize::Zeroizing<Vec<u8>>, bytes: &[u8]) {
    reserve_erasing(buffer, bytes.len());
    buffer.extend_from_slice(bytes);
}

/// What the fuzzers in `fuzz/` call: the parts of the transports that read
/// what the other end sends, given bytes instead of a connection. Only
/// there when the crate is built for fuzzing; not part of the API.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing {
    use std::io::BufReader;

    use super::{Encoding, https};
    use crate::codec::Naming;
    use crate::ttlv::Limits;

    /// An HTTP response, as the HTTPS transport reads it.
    pub fn http_response(bytes: &[u8]) {
        let limits = Limits::default();
        if let Ok(response) = https::Response::read(&mut &bytes[..], &limits) {
            let _ = response.message(Encoding::Ttlv);
        }
    }

    /// An HTTP request, as the listener reads it.
    pub fn http_request(bytes: &[u8]) {
        let mut reader = BufReader::new(bytes);
        if let Ok(line) = https::read_line(&mut reader) {
            let version = line.rsplit(' ').next().unwrap_or_default();
            let _ = https::Rest::read(&mut reader, version, false, &Limits::default());
        }
    }

    /// A message in `encoding` on a stream that does not say where it ends,
    /// and its translation to TTLV.
    pub fn stream(encoding: Encoding, bytes: &[u8]) {
        let limits = Limits::default();
        if let Ok(message) = encoding.read_from(&mut &bytes[..], &limits) {
            let _ = encoding.read(message, &limits, &Naming::default());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_response_shows_only_its_lengths() {
        let received = Received {
            ttlv: b"hunter2".to_vec(),
            text: Some((Encoding::Json, b"{\"a\":\"hunter2\"}".to_vec())),
        };
        assert_eq!(
            format!("{received:?}"),
            "Received { ttlv: <redacted>, 7 bytes, text: Some((Json, 15)) }"
        );
    }
}
